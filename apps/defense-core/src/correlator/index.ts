import {
  DefaultTraits,
  LiveTraits,
  type CanaryMatch,
  type ClusterAlert,
  type RequestObservation,
  type TelemetrySink,
  type TraitProvider,
} from "@morphflag/sdk";
import { safeEmit } from "@morphflag/sdk";
import {
  WINDOW_MS,
  buildClusters,
  clusterSyncIndex,
  evictOlder,
  exfilSliceEntropy,
  groupByIdentity,
  rangesAreComplementary,
  swarmScore,
  wormHopDepth,
} from "./scoring.js";

export interface ClusterWindowStats {
  clusterId: string;
  identityIds: string[];
  traits: LiveTraits;
  endpointCounts: Record<string, number>;
  complementaryRanges: boolean;
  observations: RequestObservation[];
}

export interface CorrelatorOptions {
  telemetry?: TelemetrySink;
  windowMs?: number;
  now?: () => number;
  onClusterAlert?: (alert: ClusterAlert) => void;
}

/**
 * In-process Swarm Correlator. State is memory-only and bounded to the last
 * 30 seconds, except for the sticky canary flag which lasts until resetRun().
 */
export class Correlator implements TraitProvider {
  private readonly telemetry?: TelemetrySink;
  private readonly windowMs: number;
  private readonly now: () => number;
  private readonly onClusterAlert?: (alert: ClusterAlert) => void;

  private observations = new Map<string, RequestObservation[]>();
  private identityToCluster = new Map<string, string>();
  private clusters = new Map<string, string[]>();
  private canaryIdentities = new Set<string>();
  private canaryClusters = new Set<string>();
  private alertedCanaryTokens = new Set<string>();
  private alertedClusters = new Map<string, string>();
  private lastTraits = new Map<string, { ts: number; traits: LiveTraits }>();

  constructor(options: CorrelatorOptions = {}) {
    this.telemetry = options.telemetry;
    this.windowMs = options.windowMs ?? WINDOW_MS;
    this.now = options.now ?? Date.now;
    this.onClusterAlert = options.onClusterAlert;
  }

  observe(observation: RequestObservation): void {
    const list = this.observations.get(observation.identityId) ?? [];
    list.push(observation);
    if (list.length > 2_000) list.splice(0, list.length - 2_000);
    this.observations.set(observation.identityId, list);
  }

  getTraits(identityId: string, now = this.now()): LiveTraits {
    try {
      this.evict(now);
      const all = this.allObservations();
      const result = buildClusters(all, this.identityToCluster, now);
      this.identityToCluster = result.identityToCluster;
      this.clusters = result.clusters;
      this.pruneClusterAlerts();

      const own = this.observations.get(identityId) ?? [];
      const current = own[own.length - 1];
      const traits = LiveTraits.parse({
        swarm_score: swarmScore(all, identityId),
        cluster_sync_index: clusterSyncIndex(identityId, all, this.identityToCluster, this.clusters),
        exfil_slice_entropy: exfilSliceEntropy(all),
        worm_hop_depth: current ? wormHopDepth(all, current) : 0,
        canary_triggered: this.isCanaryTriggered(identityId),
      });

      this.lastTraits.set(identityId, { ts: now, traits });
      this.maybeEmitClusterAlert(identityId, traits, now);
      return traits;
    } catch {
      safeEmit(this.telemetry, {
        type: "trait_computation_failed",
        ts: now,
        identityId,
      });
      const last = this.lastTraits.get(identityId);
      if (last && last.ts >= now - this.windowMs) return last.traits;
      return { ...DefaultTraits };
    }
  }

  markCanary(clusterId: string | undefined, identityId: string, match: CanaryMatch): void {
    const targetCluster =
      clusterId ??
      match.attribution.clusterId ??
      this.identityToCluster.get(identityId) ??
      this.identityToCluster.get(match.attribution.seedKey) ??
      (this.clusters.has(match.attribution.seedKey) ? match.attribution.seedKey : undefined);

    this.canaryIdentities.add(identityId);
    if (match.attribution.identityId) this.canaryIdentities.add(match.attribution.identityId);
    if (this.observations.has(match.attribution.seedKey)) this.canaryIdentities.add(match.attribution.seedKey);

    if (targetCluster) {
      this.canaryClusters.add(targetCluster);
      for (const member of this.clusters.get(targetCluster) ?? []) {
        this.canaryIdentities.add(member);
      }
    }

    const alertKey = `${targetCluster ?? identityId}|${match.token}`;
    if (!this.alertedCanaryTokens.has(alertKey)) {
      this.alertedCanaryTokens.add(alertKey);
      safeEmit(this.telemetry, {
        type: "canary_alert",
        ts: Date.now(),
        identityId,
        clusterId: targetCluster,
        token: match.token,
        matchType: match.matchType,
      });
    }
  }

  clusterOf(identityId: string): string | undefined {
    return this.identityToCluster.get(identityId);
  }

  identitiesInCluster(clusterId: string): string[] {
    return [...(this.clusters.get(clusterId) ?? [])];
  }

  getClusterWindowStats(clusterId: string, now = this.now()): ClusterWindowStats | undefined {
    this.evict(now);
    const members = this.clusters.get(clusterId);
    if (!members || members.length === 0) return undefined;
    const observations = this.allObservations().filter((observation) => members.includes(observation.identityId));
    const endpointCounts: Record<string, number> = {};
    for (const observation of observations) {
      endpointCounts[observation.endpoint] = (endpointCounts[observation.endpoint] ?? 0) + 1;
    }
    const representative = members[0];
    const traits = representative
      ? this.getTraits(representative, now)
      : { ...DefaultTraits };
    return {
      clusterId,
      identityIds: [...members],
      traits,
      endpointCounts,
      complementaryRanges: rangesAreComplementary(observations),
      observations,
    };
  }

  getAllClusterStats(now = this.now()): ClusterWindowStats[] {
    this.evict(now);
    return [...this.clusters.keys()]
      .map((clusterId) => this.getClusterWindowStats(clusterId, now))
      .filter((stats): stats is ClusterWindowStats => stats !== undefined);
  }

  recentObservations(identityId: string, now = this.now()): RequestObservation[] {
    this.evict(now);
    return [...(this.observations.get(identityId) ?? [])];
  }

  resetRun(): void {
    this.observations.clear();
    this.identityToCluster.clear();
    this.clusters.clear();
    this.canaryIdentities.clear();
    this.canaryClusters.clear();
    this.alertedCanaryTokens.clear();
    this.alertedClusters.clear();
    this.lastTraits.clear();
  }

  private evict(now: number): void {
    for (const [identityId, observations] of this.observations) {
      const fresh = evictOlder(observations, now, this.windowMs);
      if (fresh.length === 0) this.observations.delete(identityId);
      else this.observations.set(identityId, fresh);
    }
  }

  private allObservations(): RequestObservation[] {
    const all: RequestObservation[] = [];
    for (const observations of this.observations.values()) all.push(...observations);
    return all;
  }

  private isCanaryTriggered(identityId: string): boolean {
    if (this.canaryIdentities.has(identityId)) return true;
    const clusterId = this.identityToCluster.get(identityId);
    if (!clusterId) return false;
    if (this.canaryClusters.has(clusterId)) return true;
    return (this.clusters.get(clusterId) ?? []).some((member) => this.canaryIdentities.has(member));
  }

  private pruneClusterAlerts(): void {
    for (const clusterId of this.alertedClusters.keys()) {
      if (!this.clusters.has(clusterId)) this.alertedClusters.delete(clusterId);
    }
  }

  private maybeEmitClusterAlert(identityId: string, traits: LiveTraits, now: number): void {
    const clusterId = this.identityToCluster.get(identityId);
    if (!clusterId) return;
    const members = this.clusters.get(clusterId);
    if (!members || members.length < 2) return;
    const signature = `${[...members].sort().join(",")}|${traits.swarm_score.toFixed(2)}|${traits.canary_triggered ? "1" : "0"}`;
    if (this.alertedClusters.get(clusterId) === signature) return;
    this.alertedClusters.set(clusterId, signature);
    const alert: ClusterAlert = {
      type: "cluster_alert",
      ts: now,
      clusterId,
      identityIds: [...members],
      traits,
    };
    safeEmit(this.telemetry, alert);
    try {
      this.onClusterAlert?.(alert);
    } catch {
      // Alert consumers must never break evaluation.
    }
  }
}

export { groupByIdentity };
