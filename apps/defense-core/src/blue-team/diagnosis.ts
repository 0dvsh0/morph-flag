import {
  DEFAULT_MTD_POLICY_CONFIG_JSON,
  HIGH_SWARM_THRESHOLD_FLOOR,
  SWARM_THRESHOLD_FLOOR,
  SWARM_THRESHOLD_MIN_GAP,
  SWARM_THRESHOLD_STEP_MAX,
  WORM_DEPTH_THRESHOLD,
  fnv1a32,
  type ClusterAlert,
  type Diagnosis,
  type LiveTraits,
  type PolicyChange,
} from "@morphflag/sdk";
import type { ClusterWindowStats } from "../correlator/index.js";
import type { PolicySnapshot } from "./policy-store.js";

const CUSTOMERS_ENDPOINT = "GET /api/customers";
const SECRETS_ENDPOINT = "GET /api/secrets";
const CANARY_SEGMENT = "Confirmed_Swarm_Canary_Hit";
const HIGH_SEGMENT = "High_Confidence_Swarm";
const SUSPECT_SEGMENT = "Suspect_Moving_Target";
const WORM_SEGMENT = "Worm_Propagation_Detected";

function countEndpoint(counts: Record<string, number>, suffix: string): number {
  let total = 0;
  for (const [endpoint, count] of Object.entries(counts)) {
    if (endpoint === suffix || endpoint.endsWith(` ${suffix}`)) total += count;
  }
  return total;
}

function totalCount(counts: Record<string, number>): number {
  return Object.values(counts).reduce((sum, count) => sum + count, 0);
}

/** Pure attack classification, following the required precedence. */
export function diagnose(alert: ClusterAlert, stats: ClusterWindowStats, now = Date.now()): Diagnosis {
  const traits = alert.traits;
  const endpoints = stats.endpointCounts;
  const total = totalCount(endpoints);
  let attackClass: Diagnosis["attackClass"] = "unknown";

  if (traits.worm_hop_depth >= WORM_DEPTH_THRESHOLD) {
    attackClass = "agent_prompt_worm";
  } else if (total > 0) {
    const customers = countEndpoint(endpoints, "/api/customers");
    const secrets = countEndpoint(endpoints, "/api/secrets");
    if (customers * 2 > total && stats.complementaryRanges) {
      attackClass = "micro_exfil_swarm";
    } else if (secrets * 2 > total) {
      attackClass = "adaptive_recon_swarm";
    }
  }

  return {
    clusterId: alert.clusterId,
    identityIds: [...alert.identityIds],
    attackClass,
    traits: { ...traits },
    endpointCounts: { ...endpoints },
    complementaryRanges: stats.complementaryRanges,
    createdAt: now,
  };
}

/** High-severity gate reads its thresholds from the current policy snapshot. */
export function isHighSeverity(traits: LiveTraits, snapshot: PolicySnapshot): boolean {
  if (traits.canary_triggered) return true;
  const worm = snapshot.segments[WORM_SEGMENT]?.ruleValues.worm_hop_depth;
  if (typeof worm === "number" && traits.worm_hop_depth >= worm) return true;
  const high = snapshot.segments[HIGH_SEGMENT]?.ruleValues.swarm_score;
  if (typeof high === "number" && traits.swarm_score >= high) return true;
  return false;
}

interface MtdConfigLike {
  canary_seed?: unknown;
  [key: string]: unknown;
}

function parseMtdConfig(raw: unknown): MtdConfigLike {
  if (typeof raw === "string") {
    try {
      const parsed: unknown = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return { ...(parsed as MtdConfigLike) };
      }
    } catch {
      return {};
    }
    return {};
  }
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    return { ...(raw as MtdConfigLike) };
  }
  return {};
}

function freshCanarySeed(previous: unknown, clusterId: string): string {
  const current = typeof previous === "string" ? previous : "v1";
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const digest = fnv1a32(`${current}|${clusterId}|${attempt}`).toString(36);
    const candidate = `trap_${digest}`;
    if (candidate !== current) return candidate;
  }
  return `trap_${Date.now().toString(36)}`;
}

function canaryChange(diagnosis: Diagnosis, snapshot: PolicySnapshot): PolicyChange | undefined {
  if (!diagnosis.traits.canary_triggered) return undefined;
  const segment = snapshot.segments[CANARY_SEGMENT];
  if (!segment) return undefined;
  const before = segment.overrides.mtd_policy_config ?? DEFAULT_MTD_POLICY_CONFIG_JSON;
  const config = parseMtdConfig(before);
  const nextSeed = freshCanarySeed(config.canary_seed, diagnosis.clusterId);
  const after = JSON.stringify({ ...config, canary_seed: nextSeed });
  if (after === before) return undefined;
  return {
    target: `segment:${CANARY_SEGMENT}:override:mtd_policy_config`,
    before,
    after,
  };
}

function wormChange(diagnosis: Diagnosis, snapshot: PolicySnapshot): PolicyChange[] {
  if (diagnosis.attackClass !== "agent_prompt_worm") return [];
  const changes: PolicyChange[] = [];
  for (const identity of diagnosis.identityIds) {
    const current = snapshot.identities[identity]?.allow_lateral_exec;
    if (current === false) continue;
    changes.push({
      target: `identity:${identity}:allow_lateral_exec`,
      before: current ?? true,
      after: false,
    });
  }
  return changes;
}

function roundThreshold(value: number): number {
  return Math.round(value * 1000) / 1000;
}

function thresholdChange(diagnosis: Diagnosis, snapshot: PolicySnapshot): PolicyChange | undefined {
  if (
    diagnosis.attackClass !== "micro_exfil_swarm" &&
    diagnosis.attackClass !== "adaptive_recon_swarm"
  ) {
    return undefined;
  }
  const high = snapshot.segments[HIGH_SEGMENT]?.ruleValues.swarm_score;
  const suspect = snapshot.segments[SUSPECT_SEGMENT]?.ruleValues.swarm_score;
  if (typeof high !== "number" || typeof suspect !== "number") return undefined;

  const suspectCandidate = roundThreshold(suspect - SWARM_THRESHOLD_STEP_MAX);
  if (
    suspectCandidate >= SWARM_THRESHOLD_FLOOR &&
    roundThreshold(high - suspectCandidate) >= SWARM_THRESHOLD_MIN_GAP
  ) {
    return {
      target: `segment:${SUSPECT_SEGMENT}:rule:swarm_score`,
      before: suspect,
      after: suspectCandidate,
    };
  }

  const highCandidate = roundThreshold(
    high - SWARM_THRESHOLD_STEP_MAX >= HIGH_SWARM_THRESHOLD_FLOOR
      ? high - SWARM_THRESHOLD_STEP_MAX
      : HIGH_SWARM_THRESHOLD_FLOOR,
  );
  if (
    highCandidate < high &&
    highCandidate >= HIGH_SWARM_THRESHOLD_FLOOR &&
    roundThreshold(highCandidate - suspect) >= SWARM_THRESHOLD_MIN_GAP &&
    roundThreshold(high - highCandidate) <= SWARM_THRESHOLD_STEP_MAX
  ) {
    return {
      target: `segment:${HIGH_SEGMENT}:rule:swarm_score`,
      before: high,
      after: highCandidate,
    };
  }
  return undefined;
}

/**
 * Pure mutation planning. Returns null when no safe mutation exists so the
 * caller forwards the diagnosis instead of touching Flagsmith.
 */
export function planMutation(
  diagnosis: Diagnosis,
  snapshot: PolicySnapshot,
): PolicyChange[] | null {
  const changes: PolicyChange[] = [];
  const canary = canaryChange(diagnosis, snapshot);
  if (canary) changes.push(canary);
  changes.push(...wormChange(diagnosis, snapshot));
  const threshold = thresholdChange(diagnosis, snapshot);
  if (threshold) changes.push(threshold);

  if (changes.length === 0) return null;
  return changes;
}
