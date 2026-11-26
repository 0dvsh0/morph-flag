import { randomUUID } from "node:crypto";
import {
  DefaultTraits,
  safeEmit,
  type ClusterAlert,
  type Diagnosis,
  type LiveTraits,
  type PolicyChange,
  type TelemetrySink,
} from "@morphflag/sdk";
import type { ClusterWindowStats } from "../correlator/index.js";
import { diagnose, isHighSeverity, planMutation } from "./diagnosis.js";
import { PolicyStoreError, type PolicySnapshot, type PolicyStore } from "./policy-store.js";

const HITL_TIMEOUT_MS = 120_000;
const ATTEMPT_TIMEOUT_MS = 5_000;
const MAX_ATTEMPTS = 3;

export interface MutationRecord {
  id: string;
  ts: number;
  actor: "blue_team_agent" | "human_operator";
  diagnosis: Diagnosis;
  changes: PolicyChange[];
  rolledBack: boolean;
}

export interface PendingMutation {
  id: string;
  diagnosis: Diagnosis;
  changes: PolicyChange[];
  createdAt: number;
  expiresAt: number;
}

export type RollbackResult =
  | { status: "rolled_back"; mutationId: string; changes: PolicyChange[] }
  | { status: "nothing_to_rollback" }
  | { status: "failed"; error: string };

export interface BlueTeamOptions {
  store: PolicyStore;
  telemetry: TelemetrySink;
  refresh: () => Promise<void>;
  getClusterStats: (clusterId: string) => ClusterWindowStats | undefined;
  getTraits?: (identityId: string) => LiveTraits;
  now?: () => number;
  hitlEnabled?: boolean;
  hitlTimeoutMs?: number;
}

/**
 * Autonomous Blue-Team loop: alert -> diagnosis -> optional HITL -> one
 * policy mutation -> refresh, with a LIFO rollback stack.
 */
export class BlueTeamAgent {
  private readonly store: PolicyStore;
  private readonly telemetry: TelemetrySink;
  private readonly refresh: () => Promise<void>;
  private readonly getClusterStats: (clusterId: string) => ClusterWindowStats | undefined;
  private readonly getTraits: (identityId: string) => LiveTraits;
  private readonly now: () => number;
  private readonly hitlTimeoutMs: number;

  private hitlEnabled: boolean;
  private readonly records: MutationRecord[] = [];
  private readonly pending = new Map<string, PendingMutation>();
  private readonly timers = new Map<string, NodeJS.Timeout>();
  private lastMutationAt = new Map<string, number>();

  constructor(options: BlueTeamOptions) {
    this.store = options.store;
    this.telemetry = options.telemetry;
    this.refresh = options.refresh;
    this.getClusterStats = options.getClusterStats;
    this.getTraits = options.getTraits ?? (() => ({ ...DefaultTraits }));
    this.now = options.now ?? Date.now;
    this.hitlEnabled = options.hitlEnabled ?? false;
    this.hitlTimeoutMs = options.hitlTimeoutMs ?? HITL_TIMEOUT_MS;
  }

  setHitl(enabled: boolean): void {
    this.hitlEnabled = enabled;
    if (!enabled) this.expireElapsed();
  }

  isHitlEnabled(): boolean {
    return this.hitlEnabled;
  }

  getPendingMutations(): PendingMutation[] {
    this.expireElapsed();
    return [...this.pending.values()].map((item) => ({ ...item }));
  }

  getRecords(): MutationRecord[] {
    return this.records.map((record) => ({ ...record, changes: [...record.changes] }));
  }

  hasReversibleMutation(): boolean {
    return this.records.some((record) => !record.rolledBack);
  }

  async onAlert(alert: ClusterAlert): Promise<void> {
    const snapshot = await this.store.snapshot();
    if (!isHighSeverity(alert.traits, snapshot)) return;
    await this.process(alert, snapshot, false);
  }

  async onCanaryAlert(alert: {
    clusterId?: string;
    identityId: string;
    token: string;
    matchType: "reuse" | "echo" | "egress";
  }): Promise<void> {
    const clusterId = alert.clusterId ?? alert.identityId;
    const stats = this.getClusterStats(clusterId);
    const traits: LiveTraits = {
      ...(stats?.traits ?? this.getTraits(alert.identityId)),
      canary_triggered: true,
    };
    const clusterAlert: ClusterAlert = {
      type: "cluster_alert",
      ts: this.now(),
      clusterId,
      identityIds: stats?.identityIds ?? [alert.identityId],
      traits,
    };
    const snapshot = await this.store.snapshot();
    await this.process(clusterAlert, snapshot, true);
  }

  async approve(mutationId: string): Promise<boolean> {
    this.expireElapsed();
    const pending = this.pending.get(mutationId);
    if (!pending) return false;
    this.removePending(mutationId);
    safeEmit(this.telemetry, {
      type: "hitl_resolved",
      ts: this.now(),
      mutationId,
      decision: "approved",
    });
    await this.apply(pending.diagnosis, pending.changes, "human_operator");
    return true;
  }

  async reject(mutationId: string): Promise<boolean> {
    this.expireElapsed();
    const pending = this.pending.get(mutationId);
    if (!pending) return false;
    this.removePending(mutationId);
    safeEmit(this.telemetry, {
      type: "hitl_resolved",
      ts: this.now(),
      mutationId,
      decision: "rejected",
    });
    return true;
  }

  /** Expire pending proposals whose 120 s approval window has elapsed. */
  expireElapsed(): void {
    const now = this.now();
    for (const pending of [...this.pending.values()]) {
      if (pending.expiresAt > now) continue;
      this.removePending(pending.id);
      safeEmit(this.telemetry, {
        type: "hitl_resolved",
        ts: now,
        mutationId: pending.id,
        decision: "expired",
      });
    }
  }

  async rollback(): Promise<RollbackResult> {
    const record = [...this.records].reverse().find((candidate) => !candidate.rolledBack);
    if (!record) return { status: "nothing_to_rollback" };

    const inverse: PolicyChange[] = record.changes.map((change) => ({
      target: change.target,
      before: change.after,
      after: change.before,
    }));

    try {
      await this.applyWithRetries(inverse);
    } catch (error) {
      try {
        await this.store.apply(record.changes);
      } catch {
        // Best-effort compensation: report the failure below.
      }
      const message = error instanceof Error ? error.message : String(error);
      safeEmit(this.telemetry, {
        type: "mutation_failed",
        ts: this.now(),
        clusterId: record.diagnosis.clusterId,
        attempted: "rollback",
      });
      return { status: "failed", error: message };
    }

    record.rolledBack = true;
    safeEmit(this.telemetry, {
      type: "policy_mutation",
      ts: this.now(),
      mutationId: randomUUID(),
      actor: "human_operator",
      changes: inverse,
      kind: "rollback",
    });
    await this.refreshSafely();
    return { status: "rolled_back", mutationId: record.id, changes: inverse };
  }

  private async process(alert: ClusterAlert, snapshot: PolicySnapshot, force: boolean): Promise<void> {
    if (!force) {
      const clusterId = alert.clusterId;
      const last = this.lastMutationAt.get(clusterId) ?? 0;
      if (this.now() - last < 1000) return;
    }

    const stats =
      this.getClusterStats(alert.clusterId) ?? {
        clusterId: alert.clusterId,
        identityIds: [...alert.identityIds],
        traits: alert.traits,
        endpointCounts: {},
        complementaryRanges: false,
        observations: [],
      };
    const diagnosis = diagnose(alert, stats, this.now());
    const changes = planMutation(diagnosis, snapshot);

    safeEmit(this.telemetry, {
      type: "diagnosis",
      ts: this.now(),
      clusterId: diagnosis.clusterId,
      attackClass: diagnosis.attackClass,
      traits: diagnosis.traits,
      forwarded: changes === null,
    });

    if (!changes) return;

    if (this.hitlEnabled) {
      this.queue(diagnosis, changes);
      return;
    }

    await this.apply(diagnosis, changes, "blue_team_agent");
  }

  private queue(diagnosis: Diagnosis, changes: PolicyChange[]): void {
    const id = randomUUID();
    const now = this.now();
    const pending: PendingMutation = {
      id,
      diagnosis,
      changes,
      createdAt: now,
      expiresAt: now + this.hitlTimeoutMs,
    };
    this.pending.set(id, pending);
    const timer = setTimeout(() => {
      this.expireElapsed();
    }, this.hitlTimeoutMs);
    timer.unref?.();
    this.timers.set(id, timer);
    safeEmit(this.telemetry, {
      type: "hitl_pending",
      ts: now,
      mutationId: id,
      clusterId: diagnosis.clusterId,
      diagnosis,
      changes,
    });
  }

  private removePending(id: string): void {
    this.pending.delete(id);
    const timer = this.timers.get(id);
    if (timer) {
      clearTimeout(timer);
      this.timers.delete(id);
    }
  }

  private async apply(
    diagnosis: Diagnosis,
    changes: PolicyChange[],
    actor: "blue_team_agent" | "human_operator",
  ): Promise<boolean> {
    try {
      await this.applyWithRetries(changes);
    } catch (error) {
      safeEmit(this.telemetry, {
        type: "mutation_failed",
        ts: this.now(),
        clusterId: diagnosis.clusterId,
        attempted: changes.map((change) => change.target).join(","),
      });
      return false;
    }

    const record: MutationRecord = {
      id: randomUUID(),
      ts: this.now(),
      actor,
      diagnosis,
      changes: changes.map((change) => ({ ...change })),
      rolledBack: false,
    };
    this.records.push(record);
    this.lastMutationAt.set(diagnosis.clusterId, record.ts);
    safeEmit(this.telemetry, {
      type: "policy_mutation",
      ts: record.ts,
      mutationId: record.id,
      actor,
      changes: record.changes,
      kind: "mutation",
    });
    await this.refreshSafely();
    return true;
  }

  private async applyWithRetries(changes: readonly PolicyChange[]): Promise<void> {
    let lastError: unknown;
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
      try {
        await withTimeout(this.store.apply(changes), ATTEMPT_TIMEOUT_MS);
        return;
      } catch (error) {
        lastError = error;
        if (error instanceof PolicyStoreError && error.applied.length > 0) {
          try {
            const inverse = error.applied.map((change) => ({
              target: change.target,
              before: change.after,
              after: change.before,
            }));
            await withTimeout(this.store.apply(inverse), ATTEMPT_TIMEOUT_MS);
          } catch {
            // The batch remains as reported; the caller emits mutation_failed.
          }
        }
      }
    }
    throw lastError instanceof Error ? lastError : new Error(String(lastError));
  }

  private async refreshSafely(): Promise<void> {
    try {
      await this.refresh();
    } catch {
      // Refresh failures are reported by the resolver; the mutation stands.
    }
  }
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Policy mutation timed out")), timeoutMs);
    timer.unref?.();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error instanceof Error ? error : new Error(String(error)));
      },
    );
  });
}
