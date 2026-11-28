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
const THRESHOLD_COOLDOWN_MS = 5_000;
const CANARY_COOLDOWN_MS = 30_000;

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
  private lastActionAt = new Map<string, number>();
  private queueTail: Promise<void> = Promise.resolve();
  private epoch = 0;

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

  resetRun(): void {
    this.epoch += 1;
    this.records.length = 0;
    this.lastMutationAt.clear();
    this.lastActionAt.clear();
    for (const id of [...this.pending.keys()]) {
      this.removePending(id);
    }
  }

  async waitForIdle(): Promise<void> {
    await this.queueTail;
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.queueTail.then(task, task);
    this.queueTail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async onAlert(alert: ClusterAlert): Promise<void> {
    const scheduledEpoch = this.epoch;
    const alertTs = this.now();
    await this.enqueue(async () => {
      if (scheduledEpoch !== this.epoch) return;
      const snapshot = await this.store.snapshot();
      if (!isHighSeverity(alert.traits, snapshot)) return;
      await this.process(alert, snapshot, false, alertTs);
    });
  }

  async onCanaryAlert(alert: {
    clusterId?: string;
    identityId: string;
    token: string;
    matchType: "reuse" | "echo" | "egress";
  }): Promise<void> {
    const scheduledEpoch = this.epoch;
    const alertTs = this.now();
    await this.enqueue(async () => {
      if (scheduledEpoch !== this.epoch) return;
      const clusterId = alert.clusterId ?? alert.identityId;
      const stats = this.getClusterStats(clusterId);
      const traits: LiveTraits = {
        ...(stats?.traits ?? this.getTraits(alert.identityId)),
        canary_triggered: true,
      };
      const clusterAlert: ClusterAlert = {
        type: "cluster_alert",
        ts: alertTs,
        clusterId,
        identityIds: stats?.identityIds ?? [alert.identityId],
        traits,
      };
      const snapshot = await this.store.snapshot();
      await this.process(clusterAlert, snapshot, true, alertTs);
    });
  }

  async approve(mutationId: string): Promise<boolean> {
    return this.enqueue(async () => {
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
    });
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
    return this.enqueue(async () => this.performRollback());
  }

  private async performRollback(): Promise<RollbackResult> {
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
    for (const change of record.changes) {
      this.lastActionAt.delete(actionCooldownKey(record.diagnosis.clusterId, change.target));
    }
    this.lastMutationAt.delete(record.diagnosis.clusterId);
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

  private async process(
    alert: ClusterAlert,
    snapshot: PolicySnapshot,
    force: boolean,
    alertTs = this.now(),
  ): Promise<void> {
    if (!force) {
      const last = this.lastMutationAt.get(alert.clusterId) ?? 0;
      if (last > 0 && alertTs - last < THRESHOLD_COOLDOWN_MS) return;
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
    const diagnosis = diagnose(alert, stats, alertTs);
    const planned = planMutation(diagnosis, snapshot);
    const changes = planned ? this.filterCooledDown(diagnosis.clusterId, planned, alertTs) : null;
    if (planned && (!changes || changes.length === 0)) return;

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

    await this.apply(diagnosis, changes, "blue_team_agent", alertTs);
  }

  private filterCooledDown(
    clusterId: string,
    changes: PolicyChange[],
    now: number,
  ): PolicyChange[] {
    return changes.filter((change) => {
      const key = actionCooldownKey(clusterId, change.target);
      const last = this.lastActionAt.get(key);
      if (last === undefined) return true;
      const cooldown = change.target.includes(":override:mtd_policy_config")
        ? CANARY_COOLDOWN_MS
        : change.target.endsWith(":rule:swarm_score")
          ? THRESHOLD_COOLDOWN_MS
          : 0;
      return cooldown === 0 || now - last >= cooldown;
    });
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
    cooldownTs = this.now(),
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
    this.lastMutationAt.set(diagnosis.clusterId, cooldownTs);
    for (const change of record.changes) {
      this.lastActionAt.set(actionCooldownKey(diagnosis.clusterId, change.target), cooldownTs);
    }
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

function actionCooldownKey(_clusterId: string, target: string): string {
  if (target.endsWith(":rule:swarm_score")) {
    return "global|threshold";
  }
  if (target.includes(":override:mtd_policy_config")) {
    return "global|canary_seed";
  }
  return target;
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
