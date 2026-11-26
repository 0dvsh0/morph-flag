import type {
  DefenseMode,
  MetricSnapshot,
  PolicyChange,
  TelemetryEvent,
} from "@morphflag/sdk";

export interface IdentityNode {
  identityId: string;
  clusterId?: string;
  mode: DefenseMode;
  allowLateralExec: boolean;
  endpoint: string;
  status: number;
  lastSeen: number;
}

export type AuditEntryType =
  | "flag_evaluation"
  | "policy_mutation"
  | "canary_alert"
  | "rollback"
  | "hitl_pending"
  | "hitl_resolved"
  | "diagnosis"
  | "infection"
  | "mutation_failed";

export interface AuditEntry {
  id: string;
  ts: number;
  type: AuditEntryType;
  identityId?: string;
  clusterId?: string;
  flag?: string;
  previous?: unknown;
  next?: unknown;
  actor?: "blue_team_agent" | "human_operator";
  mutationId?: string;
  reversible: boolean;
  /** Human-readable outcome: route/status, applied, rejected, expired, etc. */
  result: string;
  description: string;
  changes?: PolicyChange[];
}

export interface TopologyState {
  nodes: Map<string, IdentityNode>;
  clusters: Map<string, Set<string>>;
  /** Identities whose east-west agent-mesh edges are severed. */
  severedEdges: Set<string>;
  stale: boolean;
  connected: boolean;
  metrics: Partial<MetricSnapshot>;
  audit: AuditEntry[];
  sequence: number;
  closedMutations: Set<string>;
}

export type StreamStatus =
  | { type: "stream_status"; status: "connected" | "disconnected" }
  | { type: "metrics"; metrics: MetricSnapshot };

export type ReducerEvent = TelemetryEvent | StreamStatus;

export type NodeColor = "green" | "amber" | "red";

export interface IdentityVisual {
  target: "production" | "honeypot";
  color: NodeColor;
  dashed: boolean;
  severed: boolean;
  label: string;
}

export const AUDIT_RETENTION = 500;

export function createInitialState(): TopologyState {
  return {
    nodes: new Map(),
    clusters: new Map(),
    severedEdges: new Set(),
    stale: false,
    connected: false,
    metrics: {},
    audit: [],
    sequence: 0,
    closedMutations: new Set(),
  };
}

/**
 * Pure rendering rule: production is green, mutate is an amber dashed node on
 * the Production edge, honeypot is red under the Shadow Honeypot, and
 * quarantine (or a disabled lateral-exec switch) severs east-west edges.
 */
export function nodeVisual(mode: DefenseMode, allowLateralExec: boolean): IdentityVisual {
  const severed = !allowLateralExec || mode === "quarantine";
  if (mode === "honeypot") {
    return { target: "honeypot", color: "red", dashed: false, severed, label: "honeypot" };
  }
  if (mode === "mutate") {
    return { target: "production", color: "amber", dashed: true, severed, label: "mutate" };
  }
  if (mode === "quarantine") {
    return { target: "production", color: "red", dashed: false, severed, label: "quarantined" };
  }
  return { target: "production", color: "green", dashed: false, severed, label: "production" };
}

function cloneState(state: TopologyState): TopologyState {
  return {
    nodes: new Map(state.nodes),
    clusters: new Map([...state.clusters].map(([id, members]) => [id, new Set(members)])),
    severedEdges: new Set(state.severedEdges),
    stale: state.stale,
    connected: state.connected,
    metrics: { ...state.metrics },
    audit: [...state.audit],
    sequence: state.sequence,
    closedMutations: new Set(state.closedMutations),
  };
}

function audit(
  state: TopologyState,
  entry: Omit<AuditEntry, "id" | "reversible" | "result"> & {
    reversible?: boolean;
    result?: string;
  },
): void {
  state.sequence += 1;
  const record: AuditEntry = {
    ...entry,
    reversible: entry.reversible ?? false,
    result: entry.result ?? "recorded",
    id: `${entry.ts}-${state.sequence}`,
  };
  state.audit.unshift(record);
  if (state.audit.length > AUDIT_RETENTION) state.audit.length = AUDIT_RETENTION;
}

function removeFromCluster(state: TopologyState, identityId: string): void {
  for (const [clusterId, members] of state.clusters) {
    members.delete(identityId);
    if (members.size === 0) state.clusters.delete(clusterId);
  }
}

function addToCluster(state: TopologyState, clusterId: string, identityId: string): void {
  const existing = state.nodes.get(identityId)?.clusterId;
  if (existing && existing !== clusterId) {
    const members = state.clusters.get(existing);
    members?.delete(identityId);
    if (members && members.size === 0) state.clusters.delete(existing);
  }
  const members = state.clusters.get(clusterId) ?? new Set<string>();
  members.add(identityId);
  state.clusters.set(clusterId, members);
}

function auditChanges(
  state: TopologyState,
  event: Extract<TelemetryEvent, { type: "policy_mutation" }>,
): void {
  const rollback = event.kind === "rollback";
  for (const change of event.changes) {
    audit(state, {
      ts: event.ts,
      type: rollback ? "rollback" : "policy_mutation",
      flag: change.target,
      previous: change.before,
      next: change.after,
      actor: event.actor,
      mutationId: event.mutationId,
      reversible: !rollback,
      result: rollback ? "restored" : "applied",
      description: rollback
        ? `Restored ${change.target}`
        : `Changed ${change.target} by ${event.actor}`,
      changes: event.changes,
    });
  }
  if (rollback) {
    // A rollback event carries its own mutation id; mark the newest still-open
    // forward mutation as closed so the control disables immediately.
    for (const entry of state.audit) {
      if (entry.type === "policy_mutation" && entry.reversible && entry.mutationId) {
        state.closedMutations.add(entry.mutationId);
        break;
      }
    }
  }
}

function applyRequest(
  state: TopologyState,
  event: Extract<TelemetryEvent, { type: "request" }>,
): void {
  const previous = state.nodes.get(event.identityId);
  state.nodes.set(event.identityId, {
    identityId: event.identityId,
    clusterId: event.clusterId ?? previous?.clusterId,
    mode: event.defense_mode,
    allowLateralExec: event.allow_lateral_exec,
    endpoint: event.endpoint,
    status: event.status,
    lastSeen: event.ts,
  });

  if (event.clusterId) {
    addToCluster(state, event.clusterId, event.identityId);
  } else {
    removeFromCluster(state, event.identityId);
    const node = state.nodes.get(event.identityId);
    if (node) delete node.clusterId;
  }

  const severed = !event.allow_lateral_exec || event.defense_mode === "quarantine";
  if (severed) state.severedEdges.add(event.identityId);
  else state.severedEdges.delete(event.identityId);

  audit(state, {
    ts: event.ts,
    type: "flag_evaluation",
    identityId: event.identityId,
    clusterId: event.clusterId,
    flag: "defense_mode",
    previous: previous?.mode,
    next: event.defense_mode,
    result: `${event.route} ${event.status}`,
    description: `${event.identityId} -> ${event.defense_mode} (${event.route}, ${event.status})`,
  });
}

function applyEvent(state: TopologyState, event: ReducerEvent): void {
  if (event.type === "metrics") {
    state.metrics = { ...state.metrics, ...event.metrics };
    return;
  }
  if (event.type === "stream_status") {
    state.connected = event.status === "connected";
    state.stale = event.status === "disconnected";
    return;
  }

  switch (event.type) {
    case "request":
      applyRequest(state, event);
      return;
    case "canary_alert":
      audit(state, {
        ts: event.ts,
        type: "canary_alert",
        identityId: event.identityId,
        clusterId: event.clusterId,
        result: `canary_${event.matchType}`,
        description: `Canary ${event.matchType} from ${event.identityId} (${event.token})`,
      });
      return;
    case "policy_mutation":
      auditChanges(state, event);
      return;
    case "mutation_failed":
      audit(state, {
        ts: event.ts,
        type: "mutation_failed",
        clusterId: event.clusterId,
        result: "failed",
        description: `Mutation failed: ${event.attempted}`,
      });
      return;
    case "hitl_pending":
      audit(state, {
        ts: event.ts,
        type: "hitl_pending",
        clusterId: event.clusterId,
        mutationId: event.mutationId,
        reversible: false,
        result: "awaiting_approval",
        description: `Awaiting approval for ${event.changes.length} change(s)`,
        changes: event.changes,
      });
      return;
    case "hitl_resolved":
      audit(state, {
        ts: event.ts,
        type: "hitl_resolved",
        mutationId: event.mutationId,
        reversible: false,
        result: event.decision,
        description: `Proposal ${event.decision}`,
      });
      return;
    case "diagnosis":
      audit(state, {
        ts: event.ts,
        type: "diagnosis",
        clusterId: event.clusterId,
        result: event.forwarded ? "forwarded" : "handled",
        description: `Diagnosis ${event.attackClass}${event.forwarded ? " (forwarded)" : ""}`,
      });
      return;
    case "infection":
      audit(state, {
        ts: event.ts,
        type: "infection",
        result: "infected",
        description: `${event.agent} infected${event.source ? ` from ${event.source}` : ""}`,
      });
      return;
    case "cluster_alert":
      return;
    case "evaluation_failed":
    case "flag_validation_failed":
    case "trait_computation_failed":
    case "honeypot_failed":
    case "refresh_failed":
      audit(state, {
        ts: event.ts,
        type: "flag_evaluation",
        identityId: "identityId" in event ? event.identityId : undefined,
        result: "error",
        description:
          "flag" in event
            ? `${event.type}: ${event.flag}`
            : `${event.type}${"reason" in event ? `: ${event.reason}` : ""}`,
      });
      return;
    default:
      return;
  }
}

export function reduce(state: TopologyState, event: ReducerEvent): TopologyState {
  const next = cloneState(state);
  applyEvent(next, event);
  return next;
}

export function hasReversibleMutation(state: TopologyState): boolean {
  return state.audit.some(
    (entry) =>
      entry.type === "policy_mutation" &&
      entry.reversible &&
      typeof entry.mutationId === "string" &&
      !state.closedMutations.has(entry.mutationId),
  );
}

export function latestMutationId(state: TopologyState): string | undefined {
  return state.audit.find(
    (entry) =>
      entry.type === "policy_mutation" &&
      entry.reversible &&
      typeof entry.mutationId === "string" &&
      !state.closedMutations.has(entry.mutationId),
  )?.mutationId;
}

export function groupedClusters(state: TopologyState): Array<{ clusterId: string; identityIds: string[] }> {
  return [...state.clusters.entries()]
    .map(([clusterId, members]) => ({ clusterId, identityIds: [...members].sort() }))
    .sort((a, b) => a.clusterId.localeCompare(b.clusterId));
}

export function identitiesByVisual(state: TopologyState, target: "production" | "honeypot"): IdentityNode[] {
  return [...state.nodes.values()]
    .filter((node) => nodeVisual(node.mode, node.allowLateralExec).target === target)
    .sort((a, b) => a.identityId.localeCompare(b.identityId));
}
