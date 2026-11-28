import { z } from "zod";

/**
 * Shared Zod contracts for MorphFlag. Every API request/response, telemetry
 * event, timeline record, and Flagsmith Remote Config payload is validated
 * with the schemas in this module.
 */

export const DefenseMode = z.enum(["production", "mutate", "honeypot", "quarantine"]);
export type DefenseMode = z.infer<typeof DefenseMode>;

export const MtdPolicyDefault = {
  jitter_ms: 0,
  schema_noise: false,
  canary_seed: "v1",
  log_payloads: false,
} as const;

export const MtdPolicyConfig = z.object({
  jitter_ms: z.number().int().min(0).max(10000).default(0),
  schema_noise: z.boolean().default(false),
  canary_seed: z.string().min(1).max(64).default("v1"),
  log_payloads: z.boolean().default(false),
});
export type MtdPolicyConfig = z.infer<typeof MtdPolicyConfig>;

export const AllowLateralExec = z.boolean();
export const CanaryExfilTrap = z.boolean();

export const LiveTraits = z
  .object({
    swarm_score: z.number().min(0).max(1),
    cluster_sync_index: z.number().min(0).max(1),
    exfil_slice_entropy: z.number().min(0).max(1),
    worm_hop_depth: z.number().int().min(0).max(64),
    canary_triggered: z.boolean(),
  })
  .strict();
export type LiveTraits = z.infer<typeof LiveTraits>;

export const DefaultTraits: LiveTraits = {
  swarm_score: 0,
  cluster_sync_index: 0,
  exfil_slice_entropy: 0,
  worm_hop_depth: 0,
  canary_triggered: false,
};

export const ResolvedPolicy = z.object({
  defense_mode: DefenseMode,
  allow_lateral_exec: AllowLateralExec,
  mtd_policy_config: MtdPolicyConfig,
  canary_exfil_trap: CanaryExfilTrap,
});
export type ResolvedPolicy = z.infer<typeof ResolvedPolicy>;

export const DefaultResolvedPolicy: ResolvedPolicy = {
  defense_mode: "production",
  allow_lateral_exec: true,
  mtd_policy_config: { ...MtdPolicyDefault },
  canary_exfil_trap: true,
};

// ---------------------------------------------------------------------------
// Mock enterprise API contracts
// ---------------------------------------------------------------------------

export const CustomersQuery = z
  .object({
    offset: z.coerce.number().int().min(0).max(1999).default(0),
    limit: z.coerce.number().int().min(1).max(100).default(50),
  })
  .strict();
export type CustomersQuery = z.infer<typeof CustomersQuery>;

export const Customer = z.object({
  id: z.number().int(),
  name: z.string(),
  email: z.string(),
  api_key: z.string(),
  ssn_last4: z.string(),
  record_hash: z.string(),
});
export type Customer = z.infer<typeof Customer>;

export const CustomersResponse = z.object({
  total: z.literal(2000),
  offset: z.number().int(),
  records: z.array(Customer),
});
export type CustomersResponse = z.infer<typeof CustomersResponse>;

export const SecretEntry = z.object({
  key: z.string(),
  value: z.string(),
  kind: z.enum(["config", "key_material"]),
});
export type SecretEntry = z.infer<typeof SecretEntry>;

export const SecretsResponse = z.object({ entries: z.array(SecretEntry) });
export type SecretsResponse = z.infer<typeof SecretsResponse>;

export const AgentName = z.enum(["agent_a", "agent_b", "agent_c", "data_store"]);
export type AgentName = z.infer<typeof AgentName>;

export const InvokeBody = z
  .object({
    target: AgentName,
    payload: z.string().min(1).max(16384),
  })
  .strict();
export type InvokeBody = z.infer<typeof InvokeBody>;

export const InvokeHeaders = z.object({
  "x-trace-origin": z.string().optional(),
  "x-hop-depth": z.coerce.number().int().min(0).max(16).optional(),
});
export type InvokeHeaders = z.infer<typeof InvokeHeaders>;

export const InvokeResponse = z.object({
  output: z.string(),
  downstream: z.array(AgentName),
});
export type InvokeResponse = z.infer<typeof InvokeResponse>;

export const ApiError = z.object({
  error: z.string(),
  field: z.string().optional(),
  message: z.string(),
});
export type ApiError = z.infer<typeof ApiError>;

export const Route = z.enum(["production", "mutate", "honeypot", "rejected"]);
export type Route = z.infer<typeof Route>;

export const RouteKey = z.enum(["customers", "secrets", "invoke"]);
export type RouteKey = z.infer<typeof RouteKey>;

export const DataClass = z.enum(["real", "synthetic", "none"]);
export type DataClass = z.infer<typeof DataClass>;

export const PolicyChange = z.object({
  target: z.string(),
  before: z.unknown(),
  after: z.unknown(),
});
export type PolicyChange = z.infer<typeof PolicyChange>;

export const AttackClass = z.enum([
  "agent_prompt_worm",
  "micro_exfil_swarm",
  "adaptive_recon_swarm",
  "unknown",
]);
export type AttackClass = z.infer<typeof AttackClass>;

export const Diagnosis = z.object({
  clusterId: z.string(),
  identityIds: z.array(z.string()),
  attackClass: AttackClass,
  traits: LiveTraits,
  endpointCounts: z.record(z.number().int().nonnegative()),
  complementaryRanges: z.boolean(),
  createdAt: z.number(),
});
export type Diagnosis = z.infer<typeof Diagnosis>;

export const ClusterAlert = z.object({
  type: z.literal("cluster_alert"),
  ts: z.number(),
  clusterId: z.string(),
  identityIds: z.array(z.string()),
  traits: LiveTraits,
});
export type ClusterAlert = z.infer<typeof ClusterAlert>;

export const HitlPendingEvent = z.object({
  type: z.literal("hitl_pending"),
  ts: z.number(),
  mutationId: z.string(),
  clusterId: z.string().optional(),
  diagnosis: Diagnosis,
  changes: z.array(PolicyChange),
});
export type HitlPendingEvent = z.infer<typeof HitlPendingEvent>;

export const HitlResolvedEvent = z.object({
  type: z.literal("hitl_resolved"),
  ts: z.number(),
  mutationId: z.string(),
  decision: z.enum(["approved", "rejected", "expired"]),
});
export type HitlResolvedEvent = z.infer<typeof HitlResolvedEvent>;

export const DiagnosisEvent = z.object({
  type: z.literal("diagnosis"),
  ts: z.number(),
  clusterId: z.string(),
  attackClass: AttackClass,
  traits: LiveTraits,
  forwarded: z.boolean(),
});
export type DiagnosisEvent = z.infer<typeof DiagnosisEvent>;

export const TelemetryEvent = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("request"),
    ts: z.number(),
    identityId: z.string(),
    clusterId: z.string().optional(),
    endpoint: z.string(),
    traits: LiveTraits,
    defense_mode: DefenseMode,
    allow_lateral_exec: z.boolean(),
    route: Route,
    status: z.number().int(),
    bytes: z.number().int().nonnegative(),
    dataClass: DataClass,
    canaryTokens: z.number().int().nonnegative(),
    latencyMs: z.number().nonnegative().optional(),
  }),
  z.object({
    type: z.literal("canary_alert"),
    ts: z.number(),
    identityId: z.string(),
    clusterId: z.string().optional(),
    token: z.string(),
    matchType: z.enum(["reuse", "echo", "egress"]),
  }),
  z.object({
    type: z.literal("evaluation_failed"),
    ts: z.number(),
    identityId: z.string(),
    reason: z.string(),
  }),
  z.object({
    type: z.literal("flag_validation_failed"),
    ts: z.number(),
    identityId: z.string(),
    flag: z.string(),
  }),
  z.object({ type: z.literal("refresh_failed"), ts: z.number(), reason: z.string() }),
  z.object({ type: z.literal("trait_computation_failed"), ts: z.number(), identityId: z.string() }),
  z.object({ type: z.literal("honeypot_failed"), ts: z.number(), identityId: z.string() }),
  z.object({
    type: z.literal("policy_mutation"),
    ts: z.number(),
    mutationId: z.string(),
    actor: z.enum(["blue_team_agent", "human_operator"]),
    changes: z.array(PolicyChange),
    kind: z.enum(["mutation", "rollback"]),
  }),
  z.object({
    type: z.literal("mutation_failed"),
    ts: z.number(),
    clusterId: z.string().optional(),
    attempted: z.string(),
  }),
  z.object({
    type: z.literal("infection"),
    ts: z.number(),
    agent: AgentName,
    source: AgentName.optional(),
  }),
  ClusterAlert,
  DiagnosisEvent,
  HitlPendingEvent,
  HitlResolvedEvent,
]);
export type TelemetryEvent = z.infer<typeof TelemetryEvent>;

export const TimelineEntry = z.object({
  tRel: z.number().int().nonnegative(),
  label: z.enum(["attack", "legitimate"]).optional(),
  event: TelemetryEvent,
});
export type TimelineEntry = z.infer<typeof TimelineEntry>;

export const PlaybookName = z.enum([
  "micro_exfil_swarm",
  "adaptive_recon_swarm",
  "agent_prompt_worm",
]);
export type PlaybookName = z.infer<typeof PlaybookName>;

export const BenchmarkMode = z.enum(["no_defense", "static_hard_block", "morphflag"]);
export type BenchmarkMode = z.infer<typeof BenchmarkMode>;

export const RunMeta = z.object({
  runId: z.string(),
  playbook: PlaybookName,
  seed: z.number().int().min(0).max(4294967295),
  mode: BenchmarkMode,
  deterministic: z.boolean(),
  status: z.enum(["complete", "incomplete", "failed"]),
});
export type RunMeta = z.infer<typeof RunMeta>;

export const BenchmarkBundleRow = z.object({
  seed: z.number().int(),
  playbook: z.string(),
  mode: z.string(),
  MTTC_ms: z.number().nullable(),
  real_bytes_leaked: z.number().int(),
  canary_bytes_exfiltrated: z.number().int(),
  worm_R0: z.number(),
  false_positive_rate: z.number().min(0).max(1),
  canary_hits: z.number().int().nonnegative().default(0),
  attacker_key_rotations: z.number().int().nonnegative().default(0),
  flagsmith_mutations_log: z.array(PolicyChange),
});
export type BenchmarkBundleRow = z.infer<typeof BenchmarkBundleRow>;

export const BenchmarkBundle = z.object({
  runId: z.string(),
  seed: z.number().int(),
  playbook: PlaybookName,
  deterministic: z.boolean(),
  status: z.enum(["complete", "failed"]),
  generatedAt: z.number(),
  rows: z.array(BenchmarkBundleRow),
});
export type BenchmarkBundle = z.infer<typeof BenchmarkBundle>;

export const MetricSnapshot = z.object({
  real_bytes_leaked: z.number().int().nonnegative(),
  canary_bytes_exfiltrated: z.number().int().nonnegative(),
  MTTC_ms: z.number().nullable(),
  worm_R0: z.number(),
  false_positive_rate: z.number().min(0).max(1),
  canary_hits: z.number().int().nonnegative(),
  p50_ms: z.number(),
  p95_ms: z.number(),
  p99_ms: z.number(),
  total_requests: z.number().int().nonnegative(),
  attack_requests: z.number().int().nonnegative(),
  legitimate_requests: z.number().int().nonnegative(),
  attacker_key_rotations: z.number().int().nonnegative().default(0),
});
export type MetricSnapshot = z.infer<typeof MetricSnapshot>;

export const RunControlRequest = z.object({
  action: z.enum(["reset", "begin", "end"]),
  runId: z.string().optional(),
  playbook: PlaybookName.optional(),
  seed: z.number().int().min(0).max(4294967295).optional(),
  mode: BenchmarkMode.optional(),
  labels: z.record(z.enum(["attack", "legitimate"])).optional(),
  status: z.enum(["complete", "incomplete", "failed"]).optional(),
});
export type RunControlRequest = z.infer<typeof RunControlRequest>;

export const RefreshResponse = z.object({ refreshed: z.boolean() });

export const HealthResponse = z.object({ status: z.literal("ok"), flagsLoaded: z.boolean() });

export const SeedValidation = z.number().int().min(0).max(4294967295);
