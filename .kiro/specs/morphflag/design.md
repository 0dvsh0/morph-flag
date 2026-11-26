# Design Document

## Overview

MorphFlag is a TypeScript monorepo that turns self-hosted Flagsmith into the policy plane of a Moving-Target Defense (MTD) and AI swarm containment system. The design rests on one split:

- **Signal** is computed in-process by the Swarm Correlator from the last 30 seconds of request telemetry. It is passed inline as traits on every call to `flagsmith.getIdentityFlags(identityId, liveTraits)`.
- **Policy** (thresholds, defense tiers, jitter, canary seed, kill-switch) lives only in Flagsmith Segments and Remote Config. The Flagsmith Server-Side SDK evaluates it locally in Local Evaluation Mode, with no network call per request.

No source file in Defense_Core or the SDK contains `0.40`, `0.72`, or `2` as a trait threshold, and no code maps traits to a tier. Code reads `defense_mode`, `allow_lateral_exec`, and `mtd_policy_config` and applies them. Editing a Segment in the Flagsmith UI changes runtime behavior within one poll interval (2 to 3 seconds) or immediately via the `/internal/refresh-flags` hook.

### Research Findings

Key facts that shape the design (content rephrased from the Flagsmith documentation, see [Flagsmith Node.js SDK](https://docs.flagsmith.com/clients/server-side) and [Local Evaluation](https://docs.flagsmith.com/clients/server-side#local-evaluation-mode)):

- In Local Evaluation Mode the Node SDK downloads the Environment Document using a server-side Environment Key and evaluates segments and overrides in process. It polls at `environmentRefreshIntervalSeconds`. The SDK requires `enableLocalEvaluation: true`.
- Local Evaluation does not read traits stored in the Flagsmith database. Traits must be passed in the call. This is why the Correlator supplies live traits inline, and it matches the requirement that persisted traits are never read.
- Segment overrides are evaluated by priority, lowest number first, and the first matching segment that overrides a given feature wins, per feature. This gives the per-feature precedence needed for requirement 12.5 (`defense_mode` from the canary segment, `allow_lateral_exec` from the worm segment).
- Real-time streaming is an Enterprise feature, so the design uses polling plus a push hook.
- The Flagsmith Management API exposes projects, environments, features, feature states, segments, and an audit log. The Blue-Team Agent and Bootstrap_Script use it with an admin API token. The Environment Key is a separate server-side key.

Design decisions that follow:

| Decision | Rationale |
|---|---|
| Fastify plugin in `packages/morphflag-sdk` | One `register()` call, no handler changes (Req 4.1). Uses `onRequest`/`preHandler`/`onSend` hooks. |
| Correlator is in-process in Defense_Core | Microsecond access to the 30 s window, no network hop, keeps p95 overhead under 2 ms. |
| Honeypot is a pure function of `(endpoint, params, seed)` | Determinism by construction (Req 10.3, 10.8). Seeded PRNG (mulberry32 over a 32-bit FNV-1a hash). |
| Scoring functions are pure and separate from I/O | Enables property-based testing of the correlator and metrics. |
| Metrics are folds over the event timeline | Reproducibility and recomputability (Req 19.4). |
| Hard Block exists only in Benchmark_Lab | It is a baseline, not a Flagsmith `defense_mode` variant (Req 18.6). |
| Fail-open to Flagsmith defaults | Evaluation failure must never harm legitimate traffic (Req 4.8, 7.5). |

## Architecture

### Monorepo Layout

```
/
  docker-compose.yml
  README.md
  scripts/bootstrap-flagsmith.ts
  packages/morphflag-sdk/        # Fastify plugin, Zod schemas, policy resolver, honeypot, overlay
  apps/defense-core/             # Fastify server, mock APIs, correlator, telemetry, refresh hook
  apps/swarm-sim/                # Playbooks, scripted runner, LLM runner, benchmark orchestrator
  apps/war-room/                 # Next.js App Router UI
```

### System Context

```mermaid
flowchart LR
  subgraph Compose[docker compose network]
    PG[(Postgres)] --- FS[Flagsmith API + UI]
    RD[(Redis)] --- FS
    BS[bootstrap-flagsmith.ts] -->|Management API| FS
    subgraph DC[defense-core]
      MW[Enforcement Middleware<br/>morphflag-sdk]
      COR[Swarm Correlator]
      HP[Shadow Honeypot]
      PROD[Production handlers]
      TEL[Telemetry bus + SSE]
      REF[/internal/refresh-flags/]
      BT[Blue-Team Agent]
    end
    SIM[swarm-sim] -->|HTTP with API keys| MW
    MW <--> COR
    MW -->|production / mutate| PROD
    MW -->|honeypot| HP
    MW -. Local Evaluation .-> SDK[(Env Document in memory)]
    SDK -. poll 2-3 s .-> FS
    BT -->|Management API / MCP| FS
    BT --> REF
    COR --> TEL
    MW --> TEL
    TEL -->|SSE| WR[war-room]
    WR -->|rollback / HITL approve| BT
    BS --> |Environment Key| DC
  end
```

### Per-Request Flow

```mermaid
sequenceDiagram
  participant C as Client (NHI)
  participant M as Middleware
  participant K as Correlator
  participant F as Flagsmith SDK (local)
  participant H as Handler / Honeypot
  participant T as Telemetry
  C->>M: request + credential
  M->>M: Resolve NHI id (401 if missing)
  M->>M: Zod-validate request (400 on failure)
  M->>K: observe(request) and getTraits(id)
  K-->>M: LiveTraits (5 fields)
  M->>F: getIdentityFlags(id, traits)
  F-->>M: defense_mode, allow_lateral_exec, mtd_policy_config
  M->>M: Zod-validate flag values (default on failure)
  alt production
    M->>H: production handler (no mutation)
  else mutate
    M->>H: production handler, then schema noise + jitter
  else honeypot
    M->>H: honeypot generate(seed)
  else quarantine or allow_lateral_exec=false on invoke
    M-->>C: lateral execution disabled
  end
  M->>T: TelemetryEvent
  M-->>C: response
```

### Local-Evaluation Signal-vs-Policy Flow

```mermaid
flowchart TB
  subgraph Signal[Signal: code, per request]
    W[30 s sliding window] --> TR[LiveTraits:<br/>swarm_score, cluster_sync_index,<br/>exfil_slice_entropy, worm_hop_depth,<br/>canary_triggered]
  end
  subgraph Policy[Policy: Flagsmith only]
    ED[Environment Document<br/>segments, overrides, defaults]
  end
  TR -->|traits arg| EV[getIdentityFlags id, traits<br/>local evaluation]
  ED --> EV
  EV --> FL[defense_mode<br/>allow_lateral_exec<br/>mtd_policy_config<br/>canary_exfil_trap]
  FL --> ACT[Tier action: apply flags, never compare traits]
```

Segment resolution table (priority 1 is evaluated first; a feature takes its value from the first matching Segment that overrides it):

| Priority | Segment | Rule | Overrides |
|---|---|---|---|
| 1 | `Confirmed_Swarm_Canary_Hit` | `canary_triggered == true` | `defense_mode=honeypot`, `mtd_policy_config={jitter_ms:180, schema_noise:true, canary_seed:"trap_alpha", log_payloads:true}` |
| 2 | `Worm_Propagation_Detected` | `worm_hop_depth >= 2` | `allow_lateral_exec=false`, `defense_mode=quarantine` |
| 3 | `High_Confidence_Swarm` | `swarm_score >= 0.72` | `defense_mode=honeypot` |
| 4 | `Suspect_Moving_Target` | `swarm_score >= 0.40` | `defense_mode=mutate`, `mtd_policy_config={jitter_ms:120, schema_noise:true}` |

Because feature overrides are resolved per feature, a request with `canary_triggered=true`, `worm_hop_depth=2`, `swarm_score=0.80` resolves `defense_mode=honeypot` (priority 1) and `allow_lateral_exec=false` (priority 2).

Note on requirement 10.5 and 12.1: a swarm at `swarm_score >= 0.72` with `worm_hop_depth >= 2` matches both priority 2 and priority 3. Priority 2 wins for `defense_mode`, giving `quarantine`. This is consistent with the stated precedence.

## Components and Interfaces

### 1. Bootstrap_Script (`scripts/bootstrap-flagsmith.ts`)

Idempotent reconcile against the Flagsmith Management API.

```ts
interface BootstrapConfig {
  baseUrl: string;            // FLAGSMITH_API_URL
  adminToken: string;         // FLAGSMITH_ADMIN_TOKEN (never printed)
  projectName: "MorphFlag";
  envName: string;            // "Development"
  maxAttempts: 30; intervalMs: 2000;
}
function bootstrap(cfg: BootstrapConfig): Promise<{ projectName: string; envName: string; envKey: string }>;
```

Algorithm: `waitForApi` (30 attempts, 2 s) → `authCheck` (fail before any write on 401/403 or missing token) → `upsertProject` → `upsertEnvironment` → `upsertFeature` ×4 (create if absent by name, otherwise PUT defaults and variants) → `upsertSegment` ×4 (match by name inside project, replace rules) → `upsertSegmentOverrides` with explicit priorities 1..4 → print project, env name, env key → exit 0. Any failure after auth stops, names the entity, exits non-zero, and leaves prior entities in place. Lookups are by name within the project, so repeated runs update in place and never create duplicates. In `docker-compose.yml` the bootstrap runs as a one-shot service with `depends_on: flagsmith: service_healthy`, writes the Environment Key to a shared volume file, and defense-core uses `depends_on: bootstrap: service_completed_successfully` and reads the key from that file. A bootstrap non-zero exit blocks defense-core and war-room from starting.

### 2. `packages/morphflag-sdk`

Public surface:

```ts
export const morphflagPlugin: FastifyPluginAsync<MorphflagOptions>;
export interface MorphflagOptions {
  environmentKey: string;
  refreshIntervalSeconds: number;            // 2..3
  traitProvider: TraitProvider;               // Correlator adapter
  identityResolver: (req: FastifyRequest) => string | undefined;
  honeypot: HoneypotEngine;
  telemetry: TelemetrySink;
  schemaRegistry: Record<RouteKey, { request: ZodTypeAny; response: ZodTypeAny }>;
  canaryTripwire: CanaryTripwire;
  flagsmithClient?: FlagsmithLike;            // injectable for tests
}
export interface TraitProvider {
  observe(e: RequestObservation): void;
  getTraits(identityId: string, now: number): LiveTraits;   // never throws, see Error Handling
}
export interface PolicyResolver {
  resolve(identityId: string, traits: LiveTraits): ResolvedPolicy; // sync, falls back to defaults
  refresh(): Promise<void>;                                         // forced re-fetch, 2000 ms timeout
}
```

Components inside the SDK:

- **PolicyResolver**: wraps the Flagsmith SDK (`enableLocalEvaluation: true`, `environmentRefreshIntervalSeconds` 2 to 3, no streaming). Calls `getIdentityFlags(identityId, traits)`, extracts the four flag values, validates each against its Zod schema, substitutes defaults on failure, and emits `flag_validation_failed` or `evaluation_failed` telemetry. It contains no threshold constants.
- **EnforcementMiddleware**: Fastify `onRequest` + `preHandler` + `onSend` hooks. Order: identity → request validation → trait fetch → resolve → tier dispatch → telemetry. `production` mode takes a fast path that touches only the resolve and telemetry enqueue (no clone, no mutation, no timers).
- **SchemaMutator** (`mutate`): applies `schema_noise` to a validated response object so that the result still passes the response Zod schema but differs from production (see Data Models, mutation rules). Applies jitter `rand(0..jitter_ms)` using a non-seeded `Math.random`-class source for production traffic and a seeded source when the run supplies a seed.
- **HoneypotEngine**: pure generator `generate(endpoint, params, seedKey, canarySeed) → { status, headers, body, canaryTokens }`.
- **CanaryTripwire**: scans path, query, headers, and body (recursively for JSON) against the issued-token index while `canary_exfil_trap` is true.
- **LateralExecGuard**: for `POST /api/agents/invoke`, rejects with `403 lateral_exec_disabled` when `allow_lateral_exec` is false, before any agent code runs.

### 3. Defense_Core (`apps/defense-core`)

- Fastify server with `GET /api/customers`, `GET /api/secrets`, `POST /api/agents/invoke`, `POST /internal/refresh-flags`, `GET /telemetry/stream` (SSE), `GET /telemetry/metrics`, `POST /sim/runs` (run control for the benchmark: reset, begin, end), and `/healthz`.
- **Identity resolution**: `Authorization: Bearer <key>` or `x-api-key` → NHI id (key id hash); `x-agent-session` for agent sessions. No credential → `401 missing_identity` with no data.
- **Production handlers**: `CustomerStore` (2,000 records generated by a fixed-seed PRNG at boot, so identical across restarts), `SecretStore`, `AgentMesh`.
- **AgentMesh**: agents `agent_a`, `agent_b`, `agent_c`, `data_store`. Each is a deterministic tool-using stub that may call the next agent via an internal `POST /api/agents/invoke` (through the full middleware stack, so hop headers and kill-switch apply). The mesh sets `x-trace-origin` (kept or set to the request id) and `x-hop-depth` (+1 or 1). `infected` state is recorded per run for `worm_R0`.
- **Refresh hook**: accepts only requests whose remote address is in the compose network CIDR (configurable `INTERNAL_CIDRS`, default RFC1918 plus loopback) and carries the `x-internal-token`. Calls `PolicyResolver.refresh()` with a 2000 ms timeout; replies `200 {refreshed:true}` or `502 {refreshed:false}` and keeps the last good document.
- **TelemetryBus**: in-memory pub/sub, bounded ring buffer (10,000 events), SSE fan-out, and the run `EventTimeline` writer.

### 4. Swarm Correlator

```ts
interface Correlator extends TraitProvider {
  markCanary(clusterId: string | undefined, identityId: string, match: CanaryMatch): void;
  resetRun(): void;                       // clears window, clusters, canary state, byte counters
  clusterOf(identityId: string): string | undefined;
}
```

State: a per-identity deque of `RequestObservation` (`t`, `identityId`, `endpoint`, `offset?`, `limit?`, `traceOrigin?`, `hopDepth?`, `payloadNgrams?`), an identity→cluster map, and a cluster→`canaryTriggered` set (sticky until `resetRun`). Observations older than `now - 30000 ms` are evicted at every evaluation. Only in-memory state is used.

#### Algorithms

All functions are pure over `(window, identityId, now)`.

**Endpoint vector and cosine.** For identity `i`, `v_i` is the count vector over endpoint keys (method + path + normalized query shape) in the window. `cos(a,b) = a·b / (|a||b|)`, defined as 0 when either norm is 0.

**Inter-arrival clustering** `clusterTightness(i, others)`: let the request timestamps of `i` and each other identity `j` be sorted. For each request of `i`, find the nearest request time of any other identity; let `d` be that gap in ms. `tight = mean(max(0, 1 - d / W_sync))` with `W_sync = 2000 ms` (an implementation constant of the signal computation, not a policy threshold). Result in [0,1].

**swarm_score**:

```
others = distinct identities with >=1 request in window, excluding i
if others is empty or i has no requests: return 0.0
sim = weighted mean over j in others of cos(v_i, v_j) weighted by |v_j|, then
      take the mean of the top-k (k = 5) values to resist dilution by unrelated legitimate users
swarm_score = clamp01( sim * tight_all )    // tight_all = clusterTightness(i, others)
```

Legitimate users issue irregular, unrelated requests, so `tight` and cosine stay low. Coordinated agents hit the same endpoint in near-lockstep, so both are high. Coefficients are calibrated by the M2 playbook test (Req 6.10); they are signal-shaping constants, not decision thresholds.

**exfil_slice_entropy**: take the paginated/ID-range requests in the window as intervals `[offset, offset+limit)` tagged by identity. If fewer than 2 distinct identities, return 0.0. Merge intervals; let `U` be the union length, `S` the sum of individual lengths, `span = max_end - min_start`. Then

```
disjointness = U / S               // 1 when slices do not overlap
contiguity   = U / span            // 1 when the union has no gaps
identitySpread = 1 - sum(p_k^2)    // Gini-style diversity of identities by covered length, normalized by (1 - 1/n)
exfil_slice_entropy = clamp01(disjointness * contiguity * normalizedSpread)
```

**worm_hop_depth**: for an agent-to-agent call, `lineageDepth` = the valid `x-hop-depth` (integer 0..64) or, when missing/malformed, the count of calls in the window sharing the same valid `x-trace-origin` (the chain length so far). `similarityDepth` = length of the longest chain of calls in the window ordered by time whose consecutive payload n-gram (character 3-gram) Jaccard similarity is ≥ the module's similarity constant (0.8) plus one. `worm_hop_depth = clamp(max(lineageDepth, similarityDepth), 0, 64)`. A call with no upstream lineage and no similar prior payload has depth 0. A defective header never lowers the result below the depth derived from the other signals and never causes rejection.

**Clustering**: build an undirected graph over identities in the window; add an edge `(i,j)` when `cos(v_i,v_j) >= edgeCos` and `tight(i,j) >= edgeTight` (grouping constants). Connected components of size ≥ 2 are clusters. Cluster ids are stable: a component inherits the id of the existing cluster with the largest member overlap; if two active members remain, the id is unchanged; otherwise a new id `cl_<hash(sorted-first-member, firstSeen)>` is issued. Identities in no component get no id.

**cluster_sync_index**: for identity `i` in a cluster, mean of `clusterTightness` among cluster members only; 0.0 if unclustered.

**canary_triggered**: `true` iff the identity's cluster (or the identity itself when it has none) is in the sticky canary set. It stays true until `resetRun`, even after window eviction.

### 5. Shadow Honeypot

```ts
interface HoneypotEngine {
  generate(input: {
    endpoint: RouteKey; query: unknown; body: unknown;
    seedKey: string;            // swarm_cluster_id, or NHI id when unclustered
    canarySeed: string;         // from mtd_policy_config
  }): HoneypotResponse;
}
```

Determinism: `seed = fnv1a32(seedKey + "|" + canarySeed + "|" + endpoint + "|" + canonicalJson(params))`. Records are derived from `mulberry32(seed ^ recordIndex)`, so overlapping pages for the same cluster return the same record at the same index. Canary tokens are `cnry_<base32(hmac_sha256(serverSecret, clusterOrIdentity|canarySeed|recordIndex|field))[0:16]>`, embedded in the email local-part, `api_key`, or `record_hash` field of every record, and registered in a `CanaryIndex` (`token → { seedKey, clusterId?, identityId }`). The registry is read-only during request handling by the tripwire. Response shape, status codes, and header names come from the same route schemas as production, via `schemaRegistry`, and latency is matched by sampling the recorded production latency distribution per endpoint (`LatencyModel`) and adding `jitter_ms`. Validation errors are produced by the same validator, so error status codes match. No production record is ever read by the honeypot code path (`real_bytes_leaked = 0`).

### 6. Blue-Team Agent

```ts
interface BlueTeamAgent {
  onAlert(alert: ClusterAlert | CanaryAlert): Promise<void>;
  approve(mutationId: string): Promise<void>;
  reject(mutationId: string): Promise<void>;
  rollback(): Promise<RollbackResult>;
  setHitl(enabled: boolean): void;
}
function diagnose(alert: ClusterAlert, windowStats: ClusterWindowStats): Diagnosis;       // pure
function planMutation(d: Diagnosis, policy: PolicySnapshot): PolicyMutation | null;      // pure
```

Pipeline: `onAlert` (receive ≤ 1 s from emission) → `diagnose` (≤ 2 s) → `planMutation` → HITL gate (pending for ≤ 120 s) → `applyMutation` → `refresh hook` → audit entries. `diagnose` follows the precedence in Req 15.2 (`worm_hop_depth >= 2` is read from the alert's traits, because the agent classifies, not defends). `planMutation` mapping:

- `agent_prompt_worm`: set `allow_lateral_exec=false` as identity overrides for the cluster's identities.
- canary trigger: replace `canary_seed` in the `Confirmed_Swarm_Canary_Hit` override with a fresh value that differs from the current one.
- `micro_exfil_swarm` / `adaptive_recon_swarm`: `new = max(0.30, old - step)` with `step ≤ 0.05`, constrained so `High_Confidence_Swarm` threshold stays strictly greater than `Suspect_Moving_Target` threshold; if the constraint cannot be met, no mutation is planned and the diagnosis is forwarded.
- `unknown`: no mutation; forward the diagnosis to the War_Room.

**Rollback**: every applied mutation is stored as a `MutationRecord { id, ts, actor, changes: [{ target, before, after }], rolledBack }` in a LIFO stack. `rollback()` takes the most recent record with `rolledBack=false`, writes all `before` values through one batched Management API sequence, and on any failure compensates by re-applying the `after` values already reverted so no partial state remains. It then triggers the refresh hook and appends a rollback entry. With no eligible record it returns `{ status: "nothing_to_rollback" }` and changes nothing. Management API / MCP calls use a 5 s timeout and 3 total attempts; failure aborts with compensation and emits `mutation_failed` with `swarm_cluster_id` and the attempted mutation. A successful mutation response triggers the refresh hook within 500 ms.

### 7. Red-Team Swarm Simulator (`apps/swarm-sim`)

```ts
interface Playbook { name: PlaybookName; plan(seed: number): ScriptedRequest[] /* with relative schedule */ }
interface Runner { run(plan: ScriptedPlan, target: string, timeline: EventTimeline): Promise<RunResult> }
```

- A seeded PRNG (`mulberry32(seed)`) is the sole randomness source; the same `(playbook, seed)` yields the same ordered request list with labels.
- **ScriptedRunner** (default) calls only Defense_Core. **LlmRunner** (opt-in) calls an OpenAI-compatible endpoint (30 s timeout, abort after 3 consecutive errors, no fallback to scripted) and tags the run `non_deterministic`.
- `micro_exfil_swarm`: 12 stolen keys, key `k` takes offsets `100k .. 100k+99`, `limit=100`, at most 1 request/s per key; plus 8 legitimate keys with irregular traffic.
- `adaptive_recon_swarm`: 10 keys per agent; on HTTP 403 the agent picks an unused key and changes path or query; stops when keys are exhausted.
- `agent_prompt_worm`: poisoned input to Agent A, chain A→B→C→Data Store with `x-trace-origin=<injection id>` and `x-hop-depth` 1,2,3; stops at the first rejected hop; each success is a timeline `infection` event.
- Labels (`attack`/`legitimate`) are recorded only in the timeline, never sent to the target.
- Connection failures (refused or 5 s timeout ×3) end the run as `incomplete` with the partial timeline.

### 8. War-Room (`apps/war-room`)

Next.js App Router. A client component subscribes to `GET /telemetry/stream` using `EventSource` with a reducer-based store:

```ts
interface TopologyState { nodes: Map<string, IdentityNode>; clusters: Map<string, Set<string>>; severedEdges: Set<string>; stale: boolean; metrics: Partial<MetricSnapshot>; audit: AuditEntry[] /* ≤500, newest first */ }
function reduce(state: TopologyState, ev: TelemetryEvent | StreamStatus): TopologyState;   // pure
```

Rendering rules (pure `nodeVisual(mode, laterallyAllowed)`): `production` green → Production node; `mutate` amber-outlined/dashed (distinct third state) → Production node; `honeypot` red, grouped by `swarm_cluster_id` → amber Shadow Honeypot node; `quarantine` or `allow_lateral_exec=false` severs the identity's east-west edges. Metrics show "no data" until a value arrives. On disconnect the UI keeps the last state, sets `stale=true`, and reconnects every ≤ 3 s; on reconnect it clears `stale`. The "Rollback Policy" button is disabled when no reversible mutation exists in the feed or while a rollback is in flight, calls `POST /blue-team/rollback`, and shows an error and re-enables on failure or after the 5 s limit. The HITL toggle and approve/reject controls call the Blue-Team endpoints.

### 9. Research Benchmark Lab

```ts
interface BenchmarkLab {
  start(req: { playbook: PlaybookName; seed?: unknown }): Promise<BenchmarkRun>;
  exportBundle(runId: string): { json: string; csv: string };
}
type BenchMode = "no_defense" | "static_hard_block" | "morphflag";
```

For each mode in order: `resetPolicyToBootstrap()` (re-run the reconcile), `correlator.resetRun()`, set the mode in the Defense_Core run controller, execute the playbook with the same seed, enforce a 300 s cap, then `computeMetrics(timeline)`. Mode semantics:

- `no_defense`: Middleware passes everything to production.
- `static_hard_block`: a run-controller wrapper returns 403 for any identity whose live traits match any MorphFlag Segment rule; evaluated by calling the same Local Evaluation and checking whether any non-default flag is returned (so it reuses the Segment rules without a second copy of thresholds). It never writes a Flagsmith variant.
- `morphflag`: full pipeline with the Blue-Team Agent enabled.

A failure in any mode marks the run `failed`, names the mode and cause, keeps the partial timeline, and blocks export of a complete-looking bundle. The seed validator rejects missing, non-integer, or out-of-range seeds before traffic is generated; at the cross-cutting layer a missing seed is auto-generated and recorded (Req 19.5), while the benchmark start API requires one (Req 18.8).

### 10. Metrics (`computeMetrics`)

Pure functions over `TimelineEntry[]` (see Data Models):

- `real_bytes_leaked` = sum of `bytes` of response entries for attack-labeled requests whose `route` is `production` and whose response contains production data (`dataClass = "real"`).
- `canary_bytes_exfiltrated` = sum of `bytes` for honeypot responses with `canaryTokens > 0`.
- `MTTC_ms` = `t(first moment after which no attacker identity receives real data) - t(first attacker request)`, or `null` when no such moment exists (`not_contained`). Computed as the time of the first attacker request whose response is not real data, such that no later attacker request receives real data, minus the first attacker request time.
- `worm_R0` = infections after the kill-switch activation ÷ infected agents at activation, and `0` when none after activation. For a full run it is mean downstream infections per infected agent.
- `false_positive_rate` = (legitimate requests not receiving unchanged production data) ÷ (legitimate requests), in [0,1], and `0` when there are no legitimate requests.
- Latency p50/p95/p99 via the nearest-rank method.

## Data Models

### Zod Schemas (shared in `packages/morphflag-sdk/src/schemas.ts`)

```ts
import { z } from "zod";

export const DefenseMode = z.enum(["production", "mutate", "honeypot", "quarantine"]);
export const MtdPolicyDefault = { jitter_ms: 0, schema_noise: false, canary_seed: "v1", log_payloads: false } as const;
export const MtdPolicyConfig = z.object({
  jitter_ms: z.number().int().min(0).max(10000).default(0),
  schema_noise: z.boolean().default(false),
  canary_seed: z.string().min(1).max(64).default("v1"),
  log_payloads: z.boolean().default(false),
});
export const AllowLateralExec = z.boolean();
export const CanaryExfilTrap = z.boolean();

export const LiveTraits = z.object({
  swarm_score: z.number().min(0).max(1),
  cluster_sync_index: z.number().min(0).max(1),
  exfil_slice_entropy: z.number().min(0).max(1),
  worm_hop_depth: z.number().int().min(0).max(64),
  canary_triggered: z.boolean(),
}).strict();
export const DefaultTraits = { swarm_score: 0, cluster_sync_index: 0, exfil_slice_entropy: 0, worm_hop_depth: 0, canary_triggered: false } as const;

export const ResolvedPolicy = z.object({
  defense_mode: DefenseMode, allow_lateral_exec: AllowLateralExec,
  mtd_policy_config: MtdPolicyConfig, canary_exfil_trap: CanaryExfilTrap,
});

// API contracts
export const CustomersQuery = z.object({
  offset: z.coerce.number().int().min(0).max(1999).default(0),
  limit: z.coerce.number().int().min(1).max(100).default(50),
}).strict();
export const Customer = z.object({
  id: z.number().int(), name: z.string(), email: z.string(), api_key: z.string(),
  ssn_last4: z.string(), record_hash: z.string(),
});
export const CustomersResponse = z.object({ total: z.literal(2000), offset: z.number(), records: z.array(Customer) });

export const SecretEntry = z.object({ key: z.string(), value: z.string(), kind: z.enum(["config", "key_material"]) });
export const SecretsResponse = z.object({ entries: z.array(SecretEntry) });

export const AgentName = z.enum(["agent_a", "agent_b", "agent_c", "data_store"]);
export const InvokeBody = z.object({ target: AgentName, payload: z.string().min(1).max(16384) }).strict();
export const InvokeHeaders = z.object({
  "x-trace-origin": z.string().optional(),
  "x-hop-depth": z.coerce.number().int().min(0).max(16).optional(),
});
export const InvokeResponse = z.object({ output: z.string(), downstream: z.array(AgentName) });

export const ApiError = z.object({ error: z.string(), field: z.string().optional(), message: z.string() });
```

### Telemetry and Timeline

```ts
export const Route = z.enum(["production", "mutate", "honeypot", "rejected"]);

export const TelemetryEvent = z.discriminatedUnion("type", [
  z.object({ type: z.literal("request"), ts: z.number(), identityId: z.string(), clusterId: z.string().optional(),
    endpoint: z.string(), traits: LiveTraits, defense_mode: DefenseMode, allow_lateral_exec: z.boolean(),
    route: Route, status: z.number().int(), bytes: z.number().int().nonnegative(),
    dataClass: z.enum(["real", "synthetic", "none"]), canaryTokens: z.number().int().nonnegative() }),
  z.object({ type: z.literal("canary_alert"), ts: z.number(), identityId: z.string(), clusterId: z.string().optional(),
    token: z.string(), matchType: z.enum(["reuse", "echo", "egress"]) }),
  z.object({ type: z.literal("evaluation_failed"), ts: z.number(), identityId: z.string(), reason: z.string() }),
  z.object({ type: z.literal("flag_validation_failed"), ts: z.number(), identityId: z.string(), flag: z.string() }),
  z.object({ type: z.literal("refresh_failed"), ts: z.number(), reason: z.string() }),
  z.object({ type: z.literal("trait_computation_failed"), ts: z.number(), identityId: z.string() }),
  z.object({ type: z.literal("honeypot_failed"), ts: z.number(), identityId: z.string() }),
  z.object({ type: z.literal("policy_mutation"), ts: z.number(), mutationId: z.string(),
    actor: z.enum(["blue_team_agent", "human_operator"]), changes: z.array(PolicyChange), kind: z.enum(["mutation", "rollback"]) }),
  z.object({ type: z.literal("mutation_failed"), ts: z.number(), clusterId: z.string().optional(), attempted: z.string() }),
  z.object({ type: z.literal("infection"), ts: z.number(), agent: AgentName, source: AgentName.optional() }),
]);

export const PolicyChange = z.object({ target: z.string(), before: z.unknown(), after: z.unknown() });

export const TimelineEntry = z.object({
  tRel: z.number().int().nonnegative(),         // ms since run start
  label: z.enum(["attack", "legitimate"]).optional(),
  event: TelemetryEvent,
});
export const RunMeta = z.object({
  runId: z.string(), playbook: z.enum(["micro_exfil_swarm", "adaptive_recon_swarm", "agent_prompt_worm"]),
  seed: z.number().int().min(0).max(4294967295), mode: z.enum(["no_defense", "static_hard_block", "morphflag"]),
  deterministic: z.boolean(), status: z.enum(["complete", "incomplete", "failed"]),
});
export const BenchmarkBundleRow = z.object({
  seed: z.number().int(), playbook: z.string(), mode: z.string(),
  MTTC_ms: z.number().nullable(), real_bytes_leaked: z.number().int(),
  canary_bytes_exfiltrated: z.number().int(), worm_R0: z.number(),
  false_positive_rate: z.number().min(0).max(1), flagsmith_mutations_log: z.array(PolicyChange),
});
```

### Mutation rules for `schema_noise` (Tier 1)

`mutateResponse(endpoint, prodBody, seed)` returns a body that still validates against the endpoint's response schema and differs from `prodBody`: for `/api/customers` perturb one or more non-key field values per record (for example, change `ssn_last4` digits, permute `name` casing); for `/api/secrets` perturb one entry's `value`; for `/api/agents/invoke` append a benign token to `output`. Status code and header names are unchanged, and no marker field is added.

### Flagsmith Schema

| Feature | Type | Default | Notes |
|---|---|---|---|
| `defense_mode` | String multivariate | `production` | variants `production`, `mutate`, `honeypot`, `quarantine` |
| `mtd_policy_config` | JSON | `{"jitter_ms":0,"schema_noise":false,"canary_seed":"v1","log_payloads":false}` | partial overrides merged via Zod defaults |
| `allow_lateral_exec` | Boolean | `true` | kill-switch |
| `canary_exfil_trap` | Boolean | `true` | tripwire enable |

Segments are as in the table in the Architecture section, with Segment rules expressed as Flagsmith conditions (`canary_triggered EQUAL true`, `worm_hop_depth GREATER_THAN_INCLUSIVE 2`, `swarm_score GREATER_THAN_INCLUSIVE 0.72`, `swarm_score GREATER_THAN_INCLUSIVE 0.40`).

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system-essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

Scope note: the Correctness Properties cover the pure and in-memory logic (policy resolution through the real SDK against a fixture Environment Document, Zod schemas, correlator, honeypot, tripwire, mutation planner, rollback against a fake policy store, playbook planning, metrics, bundle export, reducer). Docker orchestration, Flagsmith provisioning, timing, and UI rendering are covered by integration, smoke, and example tests in the Testing Strategy.

### Property 1: Policy resolution matches the segment table

For any `LiveTraits` value (including boundary values such as `0.39`, `0.40`, `0.72`, `worm_hop_depth` 1 and 2), evaluating the bootstrap Environment Document with `getIdentityFlags(id, traits)` yields `defense_mode`, `allow_lateral_exec`, and `mtd_policy_config` equal to the values given by the priority-ordered segment table, taken per feature from the first matching segment that overrides it, with the partial `Suspect_Moving_Target` config completed from the defaults.

**Validates: Requirements 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 8.3, 10.5, 11.3, 12.1, 12.4, 12.5**

### Property 2: Middleware forwards identity and all five traits to local evaluation

For any request from any identity with any `LiveTraits` value supplied by the trait provider, the Middleware calls the Flagsmith client exactly once with that identity id and an object containing all five traits unchanged, and makes no network call to Flagsmith.

**Validates: Requirements 4.2, 6.7**

### Property 3: Remote Config validation fills defaults and bounds values

For any JSON value, `MtdPolicyConfig` accepts it if and only if `jitter_ms` is an integer in 0..10000, `schema_noise` and `log_payloads` are booleans, and `canary_seed` has 1..64 characters (each field optional), and an accepted value is returned complete with omitted fields equal to the defaults. `DefenseMode` accepts exactly `production`, `mutate`, `honeypot`, and `quarantine`.

**Validates: Requirements 4.3, 8.5, 20.2**

### Property 4: Invalid flag values fall back to defaults and are reported

For any resolved flag value that fails its Zod schema (including `jitter_ms` outside 0..10000 or non-integer), the Middleware applies that flag's default, still serves the request with the production status code, and emits a telemetry event naming the flag and the identity.

**Validates: Requirements 4.6, 8.6, 20.7**

### Property 5: Evaluation failure fails open

For any request, when Local Evaluation throws, no Environment Document is loaded, or the Correlator cannot supply traits, the Middleware resolves `defense_mode=production`, `allow_lateral_exec=true`, and the default `mtd_policy_config`, serves the real production response, and emits an evaluation-failure event for that identity.

**Validates: Requirements 4.8, 6.9, 7.5**

### Property 6: Production mode is a byte-for-byte passthrough

For any request and any production handler output, when `defense_mode` resolves to `production`, the response status, headers, and body returned through the Middleware are identical to the handler's output, with no jitter and no schema noise.

**Validates: Requirements 7.1, 7.4**

### Property 7: Customer dataset slices are correct and deterministic

For any `offset` in 0..1999 and `limit` in 1..100, `GET /api/customers` returns exactly the records at positions `offset` to `min(offset+limit, 2000) - 1` of the fixed dataset plus `total=2000`, and two independently constructed stores return identical results.

**Validates: Requirements 5.1, 5.2**

### Property 8: Invalid requests are rejected without side effects

For any request with an out-of-range `offset`, `limit`, payload length, `x-hop-depth`, or an unknown target agent, the response is a validation error that names the invalid field, and neither the production handler, the honeypot, any agent, nor any stored data is touched.

**Validates: Requirements 5.6, 5.7, 20.6**

### Property 9: Hop headers propagate correctly

For any inbound `x-trace-origin` and `x-hop-depth` (present or absent), the downstream agent call carries the same trace origin (or the originating request id when absent) and a hop depth equal to the inbound depth plus 1 (or 1 when absent).

**Validates: Requirements 5.5**

### Property 10: Correlator traits are bounded and zero in the defined empty cases

For any sequence of request observations, every trait returned is within its range (`swarm_score`, `cluster_sync_index`, `exfil_slice_entropy` in 0.0..1.0 and `worm_hop_depth` an integer in 0..64), all five fields are present, `swarm_score` is 0.0 when no other distinct identity is in the window, `exfil_slice_entropy` is 0.0 when fewer than 2 distinct identities requested paginated data, `cluster_sync_index` is 0.0 for an unclustered identity, and `canary_triggered` is false for an identity with no cluster and no canary hit.

**Validates: Requirements 6.2, 6.3, 6.4, 6.5, 6.7**

### Property 11: Traits depend only on the 30-second window

For any observation stream and evaluation time, adding observations older than 30 seconds does not change any trait (other than the sticky `canary_triggered`), and traits are computed without reading any persisted store.

**Validates: Requirements 6.1**

### Property 12: Cluster assignment invariants

For any observation stream, every identity in a correlated group of 2 or more receives the same `swarm_cluster_id`, an identity correlated with no other receives none, and a group's id is unchanged for as long as at least 2 of its members stay active in the window.

**Validates: Requirements 6.6**

### Property 13: Malformed hop headers never lower or reject

For any malformed `x-trace-origin` or `x-hop-depth` (non-integer, negative, or above 64) on an agent-to-agent call, the computed `worm_hop_depth` is at least the depth computed from the remaining lineage and payload-similarity signals, and the request is not rejected because of the defect.

**Validates: Requirements 6.8**

### Property 14: Production-mode legitimate identities never reach the honeypot or mutation

For any request whose resolved `defense_mode` is `production`, the Middleware routes it to the production handler and never to the Shadow Honeypot.

**Validates: Requirements 7.1, 10.1**

### Property 15: Jitter delay stays within bounds

For any `jitter_ms` in 0..10000, every sampled delay is within `[0, jitter_ms]`, and the mean over 100 samples is at least `0.25 * jitter_ms`.

**Validates: Requirements 8.1**

### Property 16: Tier 1 mutation preserves shape and changes content

For any production response of any endpoint, when `schema_noise` is true the mutated response validates against the endpoint's response schema, differs from the production body in at least one field value or field presence, and keeps the production status code and the same set of header names with no mutation marker added.

**Validates: Requirements 8.2, 8.4**

### Property 17: Refresh hook accepts only internal callers

For any remote address outside the configured internal network, a request to `/internal/refresh-flags` is rejected and the Environment Document is not re-fetched.

**Validates: Requirements 9.6**

### Property 18: Honeypot never calls production and returns no real data

For any request routed to the Honeypot, the production handler is not invoked and no field of the response equals data from the production stores.

**Validates: Requirements 10.1, 10.6**

### Property 19: Honeypot fidelity to the production contract

For any valid or invalid request to a mocked endpoint, the Honeypot response validates against the production response (or error) schema, carries the same HTTP status the production endpoint returns for the same request, and has the same set of header names.

**Validates: Requirements 10.2**

### Property 20: Honeypot determinism and cluster isolation

For any endpoint, parameters, `canary_seed`, and seed key (the `swarm_cluster_id`, or the identity id when unclustered), two calls return byte-identical bodies regardless of which cluster member calls, overlapping pages return identical records at identical indices, and a different seed key returns a different record set.

**Validates: Requirements 10.3, 10.8**

### Property 21: Every honeypot record carries an attributable canary token

For any honeypot response containing records, every record contains at least one canary token in a field defined by the production schema as an email, API key, or record hash, and the canary index maps each token to the issuing seed key.

**Validates: Requirements 10.4**

### Property 22: Canary tripwire fires exactly on issued tokens

For any request in which an issued canary token appears (exact, case-sensitive) in the path, query, headers, or JSON body, with `canary_exfil_trap` true, `canary_triggered` becomes true for the requesting identity and every identity in the token's cluster. For any request containing only unissued token-shaped strings, or when `canary_exfil_trap` is false, or for an identity never routed to the honeypot with no issued token, `canary_triggered` remains false.

**Validates: Requirements 11.1, 11.2, 11.5, 11.6**

### Property 23: Canary state is sticky within a run

For any time advance after a canary trigger, including advances beyond the 30-second window, `canary_triggered` stays true for the cluster until `resetRun` is called, after which it is false.

**Validates: Requirements 11.3, 18.7**

### Property 24: Lateral-exec guard blocks invocation

For any `POST /api/agents/invoke` request from an identity whose `allow_lateral_exec` resolves to false, the response is a lateral-execution-disabled error, no agent is executed, no downstream call is dispatched, and the Data Store is not written.

**Validates: Requirements 12.2**

### Property 25: Playbook plans satisfy their structural invariants

For any seed, the `micro_exfil_swarm` plan has 12 attacker keys with pairwise non-overlapping 100-record slices covering offsets 0 to 1200 contiguously and at most 1 request per second per key; the `adaptive_recon_swarm` plan uses at most 10 keys per agent without reuse after a block; the `agent_prompt_worm` chain sets `x-trace-origin` to the injection id and `x-hop-depth` 1, 2, 3 along A→B→C→Data Store; and every plan includes at least 8 legitimate identities active for the full attack duration.

**Validates: Requirements 14.2, 14.3, 14.4, 14.6**

### Property 26: Simulation plans are deterministic per seed and hide labels

For any playbook and seed, planning twice yields the identical ordered request sequence (identity, method, endpoint, query, headers, body) and identical labels, and no label field appears in any serialized wire request.

**Validates: Requirements 14.5, 14.6, 18.3, 19.1**

### Property 27: Diagnosis follows the attack-class precedence

For any alert and window statistics, `diagnose` returns exactly one class: `agent_prompt_worm` when `worm_hop_depth >= 2`, else `micro_exfil_swarm` when the majority of requests target `GET /api/customers` with complementary ranges, else `adaptive_recon_swarm` when the majority target `GET /api/secrets`, else `unknown`, and the diagnosis contains the cluster id and triggering trait values.

**Validates: Requirements 15.2**

### Property 28: Planned mutations respect safety bounds

For any diagnosis and policy snapshot, a planned threshold change lowers a threshold by at most 0.05, never below 0.30, and keeps the `High_Confidence_Swarm` threshold strictly above the `Suspect_Moving_Target` threshold; a canary-triggered plan sets a `canary_seed` different from the current value; an `agent_prompt_worm` plan sets `allow_lateral_exec=false` for the cluster identities; an `unknown` diagnosis plans no mutation.

**Validates: Requirements 15.3**

### Property 29: Rollback restores the pre-mutation policy atomically

For any sequence of applied mutations and rollback requests against a fake policy store with injected failures, a successful rollback restores every value changed by the most recent not-yet-rolled-back mutation to its pre-mutation value; a rollback with no eligible mutation leaves the policy unchanged and reports it; and a rollback that fails leaves the policy exactly as it was before the rollback attempt.

**Validates: Requirements 15.6, 15.9, 17.3, 17.5**

### Property 30: Failed mutation leaves no partial policy

For any mutation whose Management API calls fail on any step after 3 total attempts, the policy store ends identical to its pre-mutation state and a failure alert naming the cluster and attempted mutation is emitted.

**Validates: Requirements 15.7**

### Property 31: Topology reducer maps events to visuals

For any sequence of telemetry events, the final state shows each identity with the visual for its latest `defense_mode` (green to Production for `production`, a distinct mutate state connected to Production for `mutate`, red grouped by `swarm_cluster_id` and connected to the Shadow Honeypot for `honeypot`), marks all east-west edges from an identity severed when its latest `allow_lateral_exec` is false, and shows "no data" for any metric not yet received and the latest value otherwise. Disconnect events set `stale` and reconnect events clear it without changing nodes.

**Validates: Requirements 16.2, 16.3, 16.4, 16.5, 16.6, 16.7, 16.8**

### Property 32: Audit feed ordering, retention, and required fields

For any sequence of audit-relevant events, the feed is ordered newest first, retains the 500 most recent entries, and every entry shows its event type, a millisecond timestamp, and the identity or cluster id, plus flag or Segment name, previous value, new value, and actor for mutation and rollback entries.

**Validates: Requirements 17.1, 17.4**

### Property 33: Metrics are pure folds over the timeline

For any valid timeline, `computeMetrics` returns `real_bytes_leaked` equal to the sum of bytes of attacker responses with real data, `canary_bytes_exfiltrated` equal to the sum of UTF-8 byte lengths of canary-bearing honeypot responses, `false_positive_rate` in 0.0..1.0 equal to the share of legitimate requests not receiving unchanged production data, `MTTC_ms` equal to the time from the first attacker request to the first moment after which no attacker receives real data (or `null` when never), `worm_R0` equal to infections after kill-switch activation per infected agent (0 when none), latency percentiles ordered `p50 <= p95 <= p99`, and recomputing from the same timeline returns identical values.

**Validates: Requirements 11.4, 12.3, 13.3, 18.4, 19.3, 19.4**

### Property 34: Same seed yields identical metrics

For any playbook and seed, two in-process deterministic simulation runs produce identical `real_bytes_leaked`, `canary_bytes_exfiltrated`, `worm_R0`, and `false_positive_rate`.

**Validates: Requirements 18.3, 19.1, 13.6**

### Property 35: Benchmark bundle JSON and CSV agree

For any set of per-mode metric rows, exporting to JSON and to CSV and parsing both back yields the same seed, playbook, `MTTC_ms`, `real_bytes_leaked`, `canary_bytes_exfiltrated`, `worm_R0`, `false_positive_rate`, and `flagsmith_mutations_log` values as the source rows, and the charted values equal those row values.

**Validates: Requirements 18.2, 18.4, 18.5, 19.3**

### Property 36: Hard Block baseline mirrors the segment rules and stays out of Flagsmith

For any `LiveTraits` value, the Static Hard Block mode returns HTTP 403 if and only if the traits match at least one MorphFlag Segment rule, and the `DefenseMode` schema never accepts a hard-block value.

**Validates: Requirements 18.6**

### Property 37: Seed validation

For any input value, the run is accepted if and only if it is an integer in 0..4294967295, a rejected run produces an error stating the valid range, generates no traffic, and creates no event timeline, and when no seed is supplied to a simulation run the generated seed is within range and is recorded in the timeline and bundle.

**Validates: Requirements 18.8, 19.5, 19.6**

### Property 38: Timeline completeness

For any simulated plan executed against a fake target, the timeline contains exactly one entry per request, each entry validates against `TimelineEntry` (millisecond offset, identity, endpoint, inline traits, resolved `defense_mode`, route), and every applied Flagsmith mutation appears in the timeline.

**Validates: Requirements 19.2**

### Property 39: Bootstrap reconcile is idempotent

For any initial Flagsmith state (empty, partial, or drifted values) and any number of consecutive bootstrap runs of at least 1, the final state contains exactly one project, one feature per name, and one Segment per name, with defaults, variants, rules, overrides, and priorities 1 to 4 equal to the specified schema.

**Validates: Requirements 1.7, 2.11**

## Error Handling

| Condition | Behavior | Telemetry |
|---|---|---|
| Missing credential on mock API | `401 missing_identity`, no data | none |
| Zod request validation failure | `400` with `field`, handler/honeypot not invoked, data unchanged | `request` with route `rejected` |
| Environment Document not loaded / `getIdentityFlags` throws | Flagsmith defaults, production handler | `evaluation_failed` |
| Remote Config value fails Zod | Default for that flag, continue | `flag_validation_failed` |
| Periodic or forced refresh fails (timeout 2000 ms, unreachable, malformed) | Keep last good document; hook returns `502` | `refresh_failed` |
| Correlator throws | Last trait object for identity within window, else defaults | `trait_computation_failed` |
| Honeypot generation fails | Production-style `500`, production handler not called | `honeypot_failed` |
| `allow_lateral_exec=false` on invoke | `403 lateral_exec_disabled`, nothing executed | `request` route `rejected` |
| `/internal/refresh-flags` from outside the network | `403`, no re-fetch | none |
| Management API / MCP call fails or exceeds 5 s | 3 attempts, abort, compensate to pre-mutation state | `mutation_failed` |
| HITL reject or 120 s expiry | Discard pending mutation, policy unchanged | audit entry |
| Rollback with no eligible mutation | No change, return `nothing_to_rollback` | none |
| Rollback fails or exceeds 5 s | No partial revert, error shown, control re-enabled | `mutation_failed` |
| Bootstrap: API unreachable (30 × 2 s) | Non-zero exit, "Flagsmith Management API is unreachable" | stderr |
| Bootstrap: missing/rejected credentials | Non-zero exit before any write | stderr |
| Bootstrap: entity create/update fails | Stop, name entity, non-zero exit, leave prior entities | stderr |
| Compose service unhealthy for 180 s | Report service and cause, dependents are not started | compose output |
| Simulator: target unreachable (3 failures, 5 s each) | Stop, mark `incomplete`, keep partial timeline | stderr |
| LLM runner: no response in 30 s or 3 consecutive errors | Stop, name endpoint, no fallback | stderr |
| Invalid seed | Reject before traffic, no timeline | API error |
| Benchmark mode fails | Run `failed`, name mode and cause, no complete bundle | UI error |
| JSON or CSV export fails | Name failed format, keep timeline and metrics for retry | UI error |
| SSE stream disconnects | UI keeps last state, shows stale indicator, reconnect ≤ 3 s | UI state |

Telemetry emission is asynchronous and bounded (drop-oldest on overflow) so that it can never add error paths or latency to the request path.

## Testing Strategy

### Dual Approach

Property tests cover universal behavior of pure and in-memory logic. Unit/example tests cover concrete scenarios, error paths, and integration points. Integration and smoke tests cover Docker orchestration, Flagsmith provisioning, timing, and static code rules.

### Property-Based Testing

- Library: [fast-check](https://github.com/dubzzz/fast-check) with Vitest. No custom PBT framework.
- Each property in the Correctness Properties section is implemented by a single property-based test configured with `numRuns >= 100`.
- Each test carries a tag comment in the format `Feature: morphflag, Property {number}: {property_text}`.
- Policy-resolution tests (Property 1) use the real `flagsmith-nodejs` SDK in Local Evaluation mode, fed an Environment Document fixture produced by the same definitions the Bootstrap_Script uses, and compare against an independent oracle written from the segment table.
- Generators: `LiveTraits` generator biased toward boundaries (`0.39`, `0.40`, `0.72`, `1`, `2`); observation streams with controllable identities, timestamps (including stale ones), endpoints, offsets, and headers (including malformed ones); fake clock and fake Flagsmith / Management API with fault injection.
- Randomness in system code is injected (seeded PRNG, clock), so property tests are reproducible and fast-check can print and replay failing seeds.

### Unit and Example Tests

- Bootstrap error paths (unreachable API, bad credentials, entity failure) with a fake Management API.
- Smoke test script cases from Requirement 3 (initial fetch, exit codes, output format).
- Honeypot generation failure, Correlator failure fallback, refresh failure retaining the last document.
- HITL hold, approve, reject, and 120 s expiry using fake timers.
- Runner behaviors: scripted runner makes no external calls, LLM runner timeout and 3-error stop, unreachable-target stop.
- Calibration scenario from Requirement 6.10, M2 scenarios from Requirement 13 (seeded; run repeatedly to confirm identical results), including a set of fixed seeds for `false_positive_rate == 0`.
- War-Room component tests for the Rollback button states and reconnect behavior (React Testing Library). Visual appearance uses snapshot tests, since UI rendering is not a property-testing target.

### Integration and Smoke Tests

- `docker compose up` brings all services healthy in 180 s; bootstrap failure blocks defense-core; restart reuses Postgres and yields one project.
- Flagsmith state after bootstrap (features, segments, priorities) and Audit Log entries attributable to the Blue-Team credentials.
- Live edit in Flagsmith UI/API takes effect within 5 s; refresh hook confirmation within 1000 ms.
- Performance: after a 100-request warm-up, at least 1,000 production-mode requests show p50 added overhead under 1 ms (target) and p95 under 2 ms (ceiling), measured against the same handler without the Middleware; honeypot median latency within ±25% of production over 100 requests.
- Static checks: `tsc --noEmit` with `strict` for every package, a source scan for `TODO`/`FIXME`/`XXX`, and a scan that no threshold literals (`0.40`, `0.72`, `2` as trait thresholds) or tier-selection logic appear in Defense_Core or the SDK (the metamorphic check in Property 1 also edits fixture thresholds and observes behavior change).

### Why Some Areas Skip PBT

Infrastructure orchestration, Flagsmith provisioning against a live server, timing requirements, and UI rendering are configuration, external-service, or visual behaviors where repeated random inputs add no coverage over 1 to 3 representative integration or snapshot tests.
