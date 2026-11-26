# Implementation Plan: MorphFlag

## Overview

MorphFlag is built as a TypeScript (strict) monorepo in four milestones, in this order: M1 infrastructure and Flagsmith bootstrap, M2 Correlator, SDK middleware, honeypot and defense-core, M3 swarm simulator and Blue-Team Agent, M4 War-Room, Benchmark Lab and export. The design uses TypeScript, so no language selection is needed. Tests use Vitest and fast-check. Every task builds on earlier tasks and ends with wiring, so no code is left orphaned. Policy thresholds are never hard-coded in Defense_Core or the SDK; they come only from Flagsmith Local Evaluation.

## Tasks

- [x] 1. Monorepo scaffolding and shared schemas (M1)
  - [x] 1.1 Create monorepo scaffolding
    - Create root `package.json` workspaces, `tsconfig.base.json` with `strict: true`, and Vitest + fast-check setup
    - Create empty package skeletons for `packages/morphflag-sdk`, `apps/defense-core`, `apps/swarm-sim`, `apps/war-room`, and `scripts/`
    - Add a root `typecheck` script running `tsc --noEmit` for every package
    - _Requirements: 1.3, 20.1_

  - [x] 1.2 Implement shared Zod schemas in `packages/morphflag-sdk/src/schemas.ts`
    - Define `DefenseMode`, `MtdPolicyConfig` (with defaults and bounds), `AllowLateralExec`, `CanaryExfilTrap`, `LiveTraits`, `DefaultTraits`, `ResolvedPolicy`
    - Define API contract schemas (`CustomersQuery`, `CustomersResponse`, `SecretsResponse`, `InvokeBody`, `InvokeHeaders`, `InvokeResponse`, `ApiError`)
    - Define `TelemetryEvent`, `PolicyChange`, `TimelineEntry`, `RunMeta`, `BenchmarkBundleRow`
    - _Requirements: 4.3, 20.2_

  - [ ]* 1.3 Write property test for Remote Config validation
    - **Property 3: Remote Config validation fills defaults and bounds values**
    - **Validates: Requirements 4.3, 8.5, 20.2**

- [x] 2. Idempotent Flagsmith bootstrap (M1)
  - [x] 2.1 Create the shared policy definitions module `packages/morphflag-sdk/src/policy-definitions.ts`
    - Define the four features with defaults and variants and the four Segments with rules, overrides, and priorities 1 to 4
    - Export a helper that builds an Environment Document fixture from the same definitions
    - _Requirements: 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10_

  - [x] 2.2 Implement `scripts/bootstrap-flagsmith.ts`
    - Implement `waitForApi` (30 attempts, 2 s apart), `authCheck` before any write, and name-based upserts for project, environment, features, Segments, and overrides
    - Print project name, environment name, and the server-side Environment Key only (never the admin token); exit 0 on success
    - Exit non-zero with the entity name on a create/update failure, leaving prior entities in place
    - _Requirements: 2.1, 2.11, 2.12, 2.13, 2.14, 2.15_

  - [ ]* 2.3 Write property test for bootstrap idempotence
    - **Property 39: Bootstrap reconcile is idempotent**
    - Use a fake Management API with generated initial states (empty, partial, drifted)
    - **Validates: Requirements 1.7, 2.11**

  - [ ]* 2.4 Write unit tests for bootstrap error paths
    - Cover unreachable API after 30 attempts, missing or rejected credentials (no writes), entity failure, and token not printed
    - _Requirements: 2.12, 2.13, 2.14, 2.15_

- [x] 3. Docker Compose orchestration (M1)
  - [x] 3.1 Create `docker-compose.yml`, Dockerfiles, and `README.md`
    - Define Flagsmith API and UI, Postgres, Redis, a one-shot bootstrap service, defense-core, and war-room, each with a health check
    - Bootstrap writes the Environment Key to a shared volume; defense-core and war-room use `depends_on` with `service_completed_successfully` / `service_healthy`
    - Document ports and the single-command start in `README.md`
    - _Requirements: 1.1, 1.2, 1.4, 1.5, 1.6, 1.7_

- [x] 4. Local Evaluation smoke test (M1)
  - [x] 4.1 Implement the smoke test script `scripts/smoke-local-eval.ts`
    - Initialize flagsmith-nodejs in Local Evaluation Mode with a 10 s initial fetch limit and a distinct identity per case
    - Run all cases from Requirement 3 (boundaries 0.39/0.40/0.72, worm depth 1/2, canary, combined canary+worm+swarm) with baseline traits for untested fields
    - Print per-case pass/fail with inputs, expected, and resolved values; exit 0 only if all pass; abort with non-zero on fetch failure or bad key
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 3.10_

  - [ ]* 4.2 Write property test for policy resolution
    - **Property 1: Policy resolution matches the segment table**
    - Use the real SDK in Local Evaluation against the fixture from task 2.1 and an independent oracle
    - **Validates: Requirements 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 8.3, 10.5, 11.3, 12.1, 12.4, 12.5**

- [x] 5. Checkpoint - M1 complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 6. Morphflag SDK: policy resolver, honeypot, mutation, middleware (M2)
  - [x] 6.1 Implement `PolicyResolver`
    - Wrap flagsmith-nodejs with `enableLocalEvaluation`, a 2 to 3 s refresh interval, and no streaming
    - Resolve the four flags per call, validate each with Zod, fall back to defaults, and emit `flag_validation_failed` / `evaluation_failed`
    - Implement `refresh()` with a 2000 ms timeout that keeps the last good document on failure and emits `refresh_failed`
    - _Requirements: 4.2, 4.4, 4.6, 4.7, 4.8, 9.1, 9.5, 20.3, 20.7_

  - [ ]* 6.2 Write property test for trait forwarding
    - **Property 2: Middleware forwards identity and all five traits to local evaluation**
    - **Validates: Requirements 4.2, 6.7**

  - [ ]* 6.3 Write property test for invalid flag fallback
    - **Property 4: Invalid flag values fall back to defaults and are reported**
    - **Validates: Requirements 4.6, 8.6, 20.7**

  - [ ]* 6.4 Write property test for fail-open behavior
    - **Property 5: Evaluation failure fails open**
    - **Validates: Requirements 4.8, 6.9, 7.5**

  - [x] 6.5 Implement `HoneypotEngine` and `CanaryIndex`
    - Pure generator seeded by FNV-1a + mulberry32 over `(seedKey, canarySeed, endpoint, canonical params)`
    - Embed HMAC-derived canary tokens in email, `api_key`, or `record_hash` of every record and register them in the index
    - Reuse production route schemas for status codes, header names, and validation errors; add a `LatencyModel` plus `jitter_ms`
    - _Requirements: 10.2, 10.3, 10.4, 10.6, 10.8_

  - [ ]* 6.6 Write property test for honeypot contract fidelity
    - **Property 19: Honeypot fidelity to the production contract**
    - **Validates: Requirements 10.2**

  - [ ]* 6.7 Write property test for honeypot determinism
    - **Property 20: Honeypot determinism and cluster isolation**
    - **Validates: Requirements 10.3, 10.8**

  - [ ]* 6.8 Write property test for canary embedding
    - **Property 21: Every honeypot record carries an attributable canary token**
    - **Validates: Requirements 10.4**

  - [x] 6.9 Implement `SchemaMutator` and jitter
    - `mutateResponse` perturbs non-key fields so the body still validates and differs, with no marker added
    - Jitter picks a delay in `[0, jitter_ms]` from an injectable (seedable) random source
    - _Requirements: 8.1, 8.2, 8.4_

  - [ ]* 6.10 Write property test for jitter bounds
    - **Property 15: Jitter delay stays within bounds**
    - **Validates: Requirements 8.1**

  - [ ]* 6.11 Write property test for Tier 1 mutation
    - **Property 16: Tier 1 mutation preserves shape and changes content**
    - **Validates: Requirements 8.2, 8.4**

  - [x] 6.12 Implement `CanaryTripwire`
    - Scan path, query, headers, and recursively the JSON body for exact case-sensitive issued tokens while `canary_exfil_trap` is true
    - Classify matches as reuse, echo, or egress and return a `CanaryMatch`
    - _Requirements: 11.1, 11.5_

  - [x] 6.13 Implement the Fastify plugin `morphflagPlugin` and `LateralExecGuard`
    - Hook order: identity, request validation, trait fetch, resolve, tier dispatch, telemetry
    - Production fast path with no clone, mutation, or timer; mutate path applies mutator and jitter; honeypot path never calls the production handler and returns a production-style 500 on generation failure with a `honeypot_failed` event
    - Reject `POST /api/agents/invoke` with `403 lateral_exec_disabled` when `allow_lateral_exec` is false, before any agent code runs
    - Emit bounded asynchronous telemetry; contain no trait thresholds or tier-selection logic
    - _Requirements: 4.1, 4.4, 4.5, 7.1, 7.2, 7.4, 7.5, 8.1, 8.2, 8.4, 8.6, 10.1, 10.7, 12.2, 12.4, 20.3, 20.6_

  - [ ]* 6.14 Write property test for production passthrough
    - **Property 6: Production mode is a byte-for-byte passthrough**
    - **Validates: Requirements 7.1, 7.4**

  - [ ]* 6.15 Write property test for production routing
    - **Property 14: Production-mode legitimate identities never reach the honeypot or mutation**
    - **Validates: Requirements 7.1, 10.1**

  - [ ]* 6.16 Write property test for honeypot isolation from production
    - **Property 18: Honeypot never calls production and returns no real data**
    - **Validates: Requirements 10.1, 10.6**

  - [ ]* 6.17 Write property test for the lateral-exec guard
    - **Property 24: Lateral-exec guard blocks invocation**
    - **Validates: Requirements 12.2**

- [x] 7. Swarm Correlator (M2)
  - [x] 7.1 Implement pure scoring functions in `apps/defense-core/src/correlator/scoring.ts`
    - Endpoint vectors and cosine, inter-arrival clustering, `swarm_score`, `exfil_slice_entropy`, `worm_hop_depth` with tolerant header parsing, clustering with stable ids, `cluster_sync_index`
    - _Requirements: 6.2, 6.3, 6.4, 6.5, 6.6, 6.8_

  - [x] 7.2 Implement the `Correlator` class
    - 30 s sliding window with eviction at every evaluation, in-memory state only, identity-to-cluster map, sticky canary set cleared by `resetRun`
    - `getTraits` never throws: on failure return the last traits within the window or defaults and emit `trait_computation_failed`
    - `markCanary` emits one canary alert event within 1 s containing identity, cluster id, token, match type, and timestamp
    - _Requirements: 6.1, 6.7, 6.9, 11.2, 11.3, 11.7_

  - [ ]* 7.3 Write property test for trait bounds
    - **Property 10: Correlator traits are bounded and zero in the defined empty cases**
    - **Validates: Requirements 6.2, 6.3, 6.4, 6.5, 6.7**

  - [ ]* 7.4 Write property test for the 30-second window
    - **Property 11: Traits depend only on the 30-second window**
    - **Validates: Requirements 6.1**

  - [ ]* 7.5 Write property test for cluster assignment
    - **Property 12: Cluster assignment invariants**
    - **Validates: Requirements 6.6**

  - [ ]* 7.6 Write property test for malformed hop headers
    - **Property 13: Malformed hop headers never lower or reject**
    - **Validates: Requirements 6.8**

  - [ ]* 7.7 Write property test for the canary tripwire with the Correlator
    - **Property 22: Canary tripwire fires exactly on issued tokens**
    - **Validates: Requirements 11.1, 11.2, 11.5, 11.6**

  - [ ]* 7.8 Write property test for sticky canary state
    - **Property 23: Canary state is sticky within a run**
    - **Validates: Requirements 11.3, 18.7**

- [x] 8. Defense-core service (M2)
  - [x] 8.1 Implement stores and production handlers
    - `CustomerStore` with 2,000 records from a fixed-seed PRNG, `SecretStore`, and `AgentMesh` (agent_a, agent_b, agent_c, data_store) with hop header propagation through the full middleware and per-run infection tracking
    - Route handlers for `GET /api/customers`, `GET /api/secrets`, `POST /api/agents/invoke` with Zod request and response schemas
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7_

  - [x] 8.2 Wire the Defense_Core server
    - Identity resolution (`Authorization`, `x-api-key`, `x-agent-session`) with `401 missing_identity` and no data
    - Register `morphflagPlugin` with the Correlator, honeypot, tripwire, and telemetry; track `canary_bytes_exfiltrated` and `real_bytes_leaked` per run
    - `POST /internal/refresh-flags` restricted to internal CIDRs plus `x-internal-token`, returning 200 or 502; `GET /telemetry/stream` SSE with a 10,000-event ring buffer; `GET /telemetry/metrics`; `POST /sim/runs` run controller (reset, begin, end); `/healthz`
    - Read the Environment Key from the shared bootstrap volume; defer serving until it loads
    - _Requirements: 1.4, 5.8, 5.9, 9.1, 9.2, 9.5, 9.6, 11.4, 11.7, 16.1, 20.5_

  - [ ]* 8.3 Write property test for customer slices
    - **Property 7: Customer dataset slices are correct and deterministic**
    - **Validates: Requirements 5.1, 5.2**

  - [ ]* 8.4 Write property test for invalid request rejection
    - **Property 8: Invalid requests are rejected without side effects**
    - **Validates: Requirements 5.6, 5.7, 20.6**

  - [ ]* 8.5 Write property test for hop header propagation
    - **Property 9: Hop headers propagate correctly**
    - **Validates: Requirements 5.5**

  - [ ]* 8.6 Write property test for refresh hook access control
    - **Property 17: Refresh hook accepts only internal callers**
    - **Validates: Requirements 9.6**

- [x] 9. M2 automated verification (M2)
  - [x] 9.1 Write the legitimate-traffic and overhead test
    - Send at least 1,000 requests from identities below the `Suspect_Moving_Target` threshold after a 100-request warm-up
    - Assert status and body are identical to the handler without middleware, p50 overhead under 1 ms (reported), and p95 overhead under 2 ms
    - _Requirements: 7.2, 7.3, 13.1, 13.4_

  - [x] 9.2 Write the micro-exfiltration test
    - Drive 12 attacker identities over offsets 0 to 1200 and 8 legitimate identities with a fixed seed using an in-test scripted driver
    - Assert attacker requests after 10 s hit the honeypot with the production status and schema, are not 403, and all records carry canary tokens; legitimate requests get production data and `false_positive_rate` is 0; Correlator scores meet the 0.72 and 0.40 bounds
    - _Requirements: 6.10, 7.6, 13.2, 13.5_

  - [x] 9.3 Write the prompt-worm test
    - Run a seeded A to B to C to Data Store chain with an in-test driver and assert zero infections and `worm_R0` of 0 after kill-switch activation
    - _Requirements: 12.3, 13.3_

  - [x] 9.4 Configure the M2 suite for single-run mode
    - Add an `npm run test:m2` script using `vitest --run` that exits non-zero on any failure, and confirm repeated seeded runs give identical results
    - _Requirements: 13.6_

- [x] 10. Checkpoint - M2 complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 11. Red-Team Swarm Simulator (M3)
  - [x] 11.1 Implement seeded PRNG, seed validation, and event timeline in `apps/swarm-sim`
    - `mulberry32`, `validateSeed` (integer 0 to 4294967295, error states the range, no traffic or timeline on rejection), generated seed when absent
    - `EventTimeline` writer with millisecond offsets, labels kept out of wire requests
    - _Requirements: 14.5, 14.6, 18.8, 19.1, 19.2, 19.5, 19.6_

  - [x] 11.2 Implement the three playbooks
    - `micro_exfil_swarm`: 12 keys with 100-record slices over 0 to 1200, at most 1 request/s per key, plus 8 legitimate keys
    - `adaptive_recon_swarm`: 10 keys per agent, switch to an unused key and changed path or query after a 403, stop on exhaustion
    - `agent_prompt_worm`: chain A to B to C to Data Store with `x-trace-origin` and `x-hop-depth` 1, 2, 3; stop at the first rejected hop and record infections
    - At least 8 legitimate identities active for the full attack duration in every playbook
    - _Requirements: 14.2, 14.3, 14.4, 14.6_

  - [x] 11.3 Implement `ScriptedRunner` and `LlmRunner`
    - Scripted runner calls only Defense_Core; stops as `incomplete` after 3 consecutive refusals or 5 s timeouts and keeps the partial timeline
    - LLM runner (opt-in, OpenAI-compatible) uses a 30 s timeout, stops after 3 consecutive errors with no fallback, and marks the run non-deterministic
    - _Requirements: 14.1, 14.7, 14.8, 14.9_

  - [ ]* 11.4 Write property test for playbook structure
    - **Property 25: Playbook plans satisfy their structural invariants**
    - **Validates: Requirements 14.2, 14.3, 14.4, 14.6**

  - [ ]* 11.5 Write property test for plan determinism
    - **Property 26: Simulation plans are deterministic per seed and hide labels**
    - **Validates: Requirements 14.5, 14.6, 18.3, 19.1**

  - [ ]* 11.6 Write property test for seed validation
    - **Property 37: Seed validation**
    - **Validates: Requirements 18.8, 19.5, 19.6**

  - [ ]* 11.7 Write unit tests for runners
    - Scripted runner makes no external calls; LLM timeout and 3-error stop; unreachable-target stop marks the run incomplete
    - _Requirements: 14.1, 14.8, 14.9_

- [x] 12. Blue-Team Agent (M3)
  - [x] 12.1 Implement pure `diagnose` and `planMutation`
    - Attack class precedence: worm, micro_exfil, adaptive_recon, unknown
    - Mutation mapping: lateral-exec override for the cluster, fresh `canary_seed`, threshold step of at most 0.05 with floor 0.30 and `High_Confidence_Swarm` strictly above `Suspect_Moving_Target`, none for unknown
    - _Requirements: 15.2, 15.3_

  - [x] 12.2 Implement the policy store client, mutation executor, rollback stack, and HITL gate
    - Management API / MCP calls with 5 s timeout, 3 total attempts, compensation to the pre-mutation state, and `mutation_failed` events
    - LIFO `MutationRecord` stack; atomic `rollback()` with compensation and a `nothing_to_rollback` result
    - HITL pending queue with approve, reject, and 120 s expiry recorded in the audit feed
    - _Requirements: 15.4, 15.5, 15.6, 15.7, 15.8, 15.9_

  - [x] 12.3 Wire the Blue-Team Agent into Defense_Core
    - Subscribe to Correlator cluster and canary alerts (delivered within 1 s), produce a diagnosis within 2 s, apply the mutation, then call the refresh hook within 500 ms
    - Expose `POST /blue-team/rollback`, approve, reject, and HITL toggle endpoints; emit `policy_mutation` events including rollback with actor, before, and after values; forward `unknown` diagnoses to the War_Room stream
    - _Requirements: 9.3, 15.1, 15.2, 15.3, 15.4, 15.5, 15.6, 17.3_

  - [ ]* 12.4 Write property test for diagnosis
    - **Property 27: Diagnosis follows the attack-class precedence**
    - **Validates: Requirements 15.2**

  - [ ]* 12.5 Write property test for mutation planning bounds
    - **Property 28: Planned mutations respect safety bounds**
    - **Validates: Requirements 15.3**

  - [ ]* 12.6 Write property test for rollback
    - **Property 29: Rollback restores the pre-mutation policy atomically**
    - **Validates: Requirements 15.6, 15.9, 17.3, 17.5**

  - [ ]* 12.7 Write property test for failed mutations
    - **Property 30: Failed mutation leaves no partial policy**
    - **Validates: Requirements 15.7**

  - [ ]* 12.8 Write unit tests for the HITL gate
    - Hold, approve, reject, and 120 s expiry with fake timers
    - _Requirements: 15.5, 15.8_

- [x] 13. Checkpoint - M3 complete
  - Ensure all tests pass, ask the user if questions arise.

- [x] 14. Metrics from the event timeline (M4)
  - [x] 14.1 Implement `computeMetrics` in `packages/morphflag-sdk/src/metrics.ts`
    - Pure folds for `real_bytes_leaked`, `canary_bytes_exfiltrated`, `MTTC_ms` (null when not contained), `worm_R0`, `false_positive_rate`, canary hit count, and nearest-rank p50/p95/p99
    - _Requirements: 11.4, 12.3, 18.4, 19.3, 19.4_

  - [ ]* 14.2 Write property test for metrics
    - **Property 33: Metrics are pure folds over the timeline**
    - **Validates: Requirements 11.4, 12.3, 13.3, 18.4, 19.3, 19.4**

  - [ ]* 14.3 Write property test for timeline completeness
    - **Property 38: Timeline completeness**
    - **Validates: Requirements 19.2**

- [x] 15. War-Room live topology and audit feed (M4)
  - [x] 15.1 Implement the pure reducer and audit feed logic in `apps/war-room/src/state`
    - `reduce` for telemetry and stream status, `nodeVisual`, severed edges, cluster grouping, "no data" metrics, stale flag, audit feed newest first with 500-entry retention and all required fields
    - _Requirements: 16.2, 16.3, 16.4, 16.5, 16.6, 16.7, 16.8, 17.1, 17.4_

  - [x] 15.2 Build the Next.js App Router UI
    - `EventSource` client reconnecting every 3 s or less, topology view (green production, distinct mutate state, red grouped honeypot, severed edges), metrics panel, audit feed
    - "Rollback Policy" single-click control disabled when no reversible mutation exists or a rollback is in flight, with an error indication and re-enable on failure or after 5 s; HITL toggle with approve and reject controls
    - _Requirements: 16.1, 16.2, 16.3, 16.4, 16.5, 16.6, 16.7, 16.8, 17.1, 17.2, 17.4, 17.5, 17.6_

  - [ ]* 15.3 Write property test for the topology reducer
    - **Property 31: Topology reducer maps events to visuals**
    - **Validates: Requirements 16.2, 16.3, 16.4, 16.5, 16.6, 16.7, 16.8**

  - [ ]* 15.4 Write property test for the audit feed
    - **Property 32: Audit feed ordering, retention, and required fields**
    - **Validates: Requirements 17.1, 17.4**

  - [ ]* 15.5 Write component tests for rollback and reconnect
    - React Testing Library tests for the Rollback button states, stale indicator, and reconnect behavior
    - _Requirements: 16.7, 17.2, 17.5, 17.6_

- [x] 16. Research Benchmark Lab (M4)
  - [x] 16.1 Implement benchmark orchestration and Static Hard Block baseline
    - For each mode (`no_defense`, `static_hard_block`, `morphflag`): reset Flagsmith policy to bootstrap defaults, call `correlator.resetRun()`, run the same playbook and seed, enforce a 300 s cap, then `computeMetrics`
    - Hard Block returns 403 when Local Evaluation returns any non-default flag for the live traits; it never creates a Flagsmith `defense_mode` variant
    - Mark the run `failed` with mode name and cause on any mode failure, keeping the partial timeline
    - _Requirements: 18.1, 18.3, 18.6, 18.7, 18.8, 18.9, 19.2_

  - [x] 16.2 Implement Benchmark Bundle export
    - Produce JSON and CSV from a single action with identical values; report the failing format and keep the timeline and metrics for retry; never export a failed run as complete; export within 10 s of completion
    - _Requirements: 18.4, 18.5, 18.9, 19.3, 19.7_

  - [x] 16.3 Build the Benchmark Lab War-Room page
    - Playbook and seed form with validation errors, per-mode side-by-side charts for MTTC, real data leaked, worm R0, and false positive rate sourced from the bundle, plus the export control
    - _Requirements: 18.1, 18.2, 18.5, 18.8, 18.9_

  - [ ]* 16.4 Write property test for same-seed metrics
    - **Property 34: Same seed yields identical metrics**
    - **Validates: Requirements 18.3, 19.1, 13.6**

  - [ ]* 16.5 Write property test for bundle agreement
    - **Property 35: Benchmark bundle JSON and CSV agree**
    - **Validates: Requirements 18.2, 18.4, 18.5, 19.3**

  - [ ]* 16.6 Write property test for the Hard Block baseline
    - **Property 36: Hard Block baseline mirrors the segment rules and stays out of Flagsmith**
    - **Validates: Requirements 18.6**

- [x] 17. Quality gates and integration (M4)
  - [x] 17.1 Add static check scripts
    - Script scanning all sources for `TODO`, `FIXME`, `XXX` (case-insensitive) and for threshold literals or tier-selection logic in Defense_Core and the SDK; wire into the root `npm run check`
    - Ensure `tsc --noEmit` passes for every package
    - _Requirements: 4.4, 4.5, 20.1, 20.3, 20.4_

  - [ ]* 17.2 Write compose-level integration tests
    - Verify healthy startup, bootstrap failure blocking defense-core, restart yielding one project, live Flagsmith edit applied within 5 s, and refresh hook confirmation within 1000 ms
    - _Requirements: 1.2, 1.5, 1.6, 1.7, 9.2, 9.4, 20.5_

- [x] 18. Final checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for a faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation between milestones
- Property tests validate universal correctness properties from design.md; unit and integration tests validate examples and edge cases
- This workflow only produces planning artifacts; begin execution by opening this file and clicking "Start task"

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2"] },
    { "id": 2, "tasks": ["1.3", "2.1", "6.1", "6.5", "6.9", "6.12", "7.1", "8.1", "11.1", "12.1", "14.1", "15.1"] },
    { "id": 3, "tasks": ["2.2", "6.2", "6.3", "6.4", "6.6", "6.7", "6.8", "6.10", "6.11", "7.2", "8.3", "8.4", "8.5", "11.2", "12.4", "12.5", "14.2", "14.3"] },
    { "id": 4, "tasks": ["2.3", "2.4", "3.1", "4.1", "6.13", "7.3", "7.4", "7.5", "7.6", "7.8", "11.3", "11.4", "11.5", "11.6", "12.2", "15.2", "15.3", "15.4"] },
    { "id": 5, "tasks": ["4.2", "6.14", "6.15", "6.16", "6.17", "7.7", "8.2", "11.7", "12.6", "12.7", "12.8", "15.5"] },
    { "id": 6, "tasks": ["8.6", "9.1", "9.2", "9.3", "12.3", "16.1"] },
    { "id": 7, "tasks": ["9.4", "16.2", "16.4", "16.6", "17.1"] },
    { "id": 8, "tasks": ["16.3", "16.5", "17.2"] }
  ]
}
```
