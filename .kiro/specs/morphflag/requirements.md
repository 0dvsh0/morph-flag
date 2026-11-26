# Requirements Document

## Introduction

MorphFlag is an autonomous Moving-Target Defense (MTD) and AI swarm containment control plane built on self-hosted open-source Flagsmith. It defends mock enterprise APIs against coordinated AI swarm attacks (multi-identity low-and-slow micro-exfiltration, synchronized recon, and self-replicating prompt/tool worms) where traditional WAFs, rate limiters, and hard 403 blocks fail or tip off adaptive adversaries.

The system uses the Flagsmith Server-Side SDK in Local Evaluation Mode to evaluate Segments and Remote Config locally in microseconds, computing live risk traits per request from a Swarm Correlator and passing them inline. Based on policy evaluated entirely inside Flagsmith, the Enforcement Middleware silently mutates the attack surface (Tier 1), diverts the swarm into a deterministic watermarked Shadow Honeypot (Tier 2), or severs east-west worm propagation (Tier 3), with zero impact on legitimate traffic. An autonomous Blue-Team Agent adapts policy via the Flagsmith Management API / MCP Server with full Audit Log traceability and one-click human rollback. A War-Room visualizer and a reproducible Research Benchmark Lab compare defense strategies across MTTC, exfiltrated bytes, worm R0, and false-positive collateral.

These requirements are organized to follow the strict milestone execution order: M1 Infra & Flagsmith Bootstrap, M2 Correlator + MTD/Honeypot Middleware, M3 Red-Team Simulator + Blue-Team Agent, and M4 War-Room Visualizer + Research Benchmark Lab.

### Source Discrepancies Noted During Authoring

- **Remote Config field naming**: Section 3 of the source context references Remote Config fields `jitter_ms`, `schema_noise_level`, and `canary_prefix`, while Section 4 defines `mtd_policy_config` as `{jitter_ms, schema_noise, canary_seed, log_payloads}`. Section 4 is treated as authoritative. Requirements use `jitter_ms`, `schema_noise`, `canary_seed`, and `log_payloads`.
- **Middleware overhead**: Hard Architectural Law 2 states a `< 1ms` middleware overhead target for legitimate traffic, while the M2 test criteria state `< 2ms`. Both are captured precisely: `< 1ms` is the design target and `< 2ms` is the automated-test ceiling.
- **Hard Block mode**: The "Hard 403 Block" mode is a benchmark comparison baseline only. It is NOT part of the Flagsmith policy schema (defense_mode variants are production, mutate, honeypot, quarantine).
- **Assumed values not stated in the source**: The following values were chosen during refinement and are not given in the source context: `jitter_ms` upper bound of 10000; `canary_seed` length of 1–64 characters; `worm_hop_depth` upper bound of 64; a 10-second detection deadline for "within seconds"; a minimum swarm cluster size of 2 identities; fail-open behavior (default flag values) when Local Evaluation or the Correlator fails; a 2,000-record customer dataset with page size 1–100; a Blue-Team threshold tightening step of at most 0.05 with a floor of 0.30; and a 120-second HITL approval timeout.

## Glossary

- **MorphFlag**: THE System. The overall autonomous MTD and AI swarm containment control plane defined by this specification.
- **Flagsmith**: THE Control_Plane. Self-hosted open-source feature-flag server (API + Postgres + UI) that stores all defense policy (Features, Remote Config, Segments, Overrides) and provides the Audit Log.
- **Bootstrap_Script**: The `scripts/bootstrap-flagsmith.ts` script that provisions and reconciles the MorphFlag Flagsmith project, Environment, flags, and Segments through the Flagsmith Management API.
- **Defense_Core**: The `apps/defense-core` service that hosts the mock enterprise APIs, the Enforcement Middleware, the Swarm Correlator, the Shadow Honeypot, the `/internal/refresh-flags` hook, and the live telemetry stream.
- **Local Evaluation**: A Flagsmith Server-Side SDK mode in which the SDK downloads the Environment Document and evaluates flags, segment rules, and overrides locally with zero network round-trip per request. It does not read persisted traits from the Flagsmith database.
- **Environment Document**: The downloaded Flagsmith payload containing flags, segment rules, segment overrides, and identity overrides used for Local Evaluation.
- **Segment**: A Flagsmith grouping rule that matches identities by trait thresholds and applies segment-level flag and Remote Config overrides. Segments are evaluated top-to-bottom by priority.
- **Remote Config**: Flagsmith flag values (String, JSON, or Boolean) that carry configuration data, such as `defense_mode`, `mtd_policy_config`, `allow_lateral_exec`, and `canary_exfil_trap`.
- **Identity Override**: A Flagsmith per-identity flag override used for emergency targeting of a specific Non-Human Identity.
- **Non-Human Identity (NHI)**: A distinct machine actor identified by an API key, service account, or AI agent session. The unit of correlation and policy targeting.
- **Swarm Correlator**: THE Correlator. The sliding-window (30 second) cross-identity graph engine that computes live risk traits from request telemetry.
- **swarm_score**: A live risk trait (0.0–1.0) measuring Synchronized Fan-Out, the cosine similarity of accessed endpoints combined with tight inter-arrival clustering across distinct identities.
- **cluster_sync_index**: A live risk trait quantifying temporal synchronization (inter-arrival clustering) among identities assigned to the same swarm cluster.
- **exfil_slice_entropy**: A live risk trait measuring complementary pagination / ID-range scraping (Micro-Exfiltration Slice Entropy) across multiple accounts that together cover a contiguous data range.
- **worm_hop_depth**: A live risk trait tracking East-West Worm Lineage depth, the number of internal agent-to-agent hops derived from `x-trace-origin`, `x-hop-depth`, and normalized payload n-gram similarity.
- **canary_triggered**: A boolean live risk trait set true when any identity in a cluster reuses, echoes, or attempts to egress a watermark/canary token planted in honeypot data.
- **swarm_cluster_id**: The identifier of a correlated group of identities. Used to deterministically seed honeypot synthetic data so all members observe a consistent fake world.
- **Shadow Honeypot**: THE Honeypot. A deterministic, schema-faithful decoy that returns synthetic data matching production JSON schema, HTTP status codes, and realistic latency, seeded by `swarm_cluster_id` and embedding canary tokens.
- **Enforcement Middleware**: THE Middleware. The MorphFlag request middleware that evaluates `defense_mode`, `allow_lateral_exec`, and `mtd_policy_config` via Local Evaluation and applies the resulting defense tier.
- **defense_mode**: A Flagsmith String/Multivariate Remote Config flag with variants `production`, `mutate`, `honeypot`, and `quarantine`; default `production`.
- **mtd_policy_config**: A Flagsmith JSON Remote Config flag; default `{"jitter_ms": 0, "schema_noise": false, "canary_seed": "v1", "log_payloads": false}`.
- **allow_lateral_exec**: A Flagsmith Boolean kill-switch flag controlling east-west inter-agent execution; default `true`.
- **canary_exfil_trap**: A Flagsmith Boolean flag enabling canary exfiltration detection; default `true`.
- **Tier 1 (mutate)**: Silent attack-surface mutation (schema noise, jitter) applied to suspected swarm identities.
- **Tier 2 (honeypot)**: Diversion of the swarm into the Shadow Honeypot.
- **Tier 3 (quarantine)**: Severing of east-west worm propagation via `allow_lateral_exec = false` plus quarantine.
- **Blue-Team Agent**: THE Blue_Team_Agent. An autonomous defender that monitors alerts and canary triggers, diagnoses attack class, and mutates Flagsmith policy via the Management API / MCP Server.
- **Red-Team Swarm Simulator**: THE Simulator. A deterministic multi-agent runner executing attack playbooks and legitimate traffic.
- **War-Room**: THE War_Room. The Next.js real-time topology, audit, and benchmark dashboard.
- **Research Benchmark Lab**: THE Benchmark_Lab. The reproducible A/B/n experiment runner comparing defense modes.
- **MTTC (Mean Time to Contain)**: Elapsed time in milliseconds from attack onset to effective containment, recorded as `MTTC_ms`.
- **R0 (Worm Reproduction Rate)**: The average number of downstream agents infected per infected agent during a prompt-worm run, recorded as `worm_R0`.
- **Hard Block mode**: A benchmark baseline that returns HTTP 403 to suspected identities. A comparison baseline only, not part of the Flagsmith policy schema.
- **Management API / MCP Server**: The Flagsmith administrative interface (REST Management API and/or Flagsmith MCP Server) used by the Blue-Team Agent to mutate policy.
- **Human-in-the-Loop (HITL)**: An optional approval toggle requiring human confirmation before the Blue-Team Agent applies a policy mutation.
- **Benchmark Bundle**: The exported JSON/CSV artifact containing `MTTC_ms`, `real_bytes_leaked`, `canary_bytes_exfiltrated`, `worm_R0`, `false_positive_rate`, and `flagsmith_mutations_log`.

## Requirements

### Requirement 1: Self-Hosted Infrastructure Orchestration (M1)

**User Story:** As a platform engineer, I want the entire MorphFlag stack to start from a single command, so that I can run the control plane, defense core, and UI locally without manual setup.

#### Acceptance Criteria

1. THE MorphFlag SHALL provide a `docker-compose.yml` at the monorepo root that defines self-hosted Flagsmith (API and UI), Postgres, Redis, the defense-core service, and the war-room service as composed services, each with a declared health check.
2. WHEN an operator runs `docker compose up` on a host with Docker installed and no other manual setup, THE MorphFlag SHALL bring every composed service to a healthy state within 180 seconds, where healthy means the Flagsmith UI and API, the defense-core APIs (`GET /api/customers`, `GET /api/secrets`, `POST /api/agents/invoke`), and the war-room UI each return a successful response from the host on the ports documented in `README.md`.
3. THE MorphFlag SHALL organize the codebase as a monorepo whose root contains `docker-compose.yml`, `scripts/bootstrap-flagsmith.ts`, `packages/morphflag-sdk`, `apps/defense-core`, `apps/swarm-sim`, `apps/war-room`, and `README.md`.
4. WHEN `docker compose up` runs and Flagsmith becomes healthy, THE MorphFlag SHALL execute `scripts/bootstrap-flagsmith.ts` automatically before the defense-core service accepts requests, and SHALL supply the resulting server-side Environment Key to the defense-core service without any manual copy step, so that all Flags, Segments, and Overrides defined in Requirement 2 are live and evaluated by default.
5. IF a composed service does not become healthy within 180 seconds of `docker compose up`, THEN THE MorphFlag SHALL report the failing service name and the failure cause (the last failed health-check result or the container exit status) in the operator's `docker compose` output, and SHALL NOT start services that depend on the failing service.
6. IF `scripts/bootstrap-flagsmith.ts` fails during `docker compose up`, THEN THE MorphFlag SHALL exit the bootstrap step with a non-zero status, report the failure reason to the operator, and keep the defense-core service from accepting requests, so that it never serves traffic without the defined Flagsmith policy.
7. WHEN an operator runs `docker compose up` again after a previous run, THE MorphFlag SHALL reuse the persisted Postgres data and re-run `scripts/bootstrap-flagsmith.ts` in its idempotent reconcile mode (Requirement 2, criterion 11), resulting in exactly one MorphFlag project with no duplicate flags or Segments.

### Requirement 2: Idempotent Flagsmith Schema Bootstrap (M1)

**User Story:** As a platform engineer, I want Flagsmith automatically provisioned with the exact MorphFlag policy schema, so that defense policy exists and is editable from the Flagsmith UI on first run.

#### Acceptance Criteria

1. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create, through the Flagsmith Management API, exactly one MorphFlag Flagsmith project containing at least one Environment that has a server-side Environment Key.
2. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create the `defense_mode` String/Multivariate Remote Config flag with default value `production` and exactly the four variants `production`, `mutate`, `honeypot`, and `quarantine`.
3. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create the `mtd_policy_config` JSON Remote Config flag with default value `{"jitter_ms": 0, "schema_noise": false, "canary_seed": "v1", "log_payloads": false}`.
4. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create the `allow_lateral_exec` Boolean flag with default value `true`.
5. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create the `canary_exfil_trap` Boolean flag with default value `true`.
6. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create the Segment `Confirmed_Swarm_Canary_Hit` with the single rule `canary_triggered == true`, with Segment overrides that set `defense_mode` to `honeypot` and set `mtd_policy_config` to `{"jitter_ms": 180, "schema_noise": true, "canary_seed": "trap_alpha", "log_payloads": true}`.
7. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create the Segment `Worm_Propagation_Detected` with the single rule `worm_hop_depth >= 2`, with Segment overrides that set `allow_lateral_exec` to `false` and `defense_mode` to `quarantine`.
8. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create the Segment `High_Confidence_Swarm` with the single rule `swarm_score >= 0.72`, with a Segment override that sets `defense_mode` to `honeypot`.
9. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL create the Segment `Suspect_Moving_Target` with the single rule `swarm_score >= 0.40`, with Segment overrides that set `defense_mode` to `mutate` and set `mtd_policy_config` to `{"jitter_ms": 120, "schema_noise": true}`.
10. WHEN `scripts/bootstrap-flagsmith.ts` runs, THE Bootstrap_Script SHALL assign Segment override priorities in the order `Confirmed_Swarm_Canary_Hit` (priority 1, highest), `Worm_Propagation_Detected` (priority 2), `High_Confidence_Swarm` (priority 3), and `Suspect_Moving_Target` (priority 4), so that Segments are evaluated top-to-bottom in that order.
11. IF the MorphFlag project, Environment, any of the four flags, or any of the four Segments already exist when `scripts/bootstrap-flagsmith.ts` runs, THEN THE Bootstrap_Script SHALL update each existing entity's default values, variants, rules, override values, and priorities to match criteria 1–10 without creating a second entity of the same name, so that after any number of consecutive runs Flagsmith contains exactly one project, one flag of each name, and one Segment of each name.
12. WHEN `scripts/bootstrap-flagsmith.ts` completes successfully, THE Bootstrap_Script SHALL print the project name, the Environment name, and the server-side Environment Key used for Local Evaluation to standard output, SHALL NOT print the Management API credentials, and SHALL exit with code 0.
13. IF the Flagsmith Management API does not respond successfully after 30 connection attempts spaced 2 seconds apart (60 seconds total), THEN THE Bootstrap_Script SHALL exit with a non-zero code and print an error message indicating that the Flagsmith Management API is unreachable.
14. IF the Management API credentials are missing or the Flagsmith Management API rejects them, THEN THE Bootstrap_Script SHALL exit with a non-zero code before creating or modifying any project, flag, or Segment, and print an error message indicating an authentication failure.
15. IF a create or update operation for a project, Environment, flag, or Segment fails after the Flagsmith Management API is reachable and authenticated, THEN THE Bootstrap_Script SHALL stop processing, exit with a non-zero code, print an error message naming the entity that failed, and leave already-provisioned entities in place so that the next run reconciles them under criterion 11.

### Requirement 3: Local Evaluation Smoke Test (M1)

**User Story:** As a platform engineer, I want a smoke test that evaluates policy with inline live traits, so that I can verify the Local Evaluation signal-vs-policy split works before building the middleware.

#### Acceptance Criteria

1. WHEN an operator runs the Local Evaluation smoke test with a single command after `scripts/bootstrap-flagsmith.ts` has completed, THE MorphFlag SHALL initialize the flagsmith-nodejs SDK in Local Evaluation Mode using the server-side Environment Key printed by the Bootstrap_Script and complete the initial Environment Document fetch within 10 seconds.
2. WHEN the smoke test evaluates a test case, THE MorphFlag SHALL call `flagsmith.getIdentityFlags(identityId, liveTraits)` with a distinct `identityId` per test case that has no Identity Override, passing all five live traits (`swarm_score`, `cluster_sync_index`, `exfil_slice_entropy`, `worm_hop_depth`, `canary_triggered`) inline, where every trait not under test is set to the baseline values `swarm_score` = `0.0`, `cluster_sync_index` = `0.0`, `exfil_slice_entropy` = `0.0`, `worm_hop_depth` = `0`, and `canary_triggered` = `false`.
3. WHEN the smoke test passes live traits with `swarm_score` of `0.80` or the boundary value `0.72`, THE MorphFlag SHALL resolve `defense_mode` to `honeypot` and `allow_lateral_exec` to `true`.
4. WHEN the smoke test passes live traits with `swarm_score` of `0.50` or the boundary value `0.40`, THE MorphFlag SHALL resolve `defense_mode` to `mutate` and resolve `mtd_policy_config` with `jitter_ms` equal to `120` and `schema_noise` equal to `true`.
5. WHEN the smoke test passes live traits with `canary_triggered` equal to `true`, THE MorphFlag SHALL resolve `defense_mode` to `honeypot` and resolve `mtd_policy_config` to `{"jitter_ms": 180, "schema_noise": true, "canary_seed": "trap_alpha", "log_payloads": true}`.
6. WHEN the smoke test passes live traits with `worm_hop_depth` of `2`, THE MorphFlag SHALL resolve `allow_lateral_exec` to `false` and `defense_mode` to `quarantine`, and WHEN the smoke test passes live traits with `worm_hop_depth` of `1`, THE MorphFlag SHALL resolve `allow_lateral_exec` to `true` and `defense_mode` to `production`.
7. WHEN the smoke test passes live traits with `swarm_score` of `0.10` or the boundary value `0.39`, THE MorphFlag SHALL resolve `defense_mode` to `production`, `allow_lateral_exec` to `true`, and `mtd_policy_config` to the default `{"jitter_ms": 0, "schema_noise": false, "canary_seed": "v1", "log_payloads": false}`.
8. WHEN the smoke test passes live traits with `canary_triggered` equal to `true`, `worm_hop_depth` of `2`, and `swarm_score` of `0.80` in a single evaluation, THE MorphFlag SHALL resolve `defense_mode` to `honeypot` from the higher-priority `Confirmed_Swarm_Canary_Hit` Segment and resolve `allow_lateral_exec` to `false` from the `Worm_Propagation_Detected` Segment.
9. WHEN the smoke test finishes all test cases, THE MorphFlag SHALL print a pass or fail result for each test case showing the input traits, the expected flag values, and the resolved flag values, and SHALL exit with code `0` only if every test case passes and a non-zero code otherwise.
10. IF the SDK cannot complete the initial Environment Document fetch within 10 seconds, or the server-side Environment Key is missing or rejected, THEN THE MorphFlag SHALL stop the smoke test without evaluating any test case, print an error message identifying the failure cause, and exit with a non-zero code.

### Requirement 4: Reusable Local-Evaluation MTD Middleware Package (M2)

**User Story:** As a backend developer, I want the MTD and honeypot logic packaged as reusable drop-in middleware, so that any Fastify service can adopt MorphFlag defense.

#### Acceptance Criteria

1. THE MorphFlag SHALL provide `packages/morphflag-sdk` as a Flagsmith Local Evaluation MTD and honeypot middleware package that a Fastify service enables with a single plugin registration call and without modifying the code of its existing route handlers.
2. WHEN the Middleware receives a request, THE Middleware SHALL call `flagsmith.getIdentityFlags(identityId, liveTraits)` with the Non-Human Identity identifier and the full live trait object supplied by the Correlator (`swarm_score`, `cluster_sync_index`, `exfil_slice_entropy`, `worm_hop_depth`, `canary_triggered`), and SHALL resolve `defense_mode`, `allow_lateral_exec`, and `mtd_policy_config` before the request reaches the route handler, without making a network call to Flagsmith for that request.
3. THE MorphFlag SHALL define Zod schemas for all API contracts, telemetry events, and Flagsmith Remote Config payloads, where the `defense_mode` schema accepts only `production`, `mutate`, `honeypot`, and `quarantine`, and the `mtd_policy_config` schema accepts `jitter_ms` as an integer from 0 to 10000, `schema_noise` as a boolean, `canary_seed` as a string of 1 to 64 characters, and `log_payloads` as a boolean, with any omitted field taking its value from the `mtd_policy_config` default `{"jitter_ms": 0, "schema_noise": false, "canary_seed": "v1", "log_payloads": false}`.
4. THE Middleware and the request handlers SHALL contain no hard-coded trait threshold values (including `0.40`, `0.72`, and `2`) and no logic that selects a defense tier from trait values, so that every threshold and containment decision comes from the flag values returned by Flagsmith Local Evaluation.
5. THE MorphFlag SHALL deliver complete runnable code in which no source file contains `TODO` or `FIXME` markers and no function body is an unimplemented placeholder stub.
6. IF a resolved Remote Config value fails its Zod schema validation, THEN THE Middleware SHALL substitute that flag's default value (`defense_mode` = `production`, `mtd_policy_config` = its default object), continue processing the request, and emit a telemetry event identifying the flag name and the Non-Human Identity.
7. IF a periodic or forced re-fetch of the Environment Document fails, THEN THE Middleware SHALL continue evaluating requests against the most recently fetched Environment Document and emit a telemetry event indicating the refresh failure.
8. IF no Environment Document has been fetched yet, or the Local Evaluation call throws an error for a request, THEN THE Middleware SHALL resolve `defense_mode` to `production`, `allow_lateral_exec` to `true`, and `mtd_policy_config` to its default value for that request, serve the request without returning an error caused by the evaluation failure, and emit a telemetry event indicating the evaluation failure.

### Requirement 5: Mock Enterprise Target APIs (M2)

**User Story:** As a developer, I want three realistic enterprise endpoints, so that the simulator has representative micro-exfiltration, recon, and worm-propagation targets.

#### Acceptance Criteria

1. WHEN a client sends `GET /api/customers` with an offset between 0 and 1,999 (default 0) and a page size between 1 and 100 (default 50), THE Defense_Core SHALL return the customer records at positions offset through offset plus page size minus 1 from a fixed dataset of 2,000 synthetic sensitive customer records, together with the total record count, as the micro-exfiltration target.
2. THE Defense_Core SHALL generate the `/api/customers` dataset deterministically, so that identical offset and page-size values return identical records across requests and across service restarts.
3. WHEN a client sends `GET /api/secrets`, THE Defense_Core SHALL return a deterministic set of synthetic internal configuration entries and key material, containing no real credentials, as the recon and credential-harvesting target.
4. WHEN a client sends `POST /api/agents/invoke` naming a target agent from the set Agent A, Agent B, Agent C, and Data Store, with an input payload of 1 to 16,384 characters and optional `x-trace-origin` and `x-hop-depth` headers (`x-hop-depth` an integer from 0 to 16), THE Defense_Core SHALL execute the named agent within the internal tool-using AI agent mesh and return the agent's output and the list of downstream agents it invoked, as the prompt-worm lateral-spread target.
5. WHEN an agent in the mesh invokes another agent through `POST /api/agents/invoke`, THE Defense_Core SHALL pass the inbound `x-trace-origin` value through unchanged, or set it to the originating request identifier if absent, and SHALL set `x-hop-depth` to the inbound value plus 1, or to 1 if absent.
6. THE Defense_Core SHALL define Zod request and response schemas for `/api/customers`, `/api/secrets`, and `/api/agents/invoke`, validate every inbound request against its request schema before the handler executes, and return production responses that conform to the corresponding response schema.
7. IF a request to `/api/customers`, `/api/secrets`, or `/api/agents/invoke` fails Zod request validation (including an offset outside 0 to 1,999, a page size outside 1 to 100, a payload outside 1 to 16,384 characters, an `x-hop-depth` outside 0 to 16, or an unknown target agent), THEN THE Defense_Core SHALL return an error response identifying the invalid field without executing the handler and without invoking any agent.
8. WHEN a request arrives at `/api/customers`, `/api/secrets`, or `/api/agents/invoke`, THE Defense_Core SHALL attribute the request to the Non-Human Identity identified by the presented API key, service account, or AI agent session.
9. IF a request to `/api/customers`, `/api/secrets`, or `/api/agents/invoke` presents no Non-Human Identity credential, THEN THE Defense_Core SHALL reject the request with an error response indicating missing identity without returning any record, secret, or agent output.

### Requirement 6: Swarm Correlator Engine (M2)

**User Story:** As a defender, I want live cross-identity risk traits computed per request, so that collective malicious behavior is detected without reading persisted traits.

#### Acceptance Criteria

1. THE Correlator SHALL compute live risk traits for each Non-Human Identity using only request telemetry received within the most recent 30 seconds, SHALL exclude any request older than 30 seconds at the time of evaluation, and SHALL NOT read persisted traits from the Flagsmith database.
2. WHEN a request arrives, THE Correlator SHALL compute `swarm_score` as a value from 0.0 to 1.0 inclusive by combining the cosine similarity between the endpoints accessed by the requesting identity and the endpoints accessed by other distinct identities within the 30-second window with the inter-arrival clustering of those identities' requests, and SHALL set `swarm_score` to 0.0 when no other distinct identity has sent a request within the window.
3. WHEN a request arrives, THE Correlator SHALL compute `exfil_slice_entropy` as a value from 0.0 to 1.0 inclusive measuring how far the pagination offsets or ID ranges requested by distinct identities within the 30-second window are non-overlapping and together cover a contiguous data range, and SHALL set `exfil_slice_entropy` to 0.0 when fewer than 2 distinct identities have requested paginated or ID-range data within the window.
4. WHEN an internal agent-to-agent call arrives on `POST /api/agents/invoke`, THE Correlator SHALL compute `worm_hop_depth` as an integer from 0 to 64 inclusive from `x-trace-origin`, `x-hop-depth`, and normalized payload n-gram similarity to calls within the 30-second window, where a call with no upstream agent lineage has depth 0 and each downstream hop sharing the same trace origin or a similar payload increases depth by 1.
5. WHEN a request arrives from an identity assigned to a swarm cluster, THE Correlator SHALL compute `cluster_sync_index` as a value from 0.0 to 1.0 inclusive from the inter-arrival clustering among identities in the same swarm cluster, and SHALL set `cluster_sync_index` to 0.0 for an identity not assigned to any swarm cluster.
6. WHEN the Correlator correlates 2 or more distinct identities within the 30-second window into a group, THE Correlator SHALL assign the same `swarm_cluster_id` to every member of that group, SHALL keep that `swarm_cluster_id` unchanged for the group while at least 2 of its members remain active within the window, and SHALL assign no `swarm_cluster_id` to an identity that is not correlated with any other identity.
7. WHEN the Middleware evaluates a request, THE Correlator SHALL supply a live trait object that conforms to its Zod schema and contains all five traits `swarm_score`, `cluster_sync_index`, `exfil_slice_entropy`, `worm_hop_depth`, and `canary_triggered` with no field omitted, where `canary_triggered` reflects the current state of the identity's swarm cluster and is `false` for an identity with no cluster or no canary hit.
8. IF `x-trace-origin` or `x-hop-depth` is missing or malformed (non-integer, negative, or greater than 64) on an internal agent-to-agent call, THEN THE Correlator SHALL compute `worm_hop_depth` from the remaining lineage and payload n-gram similarity signals, SHALL NOT report a `worm_hop_depth` lower than the depth derived from those signals, and SHALL NOT reject the request solely because of the header defect.
9. IF the Correlator fails to compute live traits for a request, THEN THE Correlator SHALL supply the most recently computed trait object for that identity within the 30-second window, or the default trait object (`swarm_score` 0.0, `cluster_sync_index` 0.0, `exfil_slice_entropy` 0.0, `worm_hop_depth` 0, `canary_triggered` false) when no such object exists, and SHALL emit a telemetry event identifying the identity and indicating the computation failure.
10. WHEN the `micro_exfil_swarm` playbook runs with 12 coordinated identities and 8 legitimate identities, THE Correlator SHALL report `swarm_score` greater than or equal to 0.72 for each of the 12 coordinated identities within 10 seconds of attack onset, and SHALL keep `swarm_score` below 0.40 for each of the 8 legitimate identities for the full run.

### Requirement 7: Legitimate Traffic Zero-Impact Guarantee (M2)

**User Story:** As a legitimate API consumer, I want normal requests served by real handlers with negligible overhead, so that defense never degrades legitimate service.

#### Acceptance Criteria

1. WHILE `defense_mode` resolves to `production` for an identity through Flagsmith Local Evaluation (no Segment matched, meaning `swarm_score` below the `Suspect_Moving_Target` threshold of `0.40`, `canary_triggered` equal to `false`, and `worm_hop_depth` below `2`), THE Middleware SHALL route the request to the real production handler and SHALL NOT route it to the Shadow Honeypot.
2. THE Middleware SHALL target a median (p50) added per-request overhead of less than 1 millisecond for requests from identities whose `defense_mode` resolves to `production`, where added overhead is the difference in server-side handling time for the same endpoint with the Middleware enabled versus disabled, and SHALL make zero network calls to Flagsmith per request.
3. WHEN the legitimate-traffic overhead test runs with the Environment Document already loaded, after a warm-up of 100 requests, over at least 1,000 requests from identities whose `defense_mode` resolves to `production`, THE Middleware SHALL add less than 2 milliseconds of per-request overhead at the 95th percentile.
4. WHILE serving an identity whose `defense_mode` resolves to `production`, THE Middleware SHALL return the production handler's HTTP status code and response body byte-for-byte unchanged, with no `jitter_ms` latency and no `schema_noise` applied.
5. IF Flagsmith Local Evaluation fails, or the Environment Document has not been loaded, or the Correlator cannot supply the live trait object for a request, THEN THE Middleware SHALL apply the Flagsmith default flag values (`defense_mode` = `production`, `allow_lateral_exec` = `true`, and `mtd_policy_config` = `{"jitter_ms": 0, "schema_noise": false, "canary_seed": "v1", "log_payloads": false}`), route the request to the real production handler, and emit a telemetry event indicating the evaluation failure and the affected identity.
6. WHEN the `micro_exfil_swarm` playbook runs with 12 swarm identities and 8 legitimate users, THE Middleware SHALL route 100% of the legitimate users' requests to the real production handler, so that the recorded `false_positive_rate` for legitimate users equals `0`.

### Requirement 8: Tier 1 Attack-Surface Mutation (M2)

**User Story:** As a defender, I want suspected swarm identities silently served a mutated attack surface, so that recon is degraded without alerting the adversary.

#### Acceptance Criteria

1. WHILE `defense_mode` resolves to `mutate` for an identity, THE Middleware SHALL delay each response to that identity by a duration selected between 0 and the `jitter_ms` value from `mtd_policy_config` (inclusive), such that the added latency of any single mutated response does not exceed `jitter_ms` plus 2 milliseconds and the mean added latency across 100 consecutive mutated responses is at least 25% of `jitter_ms`.
2. WHILE `defense_mode` resolves to `mutate` for an identity, THE Middleware SHALL return the HTTP status code and the set of response header names that the production handler returns for the same request, and SHALL NOT add any response header, body field, or status code that indicates the response was mutated.
3. WHEN Flagsmith Local Evaluation receives live traits with `swarm_score` greater than or equal to `0.40` and less than `0.72`, `canary_triggered` equal to `false`, and `worm_hop_depth` less than `2`, THE MorphFlag SHALL resolve `defense_mode` to `mutate` and resolve `mtd_policy_config` with `jitter_ms` equal to `120` and `schema_noise` equal to `true`.
4. WHILE `defense_mode` resolves to `mutate` for an identity and `schema_noise` in `mtd_policy_config` is `true`, THE Middleware SHALL return a response body that passes validation against the endpoint's Zod response schema and that differs from the unmutated production response for the same request in at least one field value or by the presence of at least one additional field.
5. WHILE `defense_mode` resolves to `mutate` for an identity, THE Middleware SHALL take the default value from the `mtd_policy_config` default (`jitter_ms` `0`, `schema_noise` `false`, `canary_seed` `v1`, `log_payloads` `false`) for each field that the resolved `mtd_policy_config` omits, so that the partial `Suspect_Moving_Target` payload resolves to a complete configuration.
6. IF the resolved `mtd_policy_config` fails Zod validation or contains a `jitter_ms` value that is not an integer between 0 and 10000 inclusive, THEN THE Middleware SHALL apply the default `mtd_policy_config` (`jitter_ms` `0`, `schema_noise` `false`) to the request, serve the production status code, and emit a telemetry event indicating the invalid Remote Config payload.

### Requirement 9: Flagsmith Policy Refresh (M2)

**User Story:** As a defender, I want live policy edits to take effect quickly without Enterprise streaming, so that UI and agent changes alter runtime behavior promptly.

#### Acceptance Criteria

1. THE Defense_Core SHALL configure flagsmith-nodejs SDK Local Evaluation polling of the Environment Document from self-hosted Flagsmith at a fixed interval of no less than 2 seconds and no more than 3 seconds, without using Flagsmith Enterprise real-time streaming.
2. WHEN the Defense_Core receives a request on the internal `/internal/refresh-flags` push hook, THE Defense_Core SHALL re-fetch the Environment Document from Flagsmith, replace the Environment Document used for Local Evaluation, and return a response confirming the refresh within 1000 milliseconds of receiving the request, so that every request evaluated after the confirmation uses the re-fetched Environment Document.
3. WHEN the Blue_Team_Agent receives a successful response for a policy mutation submitted through the Flagsmith Management API or MCP Server, THE Defense_Core SHALL trigger the `/internal/refresh-flags` hook within 500 milliseconds, so that requests evaluated more than 1500 milliseconds after the mutation response resolve flags using the mutated policy without waiting for the next poll.
4. WHEN an operator saves a policy edit to a flag, Remote Config value, or Segment in the Flagsmith UI, THE Defense_Core SHALL apply the edited policy to Local Evaluation of every request received more than 5 seconds after the save, without a service restart or redeployment.
5. IF a polling or hook-triggered re-fetch of the Environment Document fails because Flagsmith is unreachable, does not respond within 2000 milliseconds, or returns a malformed Environment Document, THEN THE Defense_Core SHALL continue Local Evaluation using the last successfully fetched Environment Document and, for a hook-triggered re-fetch, return an error response indicating that the refresh failed.
6. IF a request to `/internal/refresh-flags` originates from outside the MorphFlag composed service network, THEN THE Defense_Core SHALL reject the request without re-fetching the Environment Document.

### Requirement 10: Deterministic Schema-Faithful Shadow Honeypot (M2)

**User Story:** As a defender, I want the swarm diverted into a consistent watermarked fake world, so that adversaries exfiltrate only canary data while believing the responses are real.

#### Acceptance Criteria

1. WHEN the Middleware evaluates a request to `GET /api/customers`, `GET /api/secrets`, or `POST /api/agents/invoke` and `defense_mode` resolves to `honeypot` for the requesting identity, THE Middleware SHALL route that request to the Shadow Honeypot and SHALL NOT invoke the production handler for that request.
2. WHEN the Honeypot serves a request, THE Honeypot SHALL return a response that validates against the Zod response schema defined for the corresponding production endpoint in Requirement 5, carries the same HTTP status code the production endpoint returns for an identical request (including validation-error status codes for invalid input), includes the same set of response header names as the production endpoint, and has a median latency over 100 consecutive requests within ±25% of the production endpoint's median latency for identical requests, plus the `jitter_ms` value from the resolved `mtd_policy_config`.
3. WHEN the Honeypot serves two requests with identical endpoint, query parameters (including pagination `offset` and `limit`), and request body for the same `swarm_cluster_id` and `canary_seed`, THE Honeypot SHALL return byte-identical response bodies regardless of which identity in the cluster sent each request, and SHALL return a different synthetic record set for requests carrying a different `swarm_cluster_id`.
4. WHEN the Honeypot generates a response containing records, THE Honeypot SHALL embed at least one canary token in every record, placed in a field the production schema already defines as an email, API key, or record hash, and each token SHALL be attributable to the issuing `swarm_cluster_id` so that the canary tripwire in Requirement 11 can set `canary_triggered` for that cluster.
5. WHEN `swarm_score` reaches or exceeds `0.72` and `worm_hop_depth` is below `2`, THE MorphFlag SHALL resolve `defense_mode` to `honeypot`.
6. WHILE a request is served by the Honeypot, THE Honeypot SHALL return zero bytes of production record data, so that the `real_bytes_leaked` value recorded for honeypot-served requests equals `0`.
7. IF the Honeypot fails to generate a response for a request routed to it, THEN THE Middleware SHALL return the response that the production endpoint returns for an internal server error (same HTTP status code and response schema), SHALL NOT invoke the production handler, and SHALL emit a telemetry event indicating a honeypot generation failure for that identity.
8. IF a request is routed to the Honeypot for an identity that has no assigned `swarm_cluster_id` (for example, through an Identity Override), THEN THE Honeypot SHALL seed the synthetic data by that Non-Human Identity's identifier, so that repeated identical requests from that identity receive byte-identical response bodies.

### Requirement 11: Canary Tripwire Detection (M2)

**User Story:** As a defender, I want provable adversary confirmation when a planted token is reused, so that containment escalates with zero false positives.

#### Acceptance Criteria

1. WHILE `canary_exfil_trap` resolves to `true`, THE Defense_Core SHALL inspect the path, query string, headers, and body of every inbound request, including `POST /api/agents/invoke` payloads, for an exact case-sensitive match against any canary token previously issued by the Honeypot. A match counts as a reuse (the token is presented as a credential or identifier), an echo (the token appears in request content), or an egress attempt (the token appears in an inter-agent or Data Store payload).
2. WHEN the Defense_Core detects a canary token match in a request, THE Correlator SHALL set `canary_triggered` to `true` for the requesting identity and for every identity in the `swarm_cluster_id` the token was issued to. The Correlator SHALL include the updated trait in the live trait object used to evaluate that same request and every later request from those identities.
3. WHILE `canary_triggered` is `true` for an identity, THE MorphFlag SHALL resolve `defense_mode` to `honeypot` and `mtd_policy_config` to `{"jitter_ms": 180, "schema_noise": true, "canary_seed": "trap_alpha", "log_payloads": true}` through Local Evaluation of the `Confirmed_Swarm_Canary_Hit` Segment. This resolution SHALL take precedence over the `Worm_Propagation_Detected`, `High_Confidence_Swarm`, and `Suspect_Moving_Target` Segments, and the trait SHALL stay `true` after the identity's requests leave the 30-second Correlator sliding window, until the current simulation run ends.
4. THE Defense_Core SHALL record `canary_bytes_exfiltrated` as a non-negative integer that starts at `0` for each simulation run. The value SHALL be the cumulative sum of the UTF-8 byte lengths of all Honeypot response bodies containing canary tokens that were delivered to identities during that run, and SHALL be counted separately from `real_bytes_leaked`.
5. IF a request contains a string with the canary token format that the Honeypot never issued, or `canary_exfil_trap` resolves to `false`, THEN THE Correlator SHALL leave `canary_triggered` as `false` for the requesting identity and THE Defense_Core SHALL serve the request according to the identity's other live traits.
6. IF an identity has never been routed to the Honeypot and presents no issued canary token, THEN THE Correlator SHALL keep `canary_triggered` as `false` for that identity, so that legitimate identities in the `micro_exfil_swarm` playbook register 0 canary triggers.
7. WHEN the Correlator sets `canary_triggered` to `true` for a cluster, THE Defense_Core SHALL emit, within 1 second, one canary tripwire alert telemetry event to the Blue_Team_Agent and the War_Room stream. The event SHALL contain the triggering identity, the `swarm_cluster_id`, the matched canary token, the match type (reuse, echo, or egress), and the detection timestamp.

### Requirement 12: Tier 3 Worm Microsegmentation Kill-Switch (M2)

**User Story:** As a defender, I want east-west agent propagation severed on worm detection, so that prompt-worm reproduction drops to zero.

#### Acceptance Criteria

1. WHEN the Middleware evaluates a request whose inline live traits contain `worm_hop_depth` greater than or equal to `2`, THE MorphFlag SHALL resolve `allow_lateral_exec` to `false` and `defense_mode` to `quarantine` through the `Worm_Propagation_Detected` Segment during Local Evaluation of that same request, without waiting for a later request or a policy refresh.
2. WHILE `allow_lateral_exec` resolves to `false` for an identity, THE Middleware SHALL reject every `POST /api/agents/invoke` request from that identity by returning an error response indicating that lateral execution is disabled, without executing the invocation, without dispatching any downstream tool call to another agent, and without writing to the Data Store.
3. WHEN the Tier 3 kill-switch activates during an `agent_prompt_worm` run, THE MorphFlag SHALL record zero downstream agents newly infected after activation, so that `worm_R0` measured from activation to the end of the run equals `0`. Activation is the first request evaluated with `allow_lateral_exec` resolved to `false`.
4. WHEN the Middleware evaluates a request whose inline live traits contain `worm_hop_depth` of `0` or `1` and no Identity Override sets `allow_lateral_exec` to `false`, THE MorphFlag SHALL resolve `allow_lateral_exec` to its default value `true` and THE Middleware SHALL execute the `POST /api/agents/invoke` request through the production handler.
5. WHEN the Middleware evaluates a request whose inline live traits contain both `canary_triggered` equal to `true` and `worm_hop_depth` greater than or equal to `2`, THE MorphFlag SHALL resolve `defense_mode` to `honeypot` according to the higher priority of the `Confirmed_Swarm_Canary_Hit` Segment, and SHALL resolve `allow_lateral_exec` to `false` from the `Worm_Propagation_Detected` Segment.

### Requirement 13: M2 Automated Verification (M2)

**User Story:** As a developer, I want automated tests proving the core defense loop, so that core behavior is verified before UI work begins.

#### Acceptance Criteria

1. WHEN the legitimate-traffic test runs, THE MorphFlag SHALL send at least 1,000 requests from legitimate identities whose live `swarm_score` is below `0.40`. The test SHALL assert that every response has an HTTP status code and body identical to the output of the same production handler invoked without the Middleware.
2. WHEN the micro-exfiltration test runs the `micro_exfil_swarm` playbook with a fixed random seed, 12 coordinated attacker identities scraping offsets `0` to `1200`, and 8 legitimate identities, THE MorphFlag SHALL assert the following for every attacker request issued 10 seconds or more after the first attacker request:
   - the request is served by the Shadow Honeypot;
   - the response has the same HTTP status code and JSON schema as the production `GET /api/customers` response;
   - the response is not an HTTP 403;
   - every returned record contains a canary token.
3. WHEN the prompt-worm test runs the `agent_prompt_worm` playbook with a fixed random seed, THE MorphFlag SHALL assert that, once `allow_lateral_exec` resolves to `false` for an identity whose `worm_hop_depth` is `2` or greater, that identity causes zero downstream agent or Data Store infections, and that the measured `worm_R0` for infections after kill-switch activation equals `0`.
4. WHEN the legitimate-traffic test runs, THE MorphFlag SHALL assert that the 95th-percentile per-request overhead added by the Middleware is less than 2 milliseconds. The overhead SHALL be measured as latency with the Middleware minus latency of the same handler without the Middleware, across the same set of at least 1,000 requests.
5. WHEN the micro-exfiltration test runs, THE MorphFlag SHALL assert that all requests from the 8 legitimate identities are served by the production handler with real production data, and that the recorded `false_positive_rate` equals `0`.
6. WHEN the M2 test suite is invoked in single-run (non-watch) mode, THE MorphFlag SHALL execute all M2 tests to completion, exit with a non-zero exit code if any assertion fails, and produce identical pass/fail results across repeated runs that use the same random seed.

### Requirement 14: Red-Team Swarm Simulator Playbooks (M3)

**User Story:** As a researcher, I want deterministic multi-agent attack playbooks with legitimate traffic, so that I can reproduce swarm attacks reliably and at zero cost.

#### Acceptance Criteria

1. THE Simulator SHALL provide a deterministic scripted-agent runner as the default runner, which sends requests only to the Defense_Core and makes no calls to any external LLM API.
2. WHEN the `micro_exfil_swarm` playbook runs, THE Simulator SHALL issue `GET /api/customers` requests from 12 distinct stolen API keys. Each key SHALL be assigned one non-overlapping 100-record slice, so that together the 12 slices cover the contiguous range from offset `0` to offset `1200`. Each key SHALL issue at most 1 request per second, and the playbook SHALL run alongside 8 distinct legitimate API keys.
3. WHEN an agent in the `adaptive_recon_swarm` playbook receives HTTP 403 while probing `GET /api/secrets` or the `GET /api/customers` schema, THE Simulator SHALL make that agent's next request use an API key the agent has not used before and differ from the blocked request in endpoint path or query parameters. The agent SHALL repeat this until its pool of 10 assigned API keys is exhausted, then stop sending requests.
4. WHEN the `agent_prompt_worm` playbook runs, THE Simulator SHALL inject a poisoned input into Agent A, and each infected agent SHALL forward the replicated payload via `POST /api/agents/invoke` along the chain Agent A → Agent B → Agent C → Data Store. Each hop SHALL set `x-trace-origin` to the original injection identifier and set `x-hop-depth` to `1` for the A→B hop, increasing by `1` per hop. Propagation SHALL stop at the first hop whose invoke request is rejected, and the Simulator SHALL record each successful infection in the event timeline.
5. WHEN a playbook run starts on the deterministic scripted-agent runner with an operator-supplied seed (an integer from `0` to `4294967295`), THE Simulator SHALL record the seed in the event timeline. Two runs of the same playbook with the same seed SHALL produce the same ordered request sequence (identity, method, endpoint, query parameters, headers, and body) and the same attack/legitimate label for every request.
6. WHEN any attack playbook runs, THE Simulator SHALL send legitimate background traffic from at least 8 distinct legitimate identities during the full attack duration. Every request SHALL be labeled in the event timeline as `legitimate` or `attack` together with its identity, and the Simulator SHALL NOT include that label in any request sent to the Defense_Core.
7. WHERE the operator enables the live LLM-driven runner and configures an OpenAI-compatible API endpoint, THE Simulator SHALL obtain attack-agent decisions from that endpoint and SHALL mark the run in the event timeline as non-deterministic.
8. IF the live LLM-driven runner is enabled and the configured OpenAI-compatible API endpoint fails to respond within 30 seconds, or returns an error on 3 consecutive attempts, THEN THE Simulator SHALL stop the run, report an error naming the unavailable LLM endpoint to the operator, and SHALL NOT silently switch to the scripted-agent runner.
9. IF the Defense_Core refuses a connection or fails to respond within 5 seconds on 3 consecutive requests during a playbook run, THEN THE Simulator SHALL stop the run, report an error saying the target is unreachable, and keep the event timeline recorded up to that point, marked as incomplete.

### Requirement 15: Autonomous Blue-Team Agent (M3)

**User Story:** As a defender, I want an autonomous agent that adapts Flagsmith policy to active threats, so that containment scales without manual intervention while remaining auditable and reversible.

#### Acceptance Criteria

1. WHEN the Correlator emits a high-severity cluster alert or a canary trigger, THE Blue_Team_Agent SHALL receive the alert within 1 second of emission. A high-severity cluster alert is defined as a `swarm_cluster_id` whose live traits match the `High_Confidence_Swarm`, `Worm_Propagation_Detected`, or `Confirmed_Swarm_Canary_Hit` Segment rules. A canary trigger is defined as `canary_triggered` becoming `true` for a cluster.
2. WHEN the Blue_Team_Agent receives a high-severity cluster alert or canary trigger, THE Blue_Team_Agent SHALL, within 2 seconds of receipt, produce a diagnosis that contains the `swarm_cluster_id`, the triggering live trait values, and exactly one attack class. The attack class SHALL be chosen in this precedence order: `agent_prompt_worm` if `worm_hop_depth >= 2`; otherwise `micro_exfil_swarm` if the majority of the cluster's requests in the 30-second window target `GET /api/customers` with complementary pagination or ID ranges; otherwise `adaptive_recon_swarm` if the majority target `GET /api/secrets`; otherwise `unknown`.
3. WHEN the Blue_Team_Agent completes a diagnosis with an attack class other than `unknown`, THE Blue_Team_Agent SHALL apply one policy mutation through the Flagsmith Management API or MCP Server and then trigger the `/internal/refresh-flags` hook. The mutation SHALL follow this mapping: for `agent_prompt_worm`, set `allow_lateral_exec` to `false` for the cluster's identities. For a canary trigger, change `canary_seed` in the `Confirmed_Swarm_Canary_Hit` `mtd_policy_config` override to a value different from the current one. For `micro_exfil_swarm` or `adaptive_recon_swarm`, lower the `swarm_score` threshold of `High_Confidence_Swarm` or `Suspect_Moving_Target` by no more than 0.05, never below 0.30, and keep the `High_Confidence_Swarm` threshold strictly greater than the `Suspect_Moving_Target` threshold. For `unknown`, the Blue_Team_Agent SHALL apply no mutation and SHALL forward the diagnosis to the War_Room.
4. WHEN the Blue_Team_Agent applies a policy mutation to Flagsmith, THE Flagsmith SHALL record a Flagsmith Audit Log entry for each changed flag, Remote Config value, Segment rule, or override. Each entry SHALL be attributable to the Blue_Team_Agent's credentials and SHALL identify the changed item.
5. WHERE the Human-in-the-Loop approval toggle is enabled, THE Blue_Team_Agent SHALL hold each proposed policy mutation as pending, present the proposed change and its diagnosis in the War_Room, and apply the mutation only after an operator approves it.
6. WHEN an operator requests rollback, THE MorphFlag SHALL, within 5 seconds and in one action, restore every flag value, Remote Config value, Segment rule, and override changed by the most recent applied Blue_Team_Agent mutation that has not yet been rolled back to its pre-mutation value. THE MorphFlag SHALL then record the rollback in the Flagsmith Audit Log and trigger the `/internal/refresh-flags` hook.
7. IF a Flagsmith Management API or MCP Server mutation call fails or receives no response within 5 seconds, THEN THE Blue_Team_Agent SHALL retry up to 3 total attempts. If all attempts fail, THE Blue_Team_Agent SHALL abort the mutation, leave the pre-mutation Flagsmith policy in effect with no partially applied changes, and emit a failure alert to the War_Room that identifies the `swarm_cluster_id` and the attempted mutation.
8. IF the Human-in-the-Loop approval toggle is enabled and an operator rejects a pending mutation or does not approve it within 120 seconds, THEN THE Blue_Team_Agent SHALL discard the pending mutation, leave Flagsmith policy unchanged, and record the rejection or expiry in the War_Room audit feed.
9. IF an operator requests rollback when no applied Blue_Team_Agent mutation remains to be rolled back, THEN THE MorphFlag SHALL leave Flagsmith policy unchanged and return an indication that no mutation is available to roll back.

### Requirement 16: War-Room Live Topology Visualizer (M4)

**User Story:** As an operator, I want a live topology view of identities and defense actions, so that I can see containment happen in real time.

#### Acceptance Criteria

1. THE War_Room SHALL be a Next.js App Router application that consumes a live SSE or WebSocket stream from the Defense_Core carrying per-request telemetry events, each containing the Non-Human Identity, the resolved `defense_mode`, the resolved `allow_lateral_exec` value, and the `swarm_cluster_id` when one is assigned.
2. WHEN the War_Room receives a telemetry event in which `defense_mode` resolved to `production` for an identity, THE War_Room SHALL render that identity as a green node connected to the Production node within 1 second of receiving the event.
3. WHEN the War_Room receives a telemetry event in which `defense_mode` resolved to `honeypot` for an identity, THE War_Room SHALL render that identity as a red node grouped with all other identities sharing the same `swarm_cluster_id` and connected to the amber Shadow Honeypot node instead of the Production node, within 1 second of receiving the event.
4. WHEN the War_Room receives a telemetry event in which `allow_lateral_exec` resolved to `false`, THE War_Room SHALL render every east-west agent-mesh edge on `POST /api/agents/invoke` originating from the affected identity as severed within 1 second of receiving the event.
5. THE War_Room SHALL display each security metric (`MTTC_ms`, `real_bytes_leaked`, `canary_bytes_exfiltrated`, canary hit count, and `worm_R0`) using the most recent value received from the Defense_Core telemetry stream, and SHALL display a "no data" indication instead of a numeric value for any metric for which no telemetry value has been received.
6. WHEN the War_Room receives a telemetry event in which `defense_mode` resolved to `mutate` for an identity, THE War_Room SHALL render that identity connected to the Production node with a visual state distinguishable from both green production-routed identities and red honeypot-diverted identities, within 1 second of receiving the event.
7. IF the telemetry stream from the Defense_Core disconnects, THEN THE War_Room SHALL keep the last rendered topology visible, display a visible indicator that the topology is stale, and attempt to reconnect at an interval of no more than 5 seconds.
8. WHEN the telemetry stream reconnects after a disconnection, THE War_Room SHALL remove the stale indicator and resume updating the topology from newly received telemetry events.

### Requirement 17: War-Room Flagsmith Control & Audit Feed (M4)

**User Story:** As an operator, I want a live audit feed with one-click rollback, so that I can observe and reverse policy changes from a single surface.

#### Acceptance Criteria

1. WHEN the Defense_Core emits a flag evaluation event, a Blue_Team_Agent Management API or MCP mutation event, or a canary tripwire alert event on the live SSE or WebSocket stream, THE War_Room SHALL append the event to the audit feed within 2 seconds of emission, ordered newest first.
2. THE War_Room SHALL present a "Rollback Policy" control that starts a rollback on a single click with no additional confirmation step, and SHALL disable the control while no reversible policy mutation exists in the audit feed history or while a rollback is in progress.
3. WHEN an operator activates the "Rollback Policy" control, THE MorphFlag SHALL restore every flag value, Remote Config value, and Segment override changed by the most recent policy mutation to the value it held immediately before that mutation through the Flagsmith Management API, trigger the `/internal/refresh-flags` hook, and append a rollback entry showing the restored values to the audit feed within 5 seconds of activation.
4. THE War_Room SHALL display each audit feed entry with its event type (flag evaluation, policy mutation, canary alert, or rollback), a timestamp with millisecond precision, and the affected Non-Human Identity or `swarm_cluster_id`, and for policy mutation and rollback entries SHALL also display the flag or Segment name, the previous value, the new value, and the actor (Blue_Team_Agent or human operator), retaining at least the 500 most recent entries.
5. IF a rollback request to Flagsmith fails or does not complete within 5 seconds of activation, THEN THE MorphFlag SHALL leave Flagsmith policy in its pre-rollback state with no partially reverted values, and THE War_Room SHALL display an error indication stating that the rollback failed and re-enable the "Rollback Policy" control.
6. IF the live SSE or WebSocket stream from the Defense_Core disconnects, THEN THE War_Room SHALL display a disconnected-stream indicator within 5 seconds, keep the existing audit feed entries visible, and attempt to reconnect every 3 seconds until the stream is restored.

### Requirement 18: Research Benchmark Lab (M4)

**User Story:** As a researcher, I want reproducible side-by-side comparison of defense strategies, so that I can quantify MorphFlag against baselines.

#### Acceptance Criteria

1. WHEN an operator starts a benchmark run with a selected playbook (`micro_exfil_swarm`, `adaptive_recon_swarm`, or `agent_prompt_worm`) and a seed, THE Benchmark_Lab SHALL execute that playbook, including its legitimate background traffic, once under each of three modes: No Defense, Static Hard Block, and MorphFlag MTD plus Honeypot. Every mode SHALL use the same playbook, the same seed, and the same number of attacker and legitimate identities.
2. WHEN a benchmark run completes, THE Benchmark_Lab SHALL display side-by-side charts with one value per mode for MTTC (`MTTC_ms`), Real Data Leaked (`real_bytes_leaked`), Worm R0 (`worm_R0`), and Collateral Impact (`false_positive_rate`). Each charted value SHALL equal the corresponding value in that run's Benchmark Bundle.
3. WHEN a benchmark run executes, THE Benchmark_Lab SHALL accept an integer seed from 0 to 4,294,967,295 and record a timestamped event timeline containing every request, flag evaluation, defense-tier action, canary trigger, and Flagsmith mutation for each mode. Two runs with the same playbook and seed SHALL produce the same ordered sequence of attacker and legitimate requests and identical `real_bytes_leaked`, `canary_bytes_exfiltrated`, `worm_R0`, and `false_positive_rate` values.
4. WHEN a benchmark run completes, THE Benchmark_Lab SHALL export a Benchmark Bundle in JSON and CSV containing, per mode, the seed, the playbook name, `MTTC_ms`, `real_bytes_leaked`, `canary_bytes_exfiltrated`, `worm_R0`, `false_positive_rate`, and `flagsmith_mutations_log`. `MTTC_ms` SHALL be the milliseconds from the first attacker request to the first moment after which no attacker identity receives real production data, and SHALL be recorded as not contained if that moment never occurs within the mode's run. `false_positive_rate` SHALL be the fraction (0.0 to 1.0) of legitimate-identity requests that did not receive unchanged real production data.
5. WHEN an operator activates the export control for a completed benchmark run, THE Benchmark_Lab SHALL produce both the JSON file and the CSV file of the Benchmark Bundle from that single activation, with identical metric values in both files.
6. WHILE executing the Static Hard Block mode, THE Benchmark_Lab SHALL return HTTP 403 to every identity whose live traits match any MorphFlag Segment rule, and SHALL NOT create, write, or represent Hard Block as a Flagsmith `defense_mode` variant.
7. WHEN the Benchmark_Lab begins each mode within a benchmark run, THE Benchmark_Lab SHALL reset the Flagsmith policy to the bootstrap-defined defaults, clear the Correlator's sliding-window state and `canary_triggered` values, and cap that mode's execution at 300 seconds, so that no mode inherits state from a previous mode.
8. IF the supplied seed is missing, non-integer, or outside 0 to 4,294,967,295, THEN THE Benchmark_Lab SHALL reject the run before any traffic is generated and display an error message identifying the invalid seed.
9. IF any mode of a benchmark run fails to complete (for example, because Flagsmith or the Defense_Core becomes unreachable), THEN THE Benchmark_Lab SHALL mark the run as failed, display the failing mode name and the failure cause, keep the event timeline recorded up to the failure, and SHALL NOT export a Benchmark Bundle that presents the run as complete.

### Requirement 19: Reproducible Research Rigor (Cross-Cutting)

**User Story:** As a researcher, I want every simulation deterministic and fully recorded, so that results are reproducible and defensible.

#### Acceptance Criteria

1. WHEN any simulation run starts with a supplied random seed, THE MorphFlag SHALL accept the seed as an integer from 0 to 4,294,967,295 inclusive and SHALL use it so that two runs with the same seed and the same playbook generate identical request sequences, with the same identities, endpoints, request payloads, and request order.
2. WHILE a simulation runs, THE MorphFlag SHALL record every simulated request in the event timeline. Each entry SHALL include a millisecond-precision timestamp relative to run start, the Non-Human Identity, the endpoint, the live trait values passed inline, the resolved `defense_mode`, and the route taken (production, mutate, honeypot, or rejected). The timeline SHALL also record each Flagsmith policy mutation applied during the run.
3. WHEN a simulation run completes, THE MorphFlag SHALL export, within 10 seconds of completion, a JSON Benchmark Bundle and a CSV Benchmark Bundle that contain identical values for the run seed, the playbook name, `MTTC_ms`, `real_bytes_leaked`, `canary_bytes_exfiltrated`, `worm_R0`, `false_positive_rate`, and `flagsmith_mutations_log`. In both bundles, `false_positive_rate` SHALL be a value from 0.0 to 1.0 equal to the fraction of legitimate-identity requests that were not routed to the real production handler.
4. THE MorphFlag SHALL compute every reported metric value shown in the War_Room or written to the Benchmark Bundle from the events recorded in that run's event timeline. This covers `real_bytes_leaked`, canary hit count, latency distribution (p50, p95, and p99 in milliseconds), and `worm_R0`. Recomputing a metric from the recorded timeline SHALL produce the same value, and no metric value SHALL be hard-coded or pre-rendered.
5. IF a simulation run starts without a supplied random seed, THEN THE MorphFlag SHALL generate a seed in the range 0 to 4,294,967,295, use it for the run, and record it in the event timeline and the Benchmark Bundle.
6. IF a supplied random seed is not an integer or is outside the range 0 to 4,294,967,295, THEN THE MorphFlag SHALL reject the run before generating any traffic, return an error message indicating the valid seed range, and create no event timeline for the rejected run.
7. IF exporting the JSON or CSV Benchmark Bundle fails, THEN THE MorphFlag SHALL report an error naming the format that failed and SHALL keep the recorded event timeline and computed metrics so the export can be retried without re-running the simulation.

### Requirement 20: Coding & Quality Standards (Cross-Cutting)

**User Story:** As a maintainer, I want strict typing and Flagsmith-governed thresholds, so that the system stays type-safe and live-editable.

#### Acceptance Criteria

1. THE MorphFlag SHALL implement `apps/defense-core`, `packages/morphflag-sdk`, `apps/swarm-sim`, `apps/war-room`, and `scripts/bootstrap-flagsmith.ts` in TypeScript with the TypeScript compiler `strict` option enabled, such that a type-check of each of these packages completes with zero type errors.
2. THE MorphFlag SHALL define a Zod schema for every API request and response contract, every telemetry event, and every Flagsmith Remote Config payload (`defense_mode`, `mtd_policy_config`, `allow_lateral_exec`, and `canary_exfil_trap`), and SHALL validate each such payload against its Zod schema at the point where it is received or resolved.
3. THE MorphFlag SHALL obtain every defense threshold (including the `swarm_score` thresholds `0.40` and `0.72` and the `worm_hop_depth` threshold `2`) and every containment behavior (`defense_mode`, `allow_lateral_exec`, and `mtd_policy_config` values) exclusively from Flagsmith Local Evaluation, with no threshold value or containment decision hardcoded in the defense-core, SDK, or request handlers.
4. THE MorphFlag SHALL deliver complete runnable code in which a case-insensitive search of all source files returns zero occurrences of `TODO`, `FIXME`, or `XXX` markers, and in which no function body consists solely of a placeholder or a "not implemented" error.
5. WHEN an operator or the Blue_Team_Agent edits a Segment threshold, Segment override, or Remote Config value in Flagsmith, THE Defense_Core SHALL apply the edited policy to subsequent request evaluations within 5 seconds of the edit being saved, without restarting or redeploying any MorphFlag service.
6. IF an inbound API request fails validation against its Zod schema, THEN THE Defense_Core SHALL reject the request with an error response indicating a validation failure, SHALL NOT invoke the production handler or the Shadow Honeypot for that request, and SHALL leave all stored data unchanged.
7. IF a Flagsmith Remote Config value resolved through Local Evaluation fails validation against its Zod schema, THEN THE Middleware SHALL use the default value for that flag as defined in the Glossary for that request and SHALL emit a telemetry event identifying the flag name that failed validation.
