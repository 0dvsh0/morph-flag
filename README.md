<div align="center">

# MorphFlag

**Stop AI Swarms & Prompt Worms by Lying to Them — Not Just Blocking Them.**

Autonomous Moving-Target Defense (MTD), Shadow Honeypots, and East-West Agent Containment built on self-hosted [Flagsmith](https://www.flagsmith.com/).

[![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-339933?style=flat-square&logo=node.js&logoColor=white)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Flagsmith Local Eval](https://img.shields.io/badge/Flagsmith-Local%20Evaluation-6633FF?style=flat-square)](https://www.flagsmith.com/)
[![Docker Compose Ready](https://img.shields.io/badge/Docker-Compose%20Ready-2496ED?style=flat-square&logo=docker&logoColor=white)](docker-compose.yml)

<br />

![MorphFlag Live Demo — Deceiving Bot Swarms at 200 OK, Severing Prompt Worms at Hop 2, and Benchmark Comparison](docs/morphflag-demo.gif)

*Watch MorphFlag in action: (1) Bots scrape fake watermarked decoy keys at `200 OK` while employee Ananya browses real records unaffected; (2) A self-replicating prompt worm is severed at Hop 2 (`1.0 ms`, `R0: 1 → 0`) while normal AI assistant tasks keep working; (3) Reproducible Seed 42 benchmark results.*

</div>

---

## Table of Contents

- [What Is MorphFlag? (Plain English)](#-what-is-morphflag-plain-english)
- [How MorphFlag Reacts to Every Request](#-how-morphflag-reacts-to-every-request)
- [Measured Benchmark Proof (Seed 42)](#-measured-benchmark-proof-seed-42)
- [Quick Start in 60 Seconds (1 Command)](#-quick-start-in-60-seconds-1-command)
- [Web Portals & Service Endpoints](#-web-portals--service-endpoints)
- [How It Works Under the Hood](#-how-it-works-under-the-hood)
- [Repository Layout](#-repository-layout)
- [Local Development & Test Suites](#-local-development--test-suites)
- [Red-Team Swarm Simulator CLI](#-red-team-swarm-simulator-cli)
- [Research Benchmark Lab](#-research-benchmark-lab)
- [Defense Core API Reference](#-defense-core-api-reference)
- [Environment Variables](#-environment-variables)

---

## 💡 What Is MorphFlag? (Plain English)

Traditional API security works like a locked door: when a bot makes too many requests, the server returns **`403 Forbidden`**.

Smart AI agent swarms exploit that instantly:
1. They see the `403`, realize they were caught, **switch to a fresh API key**, and continue scraping slowly across dozens of identities.
2. Worse, if an attacker injects a **prompt worm** into an internal AI assistant, it hops silently from agent to agent (`Agent A → Agent B → Agent C → Database`) inside your network.

**MorphFlag flips the game.** Instead of slamming the door and alerting the attacker:
- **Zero-Friction for Real Users:** Human employees see real production data byte-for-byte with `< 2 ms` p95 policy evaluation overhead.
- **Silent Moving-Target Defense:** Suspicious API callers still get **`200 OK`**, but response shapes subtly mutate and timing jitters to break automated scrapers.
- **Trackable Shadow Honeypots:** Confirmed bot swarms are silently routed into deterministic **fake data** laced with watermarked canary API keys (`sk_hny_cnry_...`). When a bot reuses a stolen decoy key anywhere, it trips a cluster-wide trap.
- **Instant East-West Kill-Switch:** Self-replicating prompt/tool worms spreading between internal AI agents are severed mid-chain at **Hop 2** before they ever touch downstream services or sensitive databases.
- **Autonomous & Reversible:** A built-in Blue-Team agent automatically tunes Flagsmith thresholds within strict safety bounds, supports Human-in-the-Loop (HITL) approvals, and maintains a 1-click LIFO rollback stack.

---

## 🎯 How MorphFlag Reacts to Every Request

| Caller Type | What Happens in Plain English | Flagsmith Tier | HTTP Status | Impact on Real Users |
|---|---|---|---|---|
| **Normal Employee** | Clean, byte-for-byte real production data | `production` | `200 OK` | Zero delay, zero friction |
| **Suspicious Bot** | Real structure, perturbed values + response jitter | `mutate` (Tier 1) | `200 OK` | Unaffected |
| **Coordinated Swarm / Canary Thief** | Fed fake synthetic records + watermarked decoy keys | `honeypot` (Tier 2) | `200 OK` | Unaffected |
| **AI Prompt Worm (`Hop ≥ 2`)** | Lateral agent-to-agent call severed instantly | `quarantine` (Tier 3) | `403 lateral_exec_disabled` | Employee AI sessions keep returning `200 OK` |

---

## 📊 Measured Benchmark Proof (Seed 42)

Evaluated deterministically in the built-in **Research Benchmark Lab** against three real attack playbooks alongside live legitimate background traffic:

| Attack Playbook | Baseline (`no_defense` / `static_hard_block`) | MorphFlag Result | Real Data Reduction & Impact |
|---|---|---|---|
| **Micro-Exfiltration Swarm**<br>*(12 rotating keys slicing `GET /api/customers`)* | `12,998 ms` MTTC<br>`3,394,365 B` real data leaked<br>`6` attacker key rotations | **`2,018 ms` MTTC**<br>`149,877 B` leaked<br>`0` key rotations · `3.59 MB` decoys fed | **-95.6% real data leaked**<br>`0.00%` false positive rate |
| **Adaptive Recon Swarm**<br>*(6 agents probing `/api/secrets` & reusing keys)* | `12,997 ms` MTTC<br>`108,726 B` real data leaked<br>`6` attacker key rotations | **`2,044 ms` MTTC**<br>`9,083 B` leaked<br>`4` canary hits · `0` key rotations | **-91.6% real data leaked**<br>`0.00%` false positive rate |
| **East-West Prompt Worm**<br>*(`Agent A → Agent B → Agent C → Data Store`)* | `not contained`<br>`R0 = 1.0` (reached Data Store) | **`3 ms` contained**<br>`R0 = 0.0` (`Agent C` never reached) | **Propagation severed (`R0: 1 → 0`)**<br>`0.00%` false positive rate |

> **Speed Guarantee:** Policy evaluation executes **100% locally in memory** (`tests/m2/legitimate-overhead.test.ts` enforces **`< 2 ms` p95** paired overhead over bare Fastify; observed ~`0.12 ms` p50 and ~`0.58 ms` p95).

---

## 🚀 Quick Start in 60 Seconds (1 Command)

### Prerequisites
- **Docker** and **Docker Compose v2** (`docker compose`)
- **Node.js `>= 20`** (only needed if running local tests, benchmarks via CLI, or dev mode outside Docker)

### Launch the Entire Stack

```bash
git clone https://github.com/0dvsh0/morph-flag.git
cd morph-flag
docker compose up --build
```

**Zero manual setup required.** On boot, Docker Compose automatically runs a self-initializing pipeline:

1. **`postgres` & `redis`** boot and pass health checks.
2. **`migrate-db`** applies Flagsmith database migrations.
3. **`flagsmith`** launches the Flagsmith UI & API on port `8000`.
4. **`flagsmith-init`** creates the default admin account (`admin@morphflag.local`), `MorphFlag` organization, and Master API Key.
5. **`bootstrap`** idempotently provisions all 4 Flagsmith features and 4 priority-ordered Segments, writing the server Environment Key (`ser.*`).
6. **`defense-core`** loads the keys and exposes protected enterprise APIs, Correlator, Blue-Team Agent, and SSE stream on port `8080`.
7. **`war-room`** starts the Next.js App Router UI suite on port `3000`.

Re-running `docker compose up` reuses the persisted `pgdata` volume and reconciles Flagsmith idempotently without creating duplicates.

---

## 🌐 Web Portals & Service Endpoints

Once running, open any interface in your browser:

| Interface / Service | URL | What You Can Do There |
|---|---|---|
| **War-Room SOC** | [`http://localhost:3000`](http://localhost:3000) | Live agent mesh topology, real-time SSE request stream, Flagsmith mutation audit ledger, HITL approval toggle, and 1-click policy rollback. |
| **Kestrel Ops Portal** | [`http://localhost:3000/app`](http://localhost:3000/app) | Light-mode enterprise SaaS app (2,000 Customer Directory, Service Credentials vault, Operations AI Copilot) protected live by MorphFlag. |
| **Side-by-Side Console** | [`http://localhost:3000/portal`](http://localhost:3000/portal) | Split-screen inspector comparing a normal human employee key vs. an active swarm attacker key side-by-side. |
| **Research Benchmark Lab** | [`http://localhost:3000/benchmark`](http://localhost:3000/benchmark) | Trigger reproducible A/B/n comparisons across `no_defense`, `static_hard_block`, and `morphflag`, view percentile charts, and export JSON/CSV bundles. |
| **Self-Hosted Flagsmith** | [`http://localhost:8000`](http://localhost:8000) | Inspect live Features, Segments, and automated Blue-Team policy mutations directly in Flagsmith (`admin@morphflag.local` / `MfControlPlane#2026!`). |
| **Defense Core API** | [`http://localhost:8080`](http://localhost:8080) | Target protected Fastify server (`/api/customers`, `/api/secrets`, `/api/agents/invoke`, `/telemetry/stream`). |
| **PostgreSQL / Redis** | `:5432` / `:6379` | Flagsmith persistence & caching backing stores. |

---

## 🧠 How It Works Under the Hood

### Architecture: Strict Signal vs. Policy Split

MorphFlag cleanly separates **live behavioral detection** (in-process) from **containment policy** (stored solely in Flagsmith):

```mermaid
flowchart LR
    REQ["Incoming API Request<br/>(API Key / NHI Identity)"] --> COR["Correlator<br/>(30s Sliding Window)<br/>Computes 5 Live Traits"]
    COR -->|"Inline Traits<br/>(Zero DB Reads)"| RES["PolicyResolver<br/>(Flagsmith Local Eval<br/>&lt; 2ms p95, In-Memory)"]
    RES -->|"production"| PROD["Real Production Data<br/>(200 OK passthrough)"]
    RES -->|"mutate"| MUT["SchemaMutator<br/>(Perturbation + Jitter)"]
    RES -->|"honeypot"| HNY["HoneypotEngine<br/>(Deterministic Decoys + Canary Trap)"]
    RES -->|"quarantine"| QRN["East-West Kill-Switch<br/>(403 lateral_exec_disabled)"]
    HNY -->|"Canary Reused"| TRIP["CanaryTripwire<br/>(Cluster-Sticky Alert)"]
    TRIP --> BT["Autonomous Blue-Team Agent"]
    COR -->|"Cluster Alert"| BT
    BT -->|"Bounded Mutation + Audit<br/>(Management API + LIFO Rollback)"| FS["Self-Hosted Flagsmith<br/>(Environment Doc Refresh)"]
    FS -.->|"3s Poll / Push Refresh"| RES
```

#### 1. Live Behavioral Signals (`apps/defense-core/src/correlator`)
Over a 30-second sliding window, the in-memory `Correlator` computes five traits per Non-Human Identity (NHI) and passes them **inline** to `flagsmith.getIdentityFlags(identityId, liveTraits)`:
- `swarm_score` (`0.0 – 1.0`): Endpoint cosine similarity + tight inter-arrival clustering across distinct identities.
- `cluster_sync_index` (`0.0 – 1.0`): Temporal synchronization across correlated cluster identities.
- `exfil_slice_entropy` (`0.0 – 1.0`): Complementary pagination/offset coverage across keys scraping a shared dataset.
- `worm_hop_depth` (`0 – 64`): East-west lineage depth tracked via `x-trace-origin`, `x-hop-depth`, and payload n-gram similarity.
- `canary_triggered` (`boolean`): Cluster-sticky tripwire raised immediately if any watermarked decoy token is reused, echoed, or egressed.

#### 2. Flagsmith Policy Schema (`packages/morphflag-sdk/src/policy-definitions.ts`)

`scripts/bootstrap-flagsmith.ts` provisions **4 Features** and **4 Priority-Ordered Segments** (persisted identity traits are never used — rules evaluate strictly against live inline traits):

| Priority | Flagsmith Segment | Rule Condition | Policy Overrides Applied |
|---|---|---|---|
| **1** | `Confirmed_Swarm_Canary_Hit` | `canary_triggered == true` | `defense_mode = "honeypot"`, `mtd_policy_config` (`jitter_ms: 180`, `schema_noise: true`, `canary_seed: "trap_alpha"`, `log_payloads: true`) |
| **2** | `Worm_Propagation_Detected` | `worm_hop_depth >= 2` | `allow_lateral_exec = false`, `defense_mode = "quarantine"` |
| **3** | `High_Confidence_Swarm` | `swarm_score >= 0.72` | `defense_mode = "honeypot"` |
| **4** | `Suspect_Moving_Target` | `swarm_score >= 0.40` | `defense_mode = "mutate"`, `mtd_policy_config` (`jitter_ms: 120`, `schema_noise: true`) |

#### 3. SDK Enforcement (`packages/morphflag-sdk`)
- **`PolicyResolver`**: Runs `flagsmith-nodejs` in **Local Evaluation Mode** (refreshes the Environment Document every 3 seconds + instant webhook/push via `POST /internal/refresh-flags`).
- **`SchemaMutator`**: Applies bounded jitter and schema-valid numerical/string perturbation in `mutate` tier.
- **`HoneypotEngine` & `CanaryIndex` / `CanaryTripwire`**: Generates cluster-seeded synthetic customers and watermarked secret tokens (`sk_hny_cnry_...`) so deterministic replays produce identical decoys and any token reuse triggers attribution.
- **`morphflagPlugin`**: Fastify plugin wrapping handlers to enforce tiers and sever east-west `POST /api/agents/invoke` calls before downstream agent code executes.

#### 4. Autonomous Blue-Team Agent (`apps/defense-core/src/blue-team`)
- Diagnoses `ClusterAlert` and `CanaryTripwire` events in real time.
- Proposes and executes bounded Flagsmith Management API updates (rotates `canary_seed` or tunes segment thresholds within hard safety bounds: max `0.05` step, `0.30` / `0.50` floors, `0.20` minimum gap, and cooldown guards).
- Supports **Human-in-the-Loop (HITL)** mode (120-second proposal approval window) and an atomic **LIFO rollback stack**.

---

## 📁 Repository Layout

```text
.
├── docker-compose.yml                  # Complete 7-service self-hosted stack
├── docs/
│   └── morphflag-demo.gif              # Animated product walkthrough GIF
├── packages/
│   └── morphflag-sdk/                  # Core defense SDK & Fastify plugin
│       └── src/
│           ├── policy-definitions.ts   # Single source of truth for flags & segment thresholds
│           ├── policy-resolver.ts      # Flagsmith Local Evaluation resolver
│           ├── honeypot.ts             # Cluster-deterministic synthetic decoy generator
│           ├── canary-index.ts         # Attributable watermark token registry
│           ├── canary-tripwire.ts      # Reuse, echo, and egress tripwire detector
│           ├── mutator.ts              # Schema-valid response perturbation & jitter
│           ├── metrics.ts              # Pure timeline event metric aggregator
│           ├── schemas.ts              # Zod API, telemetry & policy contracts
│           └── plugin.ts               # Fastify middleware & lateral execution guard
├── apps/
│   ├── defense-core/                   # Protected enterprise Fastify server
│   │   └── src/
│   │       ├── correlator/             # Sliding-window identity clustering & scoring
│   │       ├── blue-team/              # Autonomous diagnosis, Flagsmith API sync & rollback
│   │       ├── benchmark/              # A/B/n experiment runner & JSON/CSV exporter
│   │       ├── stores.ts               # CustomerStore (2,000 rows), SecretStore, AgentMesh
│   │       ├── telemetry.ts            # Live SSE event & metric broadcaster
│   │       └── server.ts               # Fastify HTTP routes & lifecycle controller
│   ├── swarm-sim/                      # Deterministic Red-Team Swarm Simulator CLI
│   │   └── src/
│   │       ├── playbooks.ts            # micro_exfil_swarm, adaptive_recon_swarm, agent_prompt_worm
│   │       ├── runner.ts               # Scripted + optional OpenAI-compatible LLM runner
│   │       ├── prng.ts                 # Seeded deterministic PRNG
│   │       └── cli.ts                  # CLI entrypoint
│   └── war-room/                       # Next.js App Router UI suite
│       └── src/
│           ├── app/page.tsx            # War-Room SOC (/)
│           ├── app/app/page.tsx        # Kestrel Ops Enterprise Portal (/app)
│           ├── app/portal/page.tsx     # Side-by-Side Inspector Console (/portal)
│           └── app/benchmark/page.tsx  # Research Benchmark Lab (/benchmark)
├── scripts/
│   ├── docker-flagsmith-init.mjs       # Auto-provisions Flagsmith org, admin & Master API Key
│   ├── bootstrap-flagsmith.ts          # Idempotent Flagsmith feature & segment provisioning
│   ├── smoke-local-eval.ts             # Boundary & precedence smoke verifier
│   └── check-static.ts                 # Static guardrail check (zero hardcoded thresholds)
└── tests/m2/                           # Automated overhead, micro-exfil, worm & determinism tests
```

---

## 🛠️ Local Development & Test Suites

Install dependencies across all workspaces once:

```bash
npm install
```

### Verification & Static Guardrails

```bash
# Strict TypeScript typecheck across all workspaces + static hardcoded-threshold check
npm run check

# M2 verification suite (overhead < 2ms p95, micro-exfil, prompt-worm, determinism)
npm run test:m2

# Full Vitest + fast-check property & integration test suite
npm test

# Production Next.js War-Room build
npm run build:war-room
```

### Host-Run Flagsmith Bootstrap & Smoke Test

If running services directly on your host against Flagsmith on port `8000`:

```bash
# 1. Provision Flagsmith features & segments
FLAGSMITH_API_URL=http://localhost:8000/api/v1/ \
FLAGSMITH_ADMIN_TOKEN=<your-master-api-key> \
npm run bootstrap

# 2. Verify all boundary thresholds (0.39 / 0.40 / 0.72, worm_hop_depth 1 / 2, canary precedence)
FLAGSMITH_API_URL=http://localhost:8000/api/v1/ \
FLAGSMITH_ENV_KEY=<ser.your-environment-key> \
npm run smoke
```

### Local Dev Servers

```bash
npm run dev:defense-core   # Starts Defense Core with hot reload
npm run dev:war-room       # Starts Next.js War-Room UI on :3000
```

---

## ⚔️ Red-Team Swarm Simulator CLI

Run reproducible attack + legitimate background traffic campaigns against a live `defense-core` instance:

```bash
npm run start --workspace @morphflag/swarm-sim -- \
  --playbook micro_exfil_swarm \
  --seed 42 \
  --target http://localhost:8080 \
  --output timeline.json
```

### Available Playbooks (`--playbook`)
- **`micro_exfil_swarm`**: 12 coordinated API keys scraping 100-record pages across `GET /api/customers` (`0..1200`) with 6 reserve keys on `403` rotation, interleaved with 8 legitimate user identities.
- **`adaptive_recon_swarm`**: 6 coordinated bots rotating up to 10 keys each on `403` across `GET /api/secrets` and `GET /api/customers` (reusing harvested keys), interleaved with 8 legitimate identities.
- **`agent_prompt_worm`**: Lateral east-west prompt/tool worm (`agent_a → agent_b → agent_c → data_store`) via `POST /api/agents/invoke` carrying `x-trace-origin` and incrementing `x-hop-depth`, alongside 8 legitimate identities.

### CLI Options
| Flag | Description |
|---|---|
| `--playbook <name>` | Playbook to execute (`micro_exfil_swarm`, `adaptive_recon_swarm`, `agent_prompt_worm`). |
| `--seed <0..4294967295>` | Deterministic PRNG seed (auto-generated if omitted). |
| `--target <url>` | Defense Core base URL (defaults to `DEFENSE_CORE_URL` or `http://localhost:8080`). |
| `--output <path>` | Saves the recorded `EventTimeline` JSON artifact to disk. |
| `--llm-endpoint <url>` / `--llm-model <name>` | Opt-in OpenAI-compatible live LLM agent runner (reads `LLM_API_KEY`; marked non-deterministic). |

---

## 🔬 Research Benchmark Lab

Visit **`http://localhost:3000/benchmark`** (or call `POST /benchmark/runs`) to execute automated A/B/n comparisons for any `(playbook, seed)` pair across three isolated runs:

1. **`no_defense`**: Policy locked to `production` defaults.
2. **`static_hard_block`**: Per-identity sliding-window rate limiter (`6` requests per `10s`, no cross-identity correlation) returning HTTP `403`.
3. **`morphflag`**: Full Moving-Target Defense, Shadow Honeypot, East-West Kill-Switch, and Autonomous Blue-Team adaptation.

Before each run, Defense Core resets Flagsmith policies, Correlator windows, static rate limiter buckets, and `AgentMesh` state. Metrics (`MTTC_ms`, `real_bytes_leaked`, `canary_bytes_exfiltrated`, `canary_hits`, `attacker_key_rotations`, `worm_R0`, `false_positive_rate`) are computed as deterministic folds over the event timeline and can be exported as synchronized **JSON** and **CSV** bundles.

---

## 🔌 Defense Core API Reference

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/healthz` | Service health & Flagsmith local-eval readiness (`flagsLoaded`). |
| `GET` | `/api/customers` | Protected customer directory endpoint (paginated, MTD/Honeypot wrapped). |
| `GET` | `/api/secrets` | Protected service credentials vault (plants trackable canary secrets under Honeypot). |
| `POST` | `/api/agents/invoke` | East-west agent invocation endpoint guarded by `allow_lateral_exec` kill-switch. |
| `GET` | `/telemetry/stream` | Live Server-Sent Events (`telemetry` & `metrics` frames) consumed by War-Room. |
| `GET` | `/telemetry/metrics` | Current aggregated telemetry snapshot. |
| `POST` | `/internal/refresh-flags` | Immediate Flagsmith Environment Document refresh (authenticated by `INTERNAL_TOKEN`). |
| `POST` | `/sim/runs` | Trigger/control simulator runs via Defense Core. |
| `GET` / `POST` | `/benchmark/runs` | List or start A/B/n benchmark runs. |
| `GET` | `/benchmark/runs/:runId` | Fetch individual benchmark run status & results. |
| `POST` | `/benchmark/runs/:runId/export` | Export benchmark results as JSON or CSV. |
| `GET` | `/blue-team/state` | Inspect active HITL mode, pending mutations, and rollback history. |
| `POST` | `/blue-team/hitl` | Toggle Human-in-the-Loop approval gate (`{ enabled: boolean }`). |
| `POST` | `/blue-team/approve` / `/reject` | Approve or reject a pending Blue-Team policy proposal (`{ mutationId }`). |
| `POST` | `/blue-team/rollback` | Atomically revert the most recent Flagsmith policy mutation (LIFO). |

---

## ⚙️ Environment Variables

Optional configuration overrides for `docker compose up`:

| Variable | Default | Purpose |
|---|---|---|
| `FLAGSMITH_ADMIN_TOKEN` | _(auto-provisioned)_ | Provide an existing Flagsmith Master API Key instead of auto-creating one. |
| `FLAGSMITH_ADMIN_EMAIL` | `admin@morphflag.local` | Initial Flagsmith UI/API admin email when auto-provisioning. |
| `FLAGSMITH_ADMIN_PASSWORD` | `MfControlPlane#2026!` | Initial Flagsmith admin password when auto-provisioning. |
| `INTERNAL_TOKEN` | `morphflag-internal-dev-token` | Shared token protecting `POST /internal/refresh-flags`. |
| `NEXT_PUBLIC_DEFENSE_CORE_URL` | `http://localhost:8080` | Defense Core URL baked into the Next.js War-Room client bundle. |
| `DJANGO_SECRET_KEY` | `morphflag-flagsmith-dev-secret` | Flagsmith Django secret key for containerized deployment. |
| `WAREHOUSE_CREDENTIALS_SECRET` | `morphflag-warehouse-dev-secret` | Flagsmith warehouse encryption secret. |
