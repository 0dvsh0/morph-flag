# MorphFlag

MorphFlag is an autonomous Moving-Target Defense (MTD) and AI swarm containment control plane built on self-hosted open-source [Flagsmith](https://www.flagsmith.com/). It protects enterprise APIs against coordinated AI swarm attacks—multi-identity low-and-slow micro-exfiltration, adaptive key-rotating recon, and self-replicating east-west prompt/tool worms—without penalizing legitimate traffic.

---

## Architecture: Signal vs. Policy Local Evaluation Split

MorphFlag enforces a strict separation between **live behavioral signals** (computed in-process) and **containment policy** (stored and authored solely in Flagsmith):

1. **Signal (`apps/defense-core/src/correlator`)**:
   - Computes five live risk traits per Non-Human Identity (NHI) over an in-memory 30-second sliding window:
     - `swarm_score` (`0.0–1.0`): endpoint cosine similarity combined with tight inter-arrival clustering across distinct identities.
     - `cluster_sync_index` (`0.0–1.0`): temporal synchronization among members of a correlated swarm cluster.
     - `exfil_slice_entropy` (`0.0–1.0`): complementary pagination/slice coverage across distinct identities.
     - `worm_hop_depth` (`0–64`): east-west lineage depth derived from `x-trace-origin`, `x-hop-depth`, and payload n-gram similarity.
     - `canary_triggered` (`boolean`): cluster-sticky tripwire flag raised when a canary token is reused, echoed, or egressed.
   - Passes all five traits **inline** to `flagsmith.getIdentityFlags(identityId, liveTraits)` on every request. Persisted Flagsmith identity traits are never read.

2. **Policy (`packages/morphflag-sdk` + Self-Hosted Flagsmith)**:
   - `scripts/bootstrap-flagsmith.ts` idempotently provisions Flagsmith with the four policy flags (`defense_mode`, `mtd_policy_config`, `allow_lateral_exec`, `canary_exfil_trap`) and four priority-ordered Segments (`Confirmed_Swarm_Canary_Hit`, `Worm_Propagation_Detected`, `High_Confidence_Swarm`, `Suspect_Moving_Target`).
   - `PolicyResolver` runs `flagsmith-nodejs` in **Local Evaluation Mode** (refreshing the Environment Document every 3 seconds, plus immediate refresh via `POST /internal/refresh-flags`), evaluating Segments and Remote Config locally in memory with zero per-request Flagsmith network calls.
   - `morphflagPlugin` enforces the resolved defense tier around existing Fastify handlers:
     - **`production`**: byte-for-byte passthrough with zero jitter or mutation.
     - **`mutate` (Tier 1)**: silent schema-valid perturbation (`SchemaMutator`) and bounded response jitter.
     - **`honeypot` (Tier 2)**: deterministic, cluster-seeded synthetic responses (`HoneypotEngine`) embedding attributable canary tokens (`CanaryIndex` / `CanaryTripwire`).
     - **`quarantine` / `allow_lateral_exec=false` (Tier 3)**: severs east-west agent calls on `POST /api/agents/invoke` with `403 lateral_exec_disabled` before agent code runs.

3. **Autonomous Blue-Team Agent, War-Room & Research Benchmark Lab**:
   - `BlueTeamAgent` (`apps/defense-core/src/blue-team`) diagnoses cluster and canary alerts, plans bounded Flagsmith policy updates via the Management API, supports Human-in-the-Loop (HITL) approval with a 120-second expiry, and maintains a LIFO atomic rollback stack.
   - `apps/war-room` renders a real-time SSE topology, live metrics, Flagsmith mutation audit feed, HITL/rollback controls, and the Research Benchmark Lab (`/benchmark`).

### Monorepo Layout

```text
.
├── docker-compose.yml            # Full self-hosted stack orchestration
├── scripts/
│   ├── bootstrap-flagsmith.ts    # Idempotent Flagsmith project/flags/segments setup
│   ├── docker-flagsmith-init.mjs # Zero-manual-setup compose admin & Master API key init
│   ├── smoke-local-eval.ts       # Local Evaluation boundary & precedence smoke test
│   └── check-static.ts           # Static check for markers & hardcoded thresholds
├── packages/
│   └── morphflag-sdk/            # Fastify plugin, Zod schemas, PolicyResolver, Honeypot, Mutator, Metrics
└── apps/
    ├── defense-core/             # Target enterprise APIs, Correlator, Telemetry SSE, Blue-Team, Benchmark Lab
    ├── swarm-sim/                # Deterministic Red-Team Swarm Simulator CLI & playbooks
    └── war-room/                 # Next.js App Router live War-Room & Benchmark Lab UI
```

---

## Prerequisites

- **Docker** and **Docker Compose v2** (`docker compose`) for single-command container orchestration.
- **Node.js `>=20`** (Node 22 recommended) and **npm** for running local scripts, the simulator CLI, typechecks, and test suites.

---

## Single-Command Startup (Docker Compose)

Start the entire stack with no manual Flagsmith setup required:

```bash
docker compose up --build
```

What happens automatically on startup:

1. `postgres` and `redis` start and pass their health checks.
2. `migrate-db` runs Flagsmith database migrations to completion.
3. `flagsmith` serves both the Flagsmith UI and API on port `8000` and passes `/health`.
4. `flagsmith-init` creates the initial Flagsmith admin user, `MorphFlag` organisation, and Master API Key (written to the shared `morphflag_run` volume at `/run/morphflag/admin-token`) — or writes a host-provided `FLAGSMITH_ADMIN_TOKEN`.
5. `bootstrap` runs `scripts/bootstrap-flagsmith.ts` idempotently to reconcile all flags and Segments and writes the server-side Environment Key (`ser.*`) to `/run/morphflag/env-key`.
6. `defense-core` starts only after `bootstrap` succeeds, loads the Environment Key and admin token from `/run/morphflag`, and exposes `/healthz` and all APIs on port `8080`.
7. `war-room` starts once `defense-core` is healthy and serves the dashboard on port `3000`.

Re-running `docker compose up` reuses the persisted `pgdata` volume and reconciles Flagsmith idempotently without creating duplicate projects, flags, or Segments.

### Optional Compose Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `FLAGSMITH_ADMIN_TOKEN` | _(auto-provisioned)_ | Optional existing Flagsmith Master API Key |
| `FLAGSMITH_ADMIN_EMAIL` | `admin@morphflag.local` | Initial Flagsmith UI/API admin email when auto-provisioning |
| `FLAGSMITH_ADMIN_PASSWORD` | _(compose default)_ | Initial Flagsmith admin password when auto-provisioning |
| `INTERNAL_TOKEN` | `morphflag-internal-dev-token` | Shared token required by `POST /internal/refresh-flags` |
| `NEXT_PUBLIC_DEFENSE_CORE_URL` | `http://localhost:8080` | Defense Core base URL baked into the War-Room client bundle |

---

## Exposed Ports & Endpoints

| Port | Service | URL / Endpoints |
|---|---|---|
| `8000` | Flagsmith UI & API | `http://localhost:8000` (`/api/v1/`, `/health`) |
| `8080` | Defense Core | `http://localhost:8080` (`/healthz`, `/api/customers`, `/api/secrets`, `/api/agents/invoke`, `/telemetry/stream`, `/telemetry/metrics`, `/blue-team/*`, `/benchmark/*`, `/internal/refresh-flags`) |
| `3000` | War-Room UI | `http://localhost:3000` (Live Topology & Audit Feed), `http://localhost:3000/benchmark` (Research Benchmark Lab) |
| `5432` | PostgreSQL | `postgres://postgres:password@localhost:5432/flagsmith` |
| `6379` | Redis | `redis://localhost:6379` |

---

## Running Local Scripts & Verification Suites

Install workspace dependencies once:

```bash
npm install
```

### Bootstrap Flagsmith Manually (Host-Run)

```bash
FLAGSMITH_API_URL=http://localhost:8000/api/v1/ \
FLAGSMITH_ADMIN_TOKEN=<your-master-api-key> \
npm run bootstrap
```

### Local Evaluation Smoke Test

Verifies every Segment rule, boundary value (`0.39` / `0.40` / `0.72`), `worm_hop_depth` (`1` / `2`), `canary_triggered`, and combined precedence against Flagsmith Local Evaluation Mode:

```bash
FLAGSMITH_API_URL=http://localhost:8000/api/v1/ \
FLAGSMITH_ENV_KEY=<ser.your-environment-key> \
npm run smoke
```

### M2 Verification Suite, Full Test Suite & Static Checks

```bash
# M2 automated suite (overhead < 2ms p95, micro-exfil, prompt-worm, determinism)
npm run test:m2

# Full Vitest + fast-check property & integration suite
npm test

# Strict TypeScript typecheck across all workspaces + static marker and threshold checks
npm run check

# Production Next.js War-Room build
npm run build:war-room
```

---

## Red-Team Swarm Simulator CLI

Run deterministic attack + background legitimate traffic playbooks against a live `defense-core` instance:

```bash
npm run start --workspace @morphflag/swarm-sim -- \
  --playbook micro_exfil_swarm \
  --seed 42 \
  --target http://localhost:8080 \
  --output timeline.json
```

Available playbooks (`--playbook`):

- `micro_exfil_swarm`: 12 coordinated keys scraping 100-record slices across `GET /api/customers` offsets `0..1200` (with 6 reserve keys on `403` rotation) alongside 8 legitimate identities.
- `adaptive_recon_swarm`: 6 coordinated agents rotating up to 10 keys each on `403` across `GET /api/secrets` / `GET /api/customers` (and reusing harvested secrets), alongside 8 legitimate identities.
- `agent_prompt_worm`: lateral propagation chain `agent_a -> agent_b -> agent_c -> data_store` on `POST /api/agents/invoke` with `x-trace-origin` and incrementing `x-hop-depth`, alongside 8 legitimate identities.

Additional CLI flags:

- `--seed <0..4294967295>`: deterministic PRNG seed (auto-generated when omitted).
- `--target <url>`: Defense Core URL (defaults to `DEFENSE_CORE_URL` or `http://localhost:8080`).
- `--output <path>`: writes the complete recorded `EventTimeline` JSON to disk.
- `--llm-endpoint <url>` / `--llm-model <name>`: opt-in OpenAI-compatible LLM runner (uses `LLM_API_KEY`; runs are marked non-deterministic).

---

## Research Benchmark Lab

Open **`http://localhost:3000/benchmark`** in the War-Room UI (or call `POST /benchmark/runs` on Defense Core) to execute reproducible A/B/n comparisons for any playbook and seed across three defense modes:

1. `no_defense`: policy forced to `production` defaults.
2. `static_hard_block`: per-identity sliding-window rate-limiter baseline (`6` requests per `10 s`, no cross-identity correlation) returning HTTP `403` (never added to Flagsmith's `defense_mode` schema).
3. `morphflag`: full autonomous MTD, Shadow Honeypot, East-West Kill-Switch, and Blue-Team adaptation.

Each mode resets Flagsmith policy, Correlator state, rate limiter state, and AgentMesh infection state before execution, computes metrics (`MTTC_ms`, `real_bytes_leaked`, `canary_bytes_exfiltrated`, `canary_hits`, `attacker_key_rotations`, `worm_R0`, `false_positive_rate`) as pure folds over the recorded timeline, and exports synchronized **JSON** and **CSV** Benchmark Bundles.
