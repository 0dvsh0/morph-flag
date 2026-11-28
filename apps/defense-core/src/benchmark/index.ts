import { randomUUID } from "node:crypto";
import {
  BenchmarkBundle,
  computeMetrics,
  type BenchmarkBundle as BenchmarkBundleType,
  type BenchmarkMode,
  type BenchmarkBundleRow,
  type MetricSnapshot,
  type PlaybookName,
  type PolicyChange,
  type TimelineEntry,
} from "@morphflag/sdk";
import {
  EventTimeline,
  ScriptedRunner,
  buildPlan,
  validateSeed,
  type HttpTransport,
  type RunResult,
  type RunStatus,
  type SimTimelineEntry,
} from "@morphflag/swarm-sim";
import type { Correlator } from "../correlator/index.js";
import type { TelemetryBus } from "../telemetry.js";
import type { AgentMesh } from "../stores.js";
import type { RunController } from "../run-controller.js";
import { identityIdForCredential } from "../identity.js";

export const BENCHMARK_MODES: readonly BenchmarkMode[] = [
  "no_defense",
  "static_hard_block",
  "morphflag",
];

export const BENCHMARK_CAP_MS = 300_000;

export interface ModeResult {
  mode: BenchmarkMode;
  status: "complete" | "failed";
  error?: string;
  metrics: MetricSnapshot;
  simTimeline: SimTimelineEntry[];
  defenseTimeline: TimelineEntry[];
  mutations: PolicyChange[];
}

export interface BenchmarkRunState {
  runId: string;
  playbook: PlaybookName;
  seed: number;
  deterministic: boolean;
  status: "running" | "complete" | "failed";
  createdAt: number;
  completedAt?: number;
  error?: string;
  modes: Partial<Record<BenchmarkMode, ModeResult>>;
}

export class BenchmarkExportError extends Error {
  readonly format: "json" | "csv";

  constructor(format: "json" | "csv", message: string) {
    super(`${format.toUpperCase()} export failed: ${message}`);
    this.name = "BenchmarkExportError";
    this.format = format;
  }
}

export interface BenchmarkLabOptions {
  bus: TelemetryBus;
  correlator: Correlator;
  agentMesh: AgentMesh;
  controller: RunController;
  transport: HttpTransport;
  resetPolicy?: () => Promise<void>;
  waitForBlueTeam?: () => Promise<void>;
  runner?: ScriptedRunner;
  modeTimeoutMs?: number;
}

/**
 * Runs the same playbook and seed once per defense mode, resetting all
 * run-scoped state first. Export is only possible for a fully completed run.
 */
export class BenchmarkLab {
  private readonly options: BenchmarkLabOptions;
  private readonly runs = new Map<string, BenchmarkRunState>();
  private activeRunId: string | null = null;
  private readonly runner: ScriptedRunner;

  constructor(options: BenchmarkLabOptions) {
    this.options = options;
    this.runner = options.runner ?? new ScriptedRunner();
  }

  async start(request: { playbook: PlaybookName; seed: unknown }): Promise<BenchmarkRunState> {
    const state = this.createRun(request);
    await this.execute(state);
    return state;
  }

  /** HTTP-facing variant: returns as soon as the run is queued. */
  startAsync(request: { playbook: PlaybookName; seed: unknown }): BenchmarkRunState {
    const state = this.createRun(request);
    void this.execute(state);
    return state;
  }

  get(runId: string): BenchmarkRunState | undefined {
    return this.runs.get(runId);
  }

  list(): BenchmarkRunState[] {
    return [...this.runs.values()];
  }

  exportBundle(runId: string): { json: string; csv: string } {
    const state = this.runs.get(runId);
    if (!state) throw new BenchmarkExportError("json", `Run not found: ${runId}`);
    if (state.status !== "complete") {
      throw new BenchmarkExportError(
        "json",
        `Run ${runId} is ${state.status}${state.error ? `: ${state.error}` : ""}`,
      );
    }
    const bundle = this.buildBundle(state);
    let json: string;
    try {
      json = JSON.stringify(bundle, null, 2);
    } catch (error) {
      throw new BenchmarkExportError("json", error instanceof Error ? error.message : String(error));
    }
    let csv: string;
    try {
      csv = bundleToCsv(bundle);
    } catch (error) {
      throw new BenchmarkExportError("csv", error instanceof Error ? error.message : String(error));
    }
    return { json, csv };
  }

  private createRun(request: { playbook: PlaybookName; seed: unknown }): BenchmarkRunState {
    if (this.activeRunId) {
      throw new BenchmarkExportError("json", `Benchmark run already in progress: ${this.activeRunId}`);
    }
    const seed = validateSeed(request.seed);
    const state: BenchmarkRunState = {
      runId: randomUUID(),
      playbook: request.playbook,
      seed,
      deterministic: true,
      status: "running",
      createdAt: Date.now(),
      modes: {},
    };
    this.runs.set(state.runId, state);
    this.activeRunId = state.runId;
    return state;
  }

  private async execute(state: BenchmarkRunState): Promise<void> {
    try {
      for (const mode of BENCHMARK_MODES) {
        const result = await this.runMode(state, mode);
        state.modes[mode] = result;
        if (result.status !== "complete") {
          state.status = "failed";
          state.error = `${mode}: ${result.error ?? "mode did not complete"}`;
          state.completedAt = Date.now();
          return;
        }
      }
      state.status = "complete";
      state.completedAt = Date.now();
    } catch (error) {
      state.status = "failed";
      state.error = error instanceof Error ? error.message : String(error);
      state.completedAt = Date.now();
    } finally {
      this.activeRunId = null;
    }
  }

  private async runMode(state: BenchmarkRunState, mode: BenchmarkMode): Promise<ModeResult> {
    const { bus, correlator, agentMesh, controller } = this.options;
    const plan = buildPlan(state.playbook, state.seed);
    const labels = new Map<string, "attack" | "legitimate">();
    for (const [credential, label] of plan.labels) {
      labels.set(identityIdForCredential(credential), label);
    }

    await this.options.resetPolicy?.();
    correlator.resetRun();
    agentMesh.resetRun();
    bus.resetRun();
    bus.resetStream();
    controller.begin({ runId: `${state.runId}:${mode}`, playbook: state.playbook, seed: state.seed, mode });
    bus.beginRun({
      runId: `${state.runId}:${mode}`,
      labels,
      status: "incomplete",
    });

    const timeline = new EventTimeline(state.playbook, state.seed);
    let run: RunResult | undefined;
    try {
      run = await this.runner.run(plan, this.options.transport, timeline, {
        maxDurationMs: this.options.modeTimeoutMs ?? BENCHMARK_CAP_MS,
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      bus.endRun("failed");
      controller.end("failed");
      return {
        mode,
        status: "failed",
        error: message,
        metrics: bus.getMetrics(),
        simTimeline: timeline.getEntries(),
        defenseTimeline: bus.getTimeline(),
        mutations: bus.getPolicyMutations(),
      };
    }

    const status: RunStatus = run.status;
    if (mode === "morphflag") {
      await this.options.waitForBlueTeam?.();
    }
    bus.endRun(status === "complete" ? "complete" : "failed");
    controller.end(status === "complete" ? "complete" : "failed");
    const metrics = {
      ...computeMetrics(bus.getTimeline()),
      attacker_key_rotations: run.timeline.filter((entry) => entry.type === "key_rotation").length,
    };
    return {
      mode,
      status: status === "complete" ? "complete" : "failed",
      error: run.error,
      metrics,
      simTimeline: run.timeline,
      defenseTimeline: bus.getTimeline(),
      mutations: bus.getPolicyMutations(),
    };
  }

  private buildBundle(state: BenchmarkRunState): BenchmarkBundleType {
    const rows: BenchmarkBundleRow[] = [];
    for (const mode of BENCHMARK_MODES) {
      const result = state.modes[mode];
      if (!result) throw new Error(`Missing mode result: ${mode}`);
      rows.push({
        seed: state.seed,
        playbook: state.playbook,
        mode,
        MTTC_ms: result.metrics.MTTC_ms,
        real_bytes_leaked: result.metrics.real_bytes_leaked,
        canary_bytes_exfiltrated: result.metrics.canary_bytes_exfiltrated,
        worm_R0: result.metrics.worm_R0,
        false_positive_rate: result.metrics.false_positive_rate,
        canary_hits: result.metrics.canary_hits,
        attacker_key_rotations: result.metrics.attacker_key_rotations,
        flagsmith_mutations_log: result.mutations,
      });
    }
    return BenchmarkBundle.parse({
      runId: state.runId,
      seed: state.seed,
      playbook: state.playbook,
      deterministic: state.deterministic,
      status: state.status,
      generatedAt: Date.now(),
      rows,
    });
  }
}

export function bundleToCsv(bundle: BenchmarkBundleType): string {
  const header = [
    "seed",
    "playbook",
    "mode",
    "MTTC_ms",
    "real_bytes_leaked",
    "canary_bytes_exfiltrated",
    "canary_hits",
    "attacker_key_rotations",
    "worm_R0",
    "false_positive_rate",
    "flagsmith_mutations_log",
  ];
  const lines = [header.join(",")];
  for (const row of bundle.rows) {
    lines.push(
      [
        String(row.seed),
        csvEscape(row.playbook),
        csvEscape(row.mode),
        row.MTTC_ms === null ? "not_contained" : String(row.MTTC_ms),
        String(row.real_bytes_leaked),
        String(row.canary_bytes_exfiltrated),
        String(row.canary_hits),
        String(row.attacker_key_rotations),
        String(row.worm_R0),
        String(row.false_positive_rate),
        csvEscape(JSON.stringify(row.flagsmith_mutations_log)),
      ].join(","),
    );
  }
  return `${lines.join("\n")}\n`;
}

function csvEscape(value: string): string {
  if (/[",\n]/.test(value)) return `"${value.replace(/"/g, '""')}"`;
  return value;
}
