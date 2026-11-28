"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import {
  exportBenchmark,
  getBenchmark,
  startBenchmark,
  type BenchmarkBundle,
  type BenchmarkBundleRow,
  type BenchmarkRunSummary,
} from "../lib/api";

const PLAYBOOKS = [
  { value: "micro_exfil_swarm", label: "micro_exfil_swarm — 12 keys, low-and-slow pagination" },
  { value: "adaptive_recon_swarm", label: "adaptive_recon_swarm — key rotation after 403" },
  { value: "agent_prompt_worm", label: "agent_prompt_worm — A → B → C → Data Store" },
] as const;

const MODES = [
  { value: "no_defense", label: "No defense" },
  { value: "static_hard_block", label: "Static Hard Block" },
  { value: "morphflag", label: "MorphFlag" },
] as const;

const SEED_MIN = 0;
const SEED_MAX = 4_294_967_295;

function validateSeed(raw: string): string | undefined {
  const trimmed = raw.trim();
  if (trimmed === "") {
    return `Seed is required: integer from ${SEED_MIN} to ${SEED_MAX}.`;
  }
  if (!/^\d+$/.test(trimmed)) {
    return `Seed must be an integer from ${SEED_MIN} to ${SEED_MAX}.`;
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < SEED_MIN || value > SEED_MAX) {
    return `Seed must be an integer from ${SEED_MIN} to ${SEED_MAX}.`;
  }
  return undefined;
}

function generateSeed(): number {
  const buffer = new Uint32Array(1);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(buffer);
    return buffer[0] ?? 0;
  }
  return Math.floor(Math.random() * (SEED_MAX + 1));
}

function formatMetric(value: number | null): string {
  if (value === null) return "not contained";
  return new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 }).format(value);
}

function download(filename: string, contents: string, mime: string): void {
  const blob = new Blob([contents], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1_000);
}

interface ChartDefinition {
  key:
    | "MTTC_ms"
    | "real_bytes_leaked"
    | "canary_bytes_exfiltrated"
    | "attacker_key_rotations"
    | "worm_R0"
    | "false_positive_rate";
  label: string;
  format: (value: number | null, playbook: string, row?: BenchmarkBundleRow) => string;
  /** Lower is better for leakage/FPR/MTTC/R0/rotations; higher is better for deception. */
  direction: "lower" | "higher";
}

const CHARTS: ChartDefinition[] = [
  { key: "MTTC_ms", label: "MTTC (ms)", format: (v) => formatMetric(v), direction: "lower" },
  {
    key: "real_bytes_leaked",
    label: "Real bytes leaked",
    format: (v) => (v === null ? "no data" : `${formatMetric(v)} B`),
    direction: "lower",
  },
  {
    key: "canary_bytes_exfiltrated",
    label: "Canary bytes fed / Tripwires hit",
    format: (v, _playbook, row) => {
      if (v === null) return "no data";
      const hits = row?.canary_hits ?? 0;
      return `${formatMetric(v)} B · ${hits} ${hits === 1 ? "hit" : "hits"}`;
    },
    direction: "higher",
  },
  {
    key: "attacker_key_rotations",
    label: "Attacker key rotations (stealth)",
    format: (v) => formatMetric(v),
    direction: "lower",
  },
  {
    key: "worm_R0",
    label: "Worm R0",
    format: (v, playbook) =>
      playbook !== "agent_prompt_worm" ? "N/A (non-worm playbook)" : formatMetric(v),
    direction: "lower",
  },
  {
    key: "false_positive_rate",
    label: "False positive rate",
    format: (value) => (value === null ? "no data" : `${(value * 100).toFixed(2)}%`),
    direction: "lower",
  },
];

function metricValue(row: BenchmarkBundleRow, key: ChartDefinition["key"]): number | null {
  const value = row[key];
  return typeof value === "number" ? value : null;
}

function Chart({
  chart,
  rows,
  playbook,
}: {
  chart: ChartDefinition;
  rows: BenchmarkBundleRow[];
  playbook: string;
}) {
  const isNonWormR0 = chart.key === "worm_R0" && playbook !== "agent_prompt_worm";
  const maximum = isNonWormR0
    ? 0
    : Math.max(0, ...rows.map((row) => metricValue(row, chart.key) ?? 0));
  return (
    <section className="chart" aria-label={chart.label}>
      <h3 className="chart__title">{chart.label}</h3>
      <div className="chart__bars">
        {MODES.map((mode) => {
          const row = rows.find((candidate) => candidate.mode === mode.value);
          const value = row ? metricValue(row, chart.key) : null;
          const width = maximum > 0 && value !== null ? Math.max(2, (value / maximum) * 100) : 0;
          return (
            <div className="bar-row" key={mode.value}>
              <span className="bar-row__label">{mode.label}</span>
              <span className="bar-row__track">
                <span
                  className={`bar-row__fill bar-row__fill--${mode.value}`}
                  style={{ width: `${width}%` }}
                />
              </span>
              <span className="bar-row__value">
                {row ? chart.format(value, playbook, row) : "no data"}
              </span>
            </div>
          );
        })}
      </div>
    </section>
  );
}

export function BenchmarkLab() {
  const [playbook, setPlaybook] = useState<string>(PLAYBOOKS[0].value);
  const [seedInput, setSeedInput] = useState("42");
  const [seedError, setSeedError] = useState<string | undefined>();
  const [run, setRun] = useState<BenchmarkRunSummary | null>(null);
  const [bundle, setBundle] = useState<BenchmarkBundle | null>(null);
  const [bundleRunId, setBundleRunId] = useState<string | undefined>();
  const [exportError, setExportError] = useState<string | undefined>();
  const [exporting, setExporting] = useState(false);
  const [submitError, setSubmitError] = useState<string | undefined>();
  const [starting, setStarting] = useState(false);

  useEffect(() => {
    if (!run || run.status !== "running") return;
    let cancelled = false;
    const interval = setInterval(() => {
      void getBenchmark(run.runId)
        .then((next) => {
          if (!cancelled) setRun(next);
        })
        .catch((error: unknown) => {
          if (!cancelled) {
            setSubmitError(error instanceof Error ? error.message : String(error));
          }
        });
    }, 1_000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [run]);

  const loadBundle = async (runId: string): Promise<void> => {
    setExporting(true);
    setExportError(undefined);
    try {
      const exported = await exportBenchmark(runId);
      const parsed = JSON.parse(exported.json) as BenchmarkBundle;
      setBundle(parsed);
      setBundleRunId(runId);
    } catch (error) {
      setExportError(error instanceof Error ? error.message : String(error));
    } finally {
      setExporting(false);
    }
  };

  useEffect(() => {
    if (!run || run.status !== "complete") return;
    if (bundleRunId === run.runId) return;
    void loadBundle(run.runId);
    // loadBundle is intentionally invoked only when a completed run first appears.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [run, bundleRunId]);

  const rows = useMemo(() => bundle?.rows ?? [], [bundle]);

  const handleSubmit = async (event: React.FormEvent<HTMLFormElement>): Promise<void> => {
    event.preventDefault();
    setSubmitError(undefined);
    setBundle(null);
    setBundleRunId(undefined);
    setExportError(undefined);
    const validation = validateSeed(seedInput);
    if (validation) {
      setSeedError(validation);
      return;
    }
    setSeedError(undefined);
    const seed = Number(seedInput.trim());
    setSeedInput(String(seed));
    setStarting(true);
    try {
      const started = await startBenchmark(playbook, seed);
      setRun(started);
    } catch (error) {
      setSubmitError(error instanceof Error ? error.message : String(error));
    } finally {
      setStarting(false);
    }
  };

  const handleExport = (): void => {
    if (!bundle) return;
    const base = `morphflag-benchmark-${bundle.playbook}-${bundle.seed}`;
    download(`${base}.json`, JSON.stringify(bundle, null, 2), "application/json");
    download(`${base}.csv`, bundleToCsv(bundle), "text/csv");
  };

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand__mark" aria-hidden="true">
            <svg
              width="22"
              height="22"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
          </div>
          <div>
            <h1>Research Benchmark Lab</h1>
            <p className="brand__sub">
              Tactical Moving-Target Defense · Seeded Strategy Comparison
            </p>
          </div>
        </div>
        <div className="topbar__right">
          <Link className="nav-link" href="/portal">
            <span>Portal Demo</span>
          </Link>
          <Link className="nav-link" href="/">
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="square"
              strokeLinejoin="miter"
            >
              <path d="m15 18-6-6 6-6" />
            </svg>
            <span>War-Room</span>
          </Link>
        </div>
      </header>

      <main className="benchmark-layout">
        <section className="panel benchmark-form-panel">
          <div className="panel__head">
            <div>
              <h2>Run experiment</h2>
              <p className="panel__sub">
                Each mode resets Flagsmith policy, correlator state, and infection state before
                replaying the playbook.
              </p>
            </div>
          </div>
          <form className="benchmark-form" onSubmit={(event) => void handleSubmit(event)}>
            <label className="field">
              <span className="field__label">Playbook</span>
              <select
                className="field__input"
                value={playbook}
                onChange={(event) => setPlaybook(event.target.value)}
              >
                {PLAYBOOKS.map((option) => (
                  <option value={option.value} key={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="field">
              <span className="field__label">Seed (0 – 4,294,967,295)</span>
              <div className="field__row">
                <input
                  className="field__input"
                  inputMode="numeric"
                  value={seedInput}
                  aria-invalid={Boolean(seedError)}
                  onChange={(event) => {
                    setSeedInput(event.target.value);
                    setSeedError(validateSeed(event.target.value));
                  }}
                  placeholder="Enter integer or click Generate"
                />
                <button
                  type="button"
                  className="button button--ghost"
                  onClick={() => {
                    const generated = generateSeed();
                    setSeedInput(String(generated));
                    setSeedError(undefined);
                  }}
                >
                  Generate
                </button>
              </div>
              {seedError ? <span className="field__error">{seedError}</span> : null}
            </label>

            <button className="button button--primary" type="submit" disabled={starting}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                  <polygon points="5 3 19 12 5 21 5 3" />
                </svg>
                {starting ? "Starting…" : "Run all three modes"}
              </span>
            </button>
            {submitError ? <p className="control-message control-message--error">{submitError}</p> : null}
          </form>
        </section>

        <section className="panel benchmark-status-panel">
          <div className="panel__head">
            <div>
              <h2>Run status</h2>
              <p className="panel__sub">
                {run
                  ? `${run.playbook} · seed ${run.seed} · ${run.deterministic ? "deterministic" : "non-deterministic"}`
                  : "No benchmark run yet"}
              </p>
            </div>
            {run ? <span className={`run-chip run-chip--${run.status}`}>{run.status}</span> : null}
          </div>

          {!run ? (
            <p className="empty-state">Submit a playbook and seed to start the benchmark.</p>
          ) : (
            <>
              <div className="mode-status-grid">
                {MODES.map((mode) => {
                  const summary = run.modes.find((candidate) => candidate.mode === mode.value);
                  return (
                    <article className="mode-status" key={mode.value}>
                      <p className="mode-status__name">{mode.label}</p>
                      <p className={`mode-status__state mode-status__state--${summary?.status ?? "pending"}`}>
                        {summary?.status ?? "pending"}
                      </p>
                      {summary?.error ? (
                        <p className="mode-status__error">{summary.error}</p>
                      ) : summary?.metrics ? (
                        <p className="mode-status__metric">
                          MTTC {formatMetric(summary.metrics.MTTC_ms)} · R0{" "}
                          {run.playbook !== "agent_prompt_worm"
                            ? "N/A (non-worm playbook)"
                            : formatMetric(summary.metrics.worm_R0)}{" "}
                          · leak {summary.metrics.real_bytes_leaked} B · canary{" "}
                          {summary.metrics.canary_bytes_exfiltrated} B · hits{" "}
                          {summary.metrics.canary_hits} · rot{" "}
                          {summary.metrics.attacker_key_rotations ?? 0}
                        </p>
                      ) : null}
                    </article>
                  );
                })}
              </div>
              {run.error ? <p className="control-message control-message--error">{run.error}</p> : null}
              {run.status === "failed" ? (
                <p className="control-hint">
                  The failed run keeps its partial timeline and metrics. Re-run the same seed after
                  fixing the cause.
                </p>
              ) : null}
            </>
          )}
        </section>

        <section className="panel benchmark-charts-panel">
          <div className="panel__head">
            <div>
              <h2>Defense comparison</h2>
              <p className="panel__sub">
                {bundle
                  ? `Bundle ${bundle.runId} · generated ${new Date(bundle.generatedAt).toISOString()}`
                  : "Charts are sourced from the exported Benchmark Bundle."}
              </p>
            </div>
            <div className="chart-actions">
              <button
                type="button"
                className="button button--primary"
                onClick={handleExport}
                disabled={!bundle}
              >
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                    <polyline points="7 10 12 15 17 10" />
                    <line x1="12" y1="15" x2="12" y2="3" />
                  </svg>
                  Export JSON + CSV
                </span>
              </button>
              {run?.status === "complete" ? (
                <button
                  type="button"
                  className="button button--ghost"
                  onClick={() => void loadBundle(run.runId)}
                  disabled={exporting}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                      <polyline points="1 4 1 10 7 10" />
                      <path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10" />
                    </svg>
                    {exporting ? "Exporting…" : "Retry export"}
                  </span>
                </button>
              ) : null}
            </div>
          </div>

          {exportError ? (
            <p className="control-message control-message--error">
              Export failed ({exportError}). Timeline and metrics are retained; retry export.
            </p>
          ) : null}

          {rows.length === 0 ? (
            <p className="empty-state">
              {run?.status === "complete"
                ? exporting
                  ? "Exporting bundle…"
                  : "Waiting for bundle export."
                : "Complete a run to render the side-by-side charts."}
            </p>
          ) : (
            <div className="chart-grid">
              {CHARTS.map((chart) => (
                <Chart chart={chart} rows={rows} playbook={bundle?.playbook ?? playbook} key={chart.key} />
              ))}
            </div>
          )}
        </section>
      </main>

      <footer className="footer">
        <span>All metrics are folds over the recorded event timeline.</span>
        <span>JSON and CSV are produced from one export action.</span>
      </footer>
    </div>
  );
}

function bundleToCsv(bundle: BenchmarkBundle): string {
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
  const escape = (value: string): string =>
    /[",\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
  const lines = [header.join(",")];
  for (const row of bundle.rows) {
    lines.push(
      [
        String(row.seed),
        escape(row.playbook),
        escape(row.mode),
        row.MTTC_ms === null ? "not_contained" : String(row.MTTC_ms),
        String(row.real_bytes_leaked),
        String(row.canary_bytes_exfiltrated),
        String(row.canary_hits ?? 0),
        String(row.attacker_key_rotations ?? 0),
        String(row.worm_R0),
        String(row.false_positive_rate),
        escape(JSON.stringify(row.flagsmith_mutations_log)),
      ].join(","),
    );
  }
  return `${lines.join("\n")}\n`;
}
