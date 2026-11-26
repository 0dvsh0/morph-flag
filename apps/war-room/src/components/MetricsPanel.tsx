"use client";

import type { MetricSnapshot } from "../lib/api";

function formatInt(value: number | undefined): string {
  if (value === undefined) return "no data";
  return new Intl.NumberFormat("en-US").format(value);
}

function formatMs(value: number | null | undefined): string {
  if (value === undefined) return "no data";
  if (value === null) return "not contained";
  return `${new Intl.NumberFormat("en-US", { maximumFractionDigits: 1 }).format(value)} ms`;
}

function formatRate(value: number | undefined): string {
  if (value === undefined) return "no data";
  return `${(value * 100).toFixed(2)}%`;
}

function formatRatio(value: number | undefined): string {
  if (value === undefined) return "no data";
  return value.toFixed(3);
}

interface MetricCard {
  key: string;
  label: string;
  value: string;
  hint: string;
  tone?: "danger" | "warn" | "good";
}

export function MetricsPanel({ metrics }: { metrics: Partial<MetricSnapshot> }) {
  const cards: MetricCard[] = [
    {
      key: "MTTC_ms",
      label: "MTTC",
      value: formatMs(metrics.MTTC_ms),
      hint: "mean time to contain",
      tone: metrics.MTTC_ms === null ? "warn" : "good",
    },
    {
      key: "real_bytes_leaked",
      label: "Real bytes leaked",
      value: formatInt(metrics.real_bytes_leaked),
      hint: "production payload bytes",
      tone:
        metrics.real_bytes_leaked === undefined
          ? undefined
          : metrics.real_bytes_leaked > 0
            ? "danger"
            : "good",
    },
    {
      key: "canary_bytes_exfiltrated",
      label: "Canary bytes exfiltrated",
      value: formatInt(metrics.canary_bytes_exfiltrated),
      hint: "watermarked bytes captured",
      tone: "warn",
    },
    {
      key: "canary_hits",
      label: "Canary hits",
      value: formatInt(metrics.canary_hits),
      hint: "tripwire alerts",
      tone:
        metrics.canary_hits === undefined
          ? undefined
          : metrics.canary_hits > 0
            ? "warn"
            : "good",
    },
    {
      key: "worm_R0",
      label: "Worm R0",
      value: formatRatio(metrics.worm_R0),
      hint: "downstream infections / agent",
      tone:
        metrics.worm_R0 === undefined
          ? undefined
          : metrics.worm_R0 > 0
            ? "danger"
            : "good",
    },
    {
      key: "false_positive_rate",
      label: "False positive rate",
      value: formatRate(metrics.false_positive_rate),
      hint: "legitimate requests diverted",
      tone:
        metrics.false_positive_rate === undefined
          ? undefined
          : metrics.false_positive_rate > 0
            ? "danger"
            : "good",
    },
  ];

  const latency = [
    { label: "p50", value: metrics.p50_ms },
    { label: "p95", value: metrics.p95_ms },
    { label: "p99", value: metrics.p99_ms },
  ];

  return (
    <section className="panel metrics" aria-label="Security metrics">
      <div className="panel__head">
        <div>
          <h2>Security metrics</h2>
          <p className="panel__sub">most recent values from the telemetry stream</p>
        </div>
        <span className="request-count">
          {formatInt(metrics.total_requests)} requests
        </span>
      </div>

      <div className="metric-grid">
        {cards.map((card) => (
          <article className={`metric-card ${card.tone ? `metric-card--${card.tone}` : ""}`} key={card.key}>
            <p className="metric-card__label">{card.label}</p>
            <p className="metric-card__value">{card.value}</p>
            <p className="metric-card__hint">{card.hint}</p>
          </article>
        ))}
      </div>

      <div className="latency-row">
        {latency.map((item) => (
          <div className="latency" key={item.label}>
            <span className="latency__label">{item.label}</span>
            <span className="latency__value">
              {item.value === undefined ? "no data" : `${item.value.toFixed(1)} ms`}
            </span>
          </div>
        ))}
        <div className="latency">
          <span className="latency__label">attack / legit</span>
          <span className="latency__value">
            {formatInt(metrics.attack_requests)} / {formatInt(metrics.legitimate_requests)}
          </span>
        </div>
      </div>
    </section>
  );
}
