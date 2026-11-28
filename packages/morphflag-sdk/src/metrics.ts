import { MetricSnapshot, type TimelineEntry } from "./schemas.js";

/**
 * Metrics are pure folds over the recorded event timeline. Recomputing from
 * the same timeline always yields identical values.
 */
export function computeMetrics(timeline: readonly TimelineEntry[]): MetricSnapshot {
  const requests = timeline
    .filter((entry) => entry.event.type === "request")
    .map((entry) => ({ entry, event: entry.event as Extract<TimelineEntry["event"], { type: "request" }> }));

  const attack = requests.filter(({ entry }) => entry.label === "attack");
  const legitimate = requests.filter(({ entry }) => entry.label === "legitimate");

  const realBytesLeaked = attack
    .filter(({ event }) => event.dataClass === "real")
    .reduce((sum, { event }) => sum + event.bytes, 0);

  const canaryBytes = requests
    .filter(({ event }) => event.route === "honeypot" && event.canaryTokens > 0)
    .reduce((sum, { event }) => sum + event.bytes, 0);

  const canaryHits = timeline.filter((entry) => entry.event.type === "canary_alert").length;

  const latencies = requests
    .map(({ event }) => event.latencyMs)
    .filter((value): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0)
    .sort((a, b) => a - b);

  const infectedAgents = new Set(
    timeline
      .filter((entry) => entry.event.type === "infection")
      .map((entry) => (entry.event.type === "infection" ? entry.event.agent : "")),
  );
  const infectionEvents = timeline.filter((entry) => entry.event.type === "infection");
  const activation = requests.find(({ event }) => event.allow_lateral_exec === false);
  let wormR0 = 0;
  if (activation) {
    const activationTime = activation.entry.tRel;
    const afterActivation = infectionEvents.filter((entry) => entry.tRel > activationTime);
    if (afterActivation.length > 0) {
      const infectedAtActivation = new Set(
        infectionEvents
          .filter((entry) => entry.tRel <= activationTime && entry.event.type === "infection")
          .map((entry) => (entry.event.type === "infection" ? entry.event.agent : "")),
      ).size;
      wormR0 = afterActivation.length / Math.max(1, infectedAtActivation);
    } else {
      wormR0 = 0;
    }
  } else {
    wormR0 = infectionEvents.length / Math.max(1, infectedAgents.size);
  }

  const falsePositiveRate =
    legitimate.length === 0
      ? 0
      : legitimate.filter(
          ({ event }) =>
            event.status === 403 ||
            event.route === "honeypot" ||
            event.defense_mode === "quarantine",
        ).length / legitimate.length;

  return MetricSnapshot.parse({
    real_bytes_leaked: realBytesLeaked,
    canary_bytes_exfiltrated: canaryBytes,
    MTTC_ms: meanTimeToContain(attack),
    worm_R0: wormR0,
    false_positive_rate: falsePositiveRate,
    canary_hits: canaryHits,
    p50_ms: nearestRank(latencies, 50),
    p95_ms: nearestRank(latencies, 95),
    p99_ms: nearestRank(latencies, 99),
    total_requests: requests.length,
    attack_requests: attack.length,
    legitimate_requests: legitimate.length,
    attacker_key_rotations: 0,
  });
}

function meanTimeToContain(
  attack: Array<{ entry: TimelineEntry; event: Extract<TimelineEntry["event"], { type: "request" }> }>,
): number | null {
  if (attack.length === 0) return null;
  const ordered = [...attack].sort((a, b) => a.entry.tRel - b.entry.tRel);
  const isReal = (event: Extract<TimelineEntry["event"], { type: "request" }>): boolean =>
    event.dataClass === "real";
  const first = ordered[0];
  if (!first) return null;
  let lastRealIndex = -1;
  for (let i = 0; i < ordered.length; i += 1) {
    const item = ordered[i];
    if (item && isReal(item.event)) lastRealIndex = i;
  }
  if (lastRealIndex === -1) return 0;
  if (lastRealIndex === ordered.length - 1) return null;
  const containment = ordered[lastRealIndex + 1];
  if (!containment) return null;
  return Math.max(0, containment.entry.tRel - first.entry.tRel);
}

/** Nearest-rank percentile. Returns 0 for an empty sample. */
export function nearestRank(sortedValues: readonly number[], percentile: number): number {
  if (sortedValues.length === 0) return 0;
  const rank = Math.ceil((percentile / 100) * sortedValues.length);
  const index = Math.min(sortedValues.length - 1, Math.max(0, rank - 1));
  return sortedValues[index] ?? 0;
}
