import {
  computeMetrics,
  type MetricSnapshot,
  type PolicyChange,
  type TelemetryEvent,
  type TelemetrySink,
  type TimelineEntry,
} from "@morphflag/sdk";

export interface TelemetrySubscription {
  unsubscribe(): void;
}

/**
 * Bounded in-memory telemetry pub/sub plus the per-run event timeline.
 * Emission is synchronous into a queue-free ring buffer; listeners are
 * isolated so a slow consumer can never fail a request.
 */
export class TelemetryBus implements TelemetrySink {
  private readonly ring: TelemetryEvent[] = [];
  private readonly listeners = new Set<(event: TelemetryEvent) => void>();
  private readonly maxEvents: number;
  private timelineEntries: TimelineEntry[] = [];
  private labels = new Map<string, "attack" | "legitimate">();
  private runStartTs: number | null = null;
  private dropped = 0;
  private runStatus: "complete" | "incomplete" | "failed" = "incomplete";

  constructor(maxEvents = 10_000) {
    this.maxEvents = maxEvents;
  }

  emit(event: TelemetryEvent): void {
    this.ring.push(event);
    if (this.ring.length > this.maxEvents) {
      this.ring.shift();
      this.dropped += 1;
    }
    if (this.runStartTs !== null) {
      const identityId = identityOf(event);
      const label = identityId ? this.labels.get(identityId) : undefined;
      const entry: TimelineEntry = {
        tRel: Math.max(0, Math.round(event.ts - this.runStartTs)),
        ...(label === undefined ? {} : { label }),
        event,
      };
      this.timelineEntries.push(entry);
    }
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Drop listener errors.
      }
    }
  }

  subscribe(listener: (event: TelemetryEvent) => void): TelemetrySubscription {
    this.listeners.add(listener);
    return {
      unsubscribe: () => {
        this.listeners.delete(listener);
      },
    };
  }

  beginRun(options: {
    runId: string;
    startTs?: number;
    labels?: Map<string, "attack" | "legitimate">;
    status?: "complete" | "incomplete" | "failed";
  }): void {
    this.runStartTs = options.startTs ?? Date.now();
    this.timelineEntries = [];
    this.labels = new Map(options.labels ?? []);
    this.runStatus = options.status ?? "incomplete";
    this.currentRunId = options.runId;
  }

  endRun(status: "complete" | "incomplete" | "failed" = "complete"): void {
    this.runStatus = status;
  }

  resetRun(): void {
    this.timelineEntries = [];
    this.labels.clear();
    this.runStartTs = null;
    this.runStatus = "incomplete";
  }

  resetStream(): void {
    this.ring.length = 0;
    this.dropped = 0;
  }

  setLabel(identityId: string, label: "attack" | "legitimate"): void {
    this.labels.set(identityId, label);
  }

  setLabels(labels: Map<string, "attack" | "legitimate">): void {
    this.labels = new Map(labels);
  }

  getTimeline(): TimelineEntry[] {
    return [...this.timelineEntries];
  }

  getMetrics(): MetricSnapshot {
    return computeMetrics(this.timelineEntries);
  }

  getPolicyMutations(): PolicyChange[] {
    return this.timelineEntries.flatMap((entry) =>
      entry.event.type === "policy_mutation" ? entry.event.changes : [],
    );
  }

  getRunStatus(): "complete" | "incomplete" | "failed" {
    return this.runStatus;
  }

  currentRunId: string | null = null;

  recent(limit = 200): TelemetryEvent[] {
    return this.ring.slice(Math.max(0, this.ring.length - limit));
  }

  stats(): { buffered: number; dropped: number; runStartTs: number | null; timeline: number } {
    return {
      buffered: this.ring.length,
      dropped: this.dropped,
      runStartTs: this.runStartTs,
      timeline: this.timelineEntries.length,
    };
  }
}

function identityOf(event: TelemetryEvent): string | undefined {
  switch (event.type) {
    case "request":
    case "canary_alert":
    case "evaluation_failed":
    case "flag_validation_failed":
    case "trait_computation_failed":
    case "honeypot_failed":
      return event.identityId;
    default:
      return undefined;
  }
}
