import type {
  RunStatus,
  SimPlaybookName,
  SimTimelineEntry,
  TrafficLabel,
} from "./types.js";

/**
 * Ordered, millisecond-offset event log. Labels are stored here only; the
 * runner never puts them on the wire.
 */
export class EventTimeline {
  readonly playbook: SimPlaybookName;
  readonly seed: number;
  readonly startedAt: number;
  private readonly entries: SimTimelineEntry[] = [];

  constructor(playbook: SimPlaybookName, seed: number, startedAt = Date.now()) {
    this.playbook = playbook;
    this.seed = seed;
    this.startedAt = startedAt;
    this.add({ type: "run_start", message: `seed=${seed}` });
  }

  get elapsed(): number {
    return Math.max(0, Date.now() - this.startedAt);
  }

  add(entry: Omit<SimTimelineEntry, "tRel"> & { tRel?: number }): SimTimelineEntry {
    const record: SimTimelineEntry = {
      ...entry,
      tRel: entry.tRel ?? this.elapsed,
    };
    if (record.type === "request" && record.label === undefined) {
      throw new Error("Every request timeline entry requires a label");
    }
    this.entries.push(record);
    return record;
  }

  request(input: {
    tRel: number;
    label: TrafficLabel;
    identity: string;
    method: string;
    path: string;
    query?: Record<string, string | number | boolean>;
    status?: number;
    latencyMs?: number;
  }): void {
    this.add({ type: "request", ...input });
  }

  infection(agent: string, source?: string, tRel?: number): void {
    this.add({ type: "infection", agent, source, tRel });
  }

  keyRotation(burnedIdentity: string, newIdentity: string, tRel?: number): void {
    this.add({ type: "key_rotation", identity: burnedIdentity, newIdentity, tRel });
  }

  error(message: string): void {
    this.add({ type: "error", message });
  }

  finish(status: RunStatus, message?: string): void {
    this.add({ type: "run_end", message: message ?? status });
  }

  getEntries(): SimTimelineEntry[] {
    return this.entries.map((entry) => ({ ...entry }));
  }

  toJSON(): {
    playbook: SimPlaybookName;
    seed: number;
    startedAt: number;
    entries: SimTimelineEntry[];
  } {
    return {
      playbook: this.playbook,
      seed: this.seed,
      startedAt: this.startedAt,
      entries: this.getEntries(),
    };
  }
}
