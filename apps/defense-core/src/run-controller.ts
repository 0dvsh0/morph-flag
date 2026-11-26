import type { BenchmarkMode, PlaybookName } from "@morphflag/sdk";

export interface BeginRunOptions {
  runId: string;
  playbook?: PlaybookName;
  seed?: number;
  mode?: BenchmarkMode;
  labels?: Map<string, "attack" | "legitimate">;
}

/**
 * Holds the per-run mode switch used by the benchmark lab. The server never
 * selects a defense tier here; the mode only enables or bypasses the
 * middleware for baseline measurements.
 */
export class RunController {
  mode: BenchmarkMode = "morphflag";
  runId: string | null = null;
  playbook: PlaybookName | undefined;
  seed: number | undefined;
  status: "idle" | "running" | "complete" | "incomplete" | "failed" = "idle";

  begin(options: BeginRunOptions): void {
    this.mode = options.mode ?? "morphflag";
    this.runId = options.runId;
    this.playbook = options.playbook;
    this.seed = options.seed;
    this.status = "running";
  }

  end(status: "complete" | "incomplete" | "failed" = "complete"): void {
    this.status = status;
  }

  reset(): void {
    this.mode = "morphflag";
    this.runId = null;
    this.playbook = undefined;
    this.seed = undefined;
    this.status = "idle";
  }
}
