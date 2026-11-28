export type TrafficLabel = "attack" | "legitimate";

export type SimPlaybookName = "micro_exfil_swarm" | "adaptive_recon_swarm" | "agent_prompt_worm";

export interface ScriptedRequest {
  /** Milliseconds after run start. */
  at: number;
  /** Credential sent as x-api-key. Never the raw label. */
  identity: string;
  label: TrafficLabel;
  method: "GET" | "POST";
  path: string;
  query?: Record<string, string | number | boolean>;
  headers?: Record<string, string>;
  body?: unknown;
}

export interface ScriptedPlan {
  playbook: SimPlaybookName;
  seed: number;
  durationMs: number;
  attackDurationMs: number;
  requests: ScriptedRequest[];
  /** Credential -> label. Labels are timeline metadata, never wire data. */
  labels: Map<string, TrafficLabel>;
}

export interface HttpRequest {
  method: "GET" | "POST";
  path: string;
  query?: Record<string, string | number | boolean>;
  headers?: Record<string, string>;
  body?: unknown;
}

export interface HttpResult {
  status: number;
  bodyText: string;
  body: unknown;
  headers: Record<string, string>;
  latencyMs: number;
}

export type HttpTransport = (request: HttpRequest) => Promise<HttpResult>;

export type TimelineEntryType =
  | "run_start"
  | "request"
  | "infection"
  | "key_rotation"
  | "run_end"
  | "error";

export interface SimTimelineEntry {
  tRel: number;
  type: TimelineEntryType;
  label?: TrafficLabel;
  identity?: string;
  method?: string;
  path?: string;
  query?: Record<string, string | number | boolean>;
  status?: number;
  latencyMs?: number;
  agent?: string;
  source?: string;
  newIdentity?: string;
  message?: string;
}

export type RunStatus = "complete" | "incomplete" | "failed";

export interface RunResult {
  status: RunStatus;
  deterministic: boolean;
  error?: string;
  timeline: SimTimelineEntry[];
  seed: number;
  playbook: SimPlaybookName;
  startedAt: number;
  finishedAt: number;
}
