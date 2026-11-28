/**
 * Browser-side client for the Defense_Core control plane. Only public,
 * non-secret endpoints are called from the War_Room.
 */

export const DEFENSE_CORE_URL =
  process.env.NEXT_PUBLIC_DEFENSE_CORE_URL?.replace(/\/$/, "") ?? "http://localhost:8080";

export interface MetricSnapshot {
  real_bytes_leaked: number;
  canary_bytes_exfiltrated: number;
  MTTC_ms: number | null;
  worm_R0: number;
  false_positive_rate: number;
  canary_hits: number;
  p50_ms: number;
  p95_ms: number;
  p99_ms: number;
  total_requests: number;
  attack_requests: number;
  legitimate_requests: number;
  attacker_key_rotations: number;
}

export interface PolicyChange {
  target: string;
  before?: unknown;
  after?: unknown;
}

export interface Diagnosis {
  clusterId: string;
  identityIds: string[];
  attackClass: "agent_prompt_worm" | "micro_exfil_swarm" | "adaptive_recon_swarm" | "unknown";
  traits: Record<string, unknown>;
  endpointCounts: Record<string, number>;
  complementaryRanges: boolean;
  createdAt: number;
}

export interface PendingMutation {
  id: string;
  diagnosis: Diagnosis;
  changes: PolicyChange[];
  createdAt: number;
  expiresAt: number;
}

export interface MutationRecord {
  id: string;
  ts: number;
  actor: "blue_team_agent" | "human_operator";
  diagnosis: Diagnosis;
  changes: PolicyChange[];
  rolledBack: boolean;
}

export interface BlueTeamState {
  hitlEnabled: boolean;
  pending: PendingMutation[];
  records: MutationRecord[];
  reversible: boolean;
}

export type RollbackResult =
  | { status: "rolled_back"; mutationId: string; changes: PolicyChange[] }
  | { status: "nothing_to_rollback" }
  | { status: "failed"; error: string };

export interface BenchmarkModeSummary {
  mode: "no_defense" | "static_hard_block" | "morphflag";
  status: "complete" | "failed";
  error?: string;
  metrics?: MetricSnapshot;
}

export interface BenchmarkRunSummary {
  runId: string;
  playbook: string;
  seed: number;
  deterministic: boolean;
  status: "running" | "complete" | "failed";
  createdAt: number;
  completedAt?: number;
  error?: string;
  modes: BenchmarkModeSummary[];
}

export interface BenchmarkBundleRow {
  seed: number;
  playbook: string;
  mode: string;
  MTTC_ms: number | null;
  real_bytes_leaked: number;
  canary_bytes_exfiltrated: number;
  worm_R0: number;
  false_positive_rate: number;
  canary_hits: number;
  attacker_key_rotations: number;
  flagsmith_mutations_log: PolicyChange[];
}

export interface BenchmarkBundle {
  runId: string;
  seed: number;
  playbook: string;
  deterministic: boolean;
  status: "complete" | "failed";
  generatedAt: number;
  rows: BenchmarkBundleRow[];
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${DEFENSE_CORE_URL}${path}`, {
    ...init,
    headers: {
      accept: "application/json",
      ...(init?.body ? { "content-type": "application/json" } : {}),
      ...init?.headers,
    },
    cache: "no-store",
  });
  const text = await response.text();
  let body: unknown;
  try {
    body = text ? JSON.parse(text) : undefined;
  } catch {
    body = text;
  }
  if (!response.ok) {
    const message =
      body && typeof body === "object" && "message" in body
        ? String((body as { message: unknown }).message)
        : body && typeof body === "object" && "error" in body
          ? String((body as { error: unknown }).error)
          : `HTTP ${response.status}`;
    throw new Error(message);
  }
  return body as T;
}

export function fetchBlueTeamState(): Promise<BlueTeamState> {
  return request<BlueTeamState>("/blue-team/state");
}

export function setHitl(enabled: boolean): Promise<{ enabled: boolean }> {
  return request<{ enabled: boolean }>("/blue-team/hitl", {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });
}

export function approveMutation(mutationId: string): Promise<{ approved: boolean }> {
  return request<{ approved: boolean }>("/blue-team/approve", {
    method: "POST",
    body: JSON.stringify({ mutationId }),
  });
}

export function rejectMutation(mutationId: string): Promise<{ rejected: boolean }> {
  return request<{ rejected: boolean }>("/blue-team/reject", {
    method: "POST",
    body: JSON.stringify({ mutationId }),
  });
}

const ROLLBACK_TIMEOUT_MS = 5_000;

export async function rollbackPolicy(): Promise<RollbackResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ROLLBACK_TIMEOUT_MS);
  try {
    return await request<RollbackResult>("/blue-team/rollback", {
      method: "POST",
      signal: controller.signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") {
      throw new Error("Rollback timed out after 5 seconds");
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

export function startBenchmark(playbook: string, seed: number): Promise<BenchmarkRunSummary> {
  return request<BenchmarkRunSummary>("/benchmark/runs", {
    method: "POST",
    body: JSON.stringify({ playbook, seed }),
  });
}

export function listBenchmarks(): Promise<{ runs: BenchmarkRunSummary[] }> {
  return request<{ runs: BenchmarkRunSummary[] }>("/benchmark/runs");
}

export function getBenchmark(runId: string): Promise<BenchmarkRunSummary> {
  return request<BenchmarkRunSummary>(`/benchmark/runs/${encodeURIComponent(runId)}`);
}

export function exportBenchmark(runId: string): Promise<{ json: string; csv: string }> {
  return request<{ json: string; csv: string }>(
    `/benchmark/runs/${encodeURIComponent(runId)}/export`,
    { method: "POST" },
  );
}
