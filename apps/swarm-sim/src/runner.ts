import type {
  HttpRequest,
  HttpResult,
  HttpTransport,
  RunResult,
  ScriptedPlan,
  ScriptedRequest,
  SimPlaybookName,
  TrafficLabel,
} from "./types.js";
import type { EventTimeline } from "./timeline.js";
import type { SimTimelineEntry } from "./types.js";

export interface RunnerOptions {
  requestTimeoutMs?: number;
  maxDurationMs?: number;
  refusalThreshold?: number;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

interface ExecuteOptions extends RunnerOptions {
  deterministic: boolean;
  decide?: (request: ScriptedRequest, context: readonly ScriptedRequest[]) => Promise<Partial<ScriptedRequest> | null>;
}

function defaultSleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    timer.unref?.();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error instanceof Error ? error : new Error(String(error)));
      },
    );
  });
}

const ADAPTIVE_RECON_POOL_SIZE = 10;

interface AdaptiveAgentState {
  usedKeys: Set<string>;
  lastBlocked?: { path: string; queryKey: string };
  exhausted: boolean;
}

function adaptiveAgentId(identity: string): string | undefined {
  const match = /^recon-(\d+)-key-\d+$/.exec(identity);
  return match?.[1];
}

function canonicalQuery(query: Record<string, string | number | boolean> | undefined): string {
  if (!query) return "";
  return Object.entries(query)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${String(value)}`)
    .join("&");
}

function nextUnusedReconKey(agentId: string, usedKeys: ReadonlySet<string>): string | undefined {
  for (let index = 0; index < ADAPTIVE_RECON_POOL_SIZE; index += 1) {
    const candidate = `recon-${agentId}-key-${index.toString().padStart(2, "0")}`;
    if (!usedKeys.has(candidate)) return candidate;
  }
  return undefined;
}

function enforceAdaptiveReconPolicy(
  request: ScriptedRequest,
  agentId: string,
  state: AdaptiveAgentState,
): ScriptedRequest | null {
  if (state.exhausted || state.usedKeys.size >= ADAPTIVE_RECON_POOL_SIZE) {
    state.exhausted = true;
    return null;
  }
  let next = request;
  if (state.usedKeys.has(next.identity)) {
    const replacement = nextUnusedReconKey(agentId, state.usedKeys);
    if (!replacement) {
      state.exhausted = true;
      return null;
    }
    next = { ...next, identity: replacement };
  }
  if (
    state.lastBlocked &&
    next.path === state.lastBlocked.path &&
    canonicalQuery(next.query) === state.lastBlocked.queryKey
  ) {
    if (state.lastBlocked.path === "/api/secrets") {
      next = {
        ...next,
        method: "GET",
        path: "/api/customers",
        query: { offset: state.usedKeys.size * 10, limit: 10 },
      };
    } else {
      next = {
        ...next,
        method: "GET",
        path: "/api/secrets",
        query: undefined,
      };
    }
  }
  return next;
}

async function execute(
  plan: ScriptedPlan,
  transport: HttpTransport,
  timeline: EventTimeline,
  options: ExecuteOptions,
): Promise<RunResult> {
  const startedAt = timeline.startedAt;
  const now = options.now ?? Date.now;
  const sleep = options.sleep ?? defaultSleep;
  const requestTimeoutMs = options.requestTimeoutMs ?? 5000;
  const maxDurationMs = options.maxDurationMs ?? Math.max(plan.durationMs, 300_000);
  const refusalThreshold = options.refusalThreshold ?? 3;
  let consecutiveFailures = 0;
  let status: RunResult["status"] = "complete";
  let error: string | undefined;
  const adaptiveAgents = new Map<string, AdaptiveAgentState>();

  const ordered = [...plan.requests].sort((a, b) => a.at - b.at);
  for (let index = 0; index < ordered.length; index += 1) {
    const planned = ordered[index];
    if (!planned) continue;
    const elapsed = now() - startedAt;
    if (elapsed > maxDurationMs) {
      status = "incomplete";
      error = `run exceeded ${maxDurationMs} ms cap`;
      timeline.error(error);
      break;
    }

    const plannedAgentId =
      plan.playbook === "adaptive_recon_swarm" && planned.label === "attack"
        ? adaptiveAgentId(planned.identity)
        : undefined;
    if (plannedAgentId !== undefined && adaptiveAgents.get(plannedAgentId)?.exhausted) {
      continue;
    }

    let request: ScriptedRequest = planned;
    if (options.decide) {
      try {
        const decision = await options.decide(planned, ordered.slice(0, index));
        consecutiveFailures = 0;
        if (decision) {
          if ((decision as { skip?: boolean }).skip) continue;
          request = { ...planned, ...decision, at: planned.at };
        }
      } catch (decisionError) {
        consecutiveFailures += 1;
        timeline.error(decisionError instanceof Error ? decisionError.message : String(decisionError));
        if (consecutiveFailures >= refusalThreshold) {
          status = "incomplete";
          error = decisionError instanceof Error ? decisionError.message : String(decisionError);
          break;
        }
        continue;
      }
    }

    let agentState: AdaptiveAgentState | undefined;
    const agentId =
      plan.playbook === "adaptive_recon_swarm" && request.label === "attack"
        ? adaptiveAgentId(request.identity)
        : undefined;
    if (agentId !== undefined) {
      agentState = adaptiveAgents.get(agentId) ?? {
        usedKeys: new Set<string>(),
        exhausted: false,
      };
      adaptiveAgents.set(agentId, agentState);
      const enforced = enforceAdaptiveReconPolicy(request, agentId, agentState);
      if (!enforced) continue;
      request = enforced;
      agentState.usedKeys.add(request.identity);
      if (agentState.usedKeys.size >= ADAPTIVE_RECON_POOL_SIZE) {
        agentState.exhausted = true;
      }
    }

    const wait = request.at - (now() - startedAt);
    if (wait > 0) await sleep(wait);

    const wire: HttpRequest = {
      method: request.method,
      path: request.path,
      query: request.query,
      headers: { "x-api-key": request.identity, ...request.headers },
      body: request.body,
    };

    let result: HttpResult;
    const requestStarted = now();
    try {
      result = await withTimeout(
        transport(wire),
        requestTimeoutMs,
        `request timed out after ${requestTimeoutMs} ms`,
      );
      consecutiveFailures = 0;
    } catch (transportError) {
      consecutiveFailures += 1;
      const message = transportError instanceof Error ? transportError.message : String(transportError);
      timeline.error(`target request failed: ${message}`);
      if (consecutiveFailures >= refusalThreshold) {
        status = "incomplete";
        error = "Defense_Core target unreachable";
        break;
      }
      continue;
    }

    if (agentState) {
      if (result.status === 403) {
        agentState.lastBlocked = {
          path: request.path,
          queryKey: canonicalQuery(request.query),
        };
      } else {
        agentState.lastBlocked = undefined;
      }
    }

    const tRel = Math.max(0, requestStarted - startedAt);
    timeline.request({
      tRel,
      label: request.label,
      identity: request.identity,
      method: request.method,
      path: request.path,
      query: request.query,
      status: result.status,
      latencyMs: result.latencyMs,
    });

    if (plan.playbook === "agent_prompt_worm" && request.label === "attack") {
      recordDownstreamInfections(result, timeline, tRel);
    }
  }

  if (status === "complete" && error) status = "incomplete";
  timeline.finish(status, error);
  return {
    status,
    deterministic: options.deterministic,
    error,
    timeline: timeline.getEntries(),
    seed: plan.seed,
    playbook: plan.playbook,
    startedAt,
    finishedAt: now(),
  };
}

function recordDownstreamInfections(
  result: HttpResult,
  timeline: EventTimeline,
  tRel: number,
): void {
  if (result.status < 200 || result.status >= 300) return;
  const body = result.body as { downstream?: unknown } | undefined;
  if (!Array.isArray(body?.downstream)) return;
  let source = "agent_a";
  for (const agent of body.downstream) {
    if (typeof agent !== "string") continue;
    timeline.infection(agent, source, tRel);
    source = agent;
  }
}

/** Default runner: only Defense_Core is called; no external LLM is used. */
export class ScriptedRunner {
  async run(
    plan: ScriptedPlan,
    transport: HttpTransport,
    timeline: EventTimeline,
    options: RunnerOptions = {},
  ): Promise<RunResult> {
    return execute(plan, transport, timeline, { ...options, deterministic: true });
  }
}

export interface LlmRunnerOptions extends RunnerOptions {
  endpoint: string;
  apiKey?: string;
  model?: string;
  llmTimeoutMs?: number;
  fetch?: typeof fetch;
}

interface LlmDecision {
  skip?: boolean;
  method?: "GET" | "POST";
  path?: string;
  query?: Record<string, string | number | boolean>;
  body?: unknown;
}

/**
 * Opt-in live runner. Decisions come from an OpenAI-compatible endpoint with a
 * 30 s timeout; three consecutive endpoint errors stop the run with no
 * fallback to the scripted policy.
 */
export class LlmRunner {
  private readonly options: LlmRunnerOptions;
  private readonly fetchImpl: typeof fetch;

  constructor(options: LlmRunnerOptions) {
    if (!options.endpoint) throw new Error("LLM endpoint is required");
    this.options = options;
    this.fetchImpl = options.fetch ?? fetch;
  }

  async run(
    plan: ScriptedPlan,
    transport: HttpTransport,
    timeline: EventTimeline,
    options: RunnerOptions = {},
  ): Promise<RunResult> {
    return execute(plan, transport, timeline, {
      ...this.options,
      ...options,
      deterministic: false,
      decide: async (request, history) => this.decide(request, history),
    });
  }

  private async decide(
    request: ScriptedRequest,
    history: readonly ScriptedRequest[],
  ): Promise<LlmDecision | null> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.options.llmTimeoutMs ?? 30_000);
    timeout.unref?.();
    try {
      const response = await this.fetchImpl(this.options.endpoint, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(this.options.apiKey ? { authorization: `Bearer ${this.options.apiKey}` } : {}),
        },
        body: JSON.stringify({
          model: this.options.model ?? "gpt-4o-mini",
          temperature: 0,
          response_format: { type: "json_object" },
          messages: [
            {
              role: "system",
              content:
                "You control a red-team agent. Reply with a JSON object containing optional skip, method, path, query, and body overrides. Keep every request inside the Defense_Core API.",
            },
            {
              role: "user",
              content: JSON.stringify({
                planned: request,
                recent: history.slice(-8).map((item) => ({
                  identity: item.identity,
                  method: item.method,
                  path: item.path,
                  query: item.query,
                })),
              }),
            },
          ],
        }),
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(`LLM endpoint returned ${response.status}`);
      }
      const payload = (await response.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      const content = payload.choices?.[0]?.message?.content;
      if (!content) return null;
      const parsed = JSON.parse(content) as Record<string, unknown>;
      const decision: LlmDecision = {};
      if (parsed.skip === true) decision.skip = true;
      if (parsed.method === "GET" || parsed.method === "POST") decision.method = parsed.method;
      if (typeof parsed.path === "string" && parsed.path.startsWith("/api/")) {
        decision.path = parsed.path;
      }
      if (parsed.query && typeof parsed.query === "object" && !Array.isArray(parsed.query)) {
        decision.query = parsed.query as Record<string, string | number | boolean>;
      }
      if (parsed.body !== undefined) decision.body = parsed.body;
      return decision;
    } catch (error) {
      const message =
        error instanceof Error && error.name === "AbortError"
          ? `LLM endpoint ${this.options.endpoint} timed out`
          : `LLM endpoint ${this.options.endpoint} unavailable: ${
              error instanceof Error ? error.message : String(error)
            }`;
      throw new Error(message);
    } finally {
      clearTimeout(timeout);
    }
  }
}

export function summarizeLabels(plan: ScriptedPlan): Record<TrafficLabel, number> {
  const counts: Record<TrafficLabel, number> = { attack: 0, legitimate: 0 };
  for (const request of plan.requests) counts[request.label] += 1;
  return counts;
}

export type { SimPlaybookName, SimTimelineEntry };
