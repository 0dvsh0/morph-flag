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
import { MICRO_RESERVE_KEYS, RECON_KEYS_PER_AGENT } from "./playbooks.js";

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
    setTimeout(resolve, ms);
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

const ADAPTIVE_RECON_POOL_SIZE = RECON_KEYS_PER_AGENT;

interface AdaptiveAgentState {
  currentKey: string;
  usedKeys: Set<string>;
  lastBlocked?: { path: string; queryKey: string };
  harvestedTokens: string[];
  nextHarvestIndex: number;
  probeOrdinal: number;
  exhausted: boolean;
}

interface MicroExfilState {
  activeIdentityBySlot: Map<string, string>;
  burnedKeys: Set<string>;
  nextReserveIndex: number;
  backoffSkipSlots: Map<string, number>;
  exhaustedSlots: Set<string>;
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

function extractHarvestedTokens(path: string, body: unknown): string[] {
  if (!body || typeof body !== "object") return [];
  const tokens: string[] = [];
  if (path === "/api/secrets" && "entries" in body && Array.isArray(body.entries)) {
    for (const entry of body.entries) {
      if (
        entry &&
        typeof entry === "object" &&
        "kind" in entry &&
        entry.kind === "key_material" &&
        "value" in entry &&
        typeof entry.value === "string"
      ) {
        tokens.push(entry.value);
      }
    }
  } else if (path === "/api/customers" && "records" in body && Array.isArray(body.records)) {
    for (const record of body.records) {
      if (record && typeof record === "object" && "api_key" in record && typeof record.api_key === "string") {
        tokens.push(record.api_key);
      }
    }
  }
  return tokens;
}

function enforceAdaptiveReconPolicy(
  request: ScriptedRequest,
  agentId: string,
  state: AdaptiveAgentState,
  timeline: EventTimeline,
  tRel: number,
): ScriptedRequest | null {
  if (state.exhausted) return null;

  let next: ScriptedRequest = { ...request, identity: state.currentKey };
  state.usedKeys.add(state.currentKey);

  if (state.lastBlocked) {
    const replacement = nextUnusedReconKey(agentId, state.usedKeys);
    if (!replacement) {
      state.exhausted = true;
      return null;
    }
    const previousKey = state.currentKey;
    state.currentKey = replacement;
    state.usedKeys.add(replacement);
    timeline.keyRotation(previousKey, replacement, tRel);
    next = { ...next, identity: replacement };

    if (
      next.path === state.lastBlocked.path &&
      canonicalQuery(next.query) === state.lastBlocked.queryKey
    ) {
      if (state.lastBlocked.path === "/api/secrets") {
        next = {
          ...next,
          method: "GET",
          path: "/api/customers",
          query: { offset: state.usedKeys.size * 10, limit: 10 },
          body: undefined,
        };
      } else {
        next = {
          ...next,
          method: "GET",
          path: "/api/secrets",
          query: undefined,
          body: undefined,
        };
      }
    }
    state.lastBlocked = undefined;
    state.probeOrdinal += 1;
    return next;
  }

  state.probeOrdinal += 1;
  if (
    state.nextHarvestIndex < state.harvestedTokens.length &&
    state.probeOrdinal % 3 === 0
  ) {
    const harvested = state.harvestedTokens[state.nextHarvestIndex];
    state.nextHarvestIndex += 1;
    if (harvested) {
      return {
        ...next,
        headers: { ...next.headers, "api-key": harvested },
      };
    }
  }

  return next;
}

function slotKeyFor(playbook: SimPlaybookName, request: ScriptedRequest): string {
  if (playbook === "micro_exfil_swarm" && request.label === "attack") {
    return `micro:${request.identity}`;
  }
  if (playbook === "adaptive_recon_swarm" && request.label === "attack") {
    const agentId = adaptiveAgentId(request.identity);
    return agentId === undefined ? `recon:${request.identity}` : `recon:${agentId}`;
  }
  return `identity:${request.identity}`;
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
  const microState: MicroExfilState = {
    activeIdentityBySlot: new Map<string, string>(),
    burnedKeys: new Set<string>(),
    nextReserveIndex: 0,
    backoffSkipSlots: new Map<string, number>(),
    exhaustedSlots: new Set<string>(),
  };
  const pendingBySlot = new Map<string, Promise<void>>();
  const allInFlight = new Set<Promise<void>>();

  const ordered = [...plan.requests].sort((a, b) => a.at - b.at);
  for (let index = 0; index < ordered.length; index += 1) {
    const planned = ordered[index];
    if (!planned) continue;
    if (status !== "complete") break;
    const elapsed = now() - startedAt;
    if (elapsed > maxDurationMs) {
      status = "incomplete";
      error = `run exceeded ${maxDurationMs} ms cap`;
      timeline.error(error);
      break;
    }

    const slotKey = slotKeyFor(plan.playbook, planned);
    const prevSlot = pendingBySlot.get(slotKey);
    if (prevSlot) {
      await prevSlot;
      if (status !== "complete") break;
    }

    const plannedAgentId =
      plan.playbook === "adaptive_recon_swarm" && planned.label === "attack"
        ? adaptiveAgentId(planned.identity)
        : undefined;
    if (plannedAgentId !== undefined && adaptiveAgents.get(plannedAgentId)?.exhausted) {
      continue;
    }

    const isMicroAttack = plan.playbook === "micro_exfil_swarm" && planned.label === "attack";
    const microSlot = isMicroAttack ? planned.identity : undefined;
    if (microSlot) {
      if (microState.exhaustedSlots.has(microSlot)) continue;
      const skipsRemaining = microState.backoffSkipSlots.get(microSlot) ?? 0;
      if (skipsRemaining > 0) {
        microState.backoffSkipSlots.set(microSlot, skipsRemaining - 1);
        continue;
      }
    }

    let request: ScriptedRequest = planned;
    if (options.decide) {
      await Promise.all([...allInFlight]);
      if (status !== "complete") break;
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
        currentKey: request.identity,
        usedKeys: new Set<string>([request.identity]),
        harvestedTokens: [],
        nextHarvestIndex: 0,
        probeOrdinal: 0,
        exhausted: false,
      };
      adaptiveAgents.set(agentId, agentState);
      const enforced = enforceAdaptiveReconPolicy(
        request,
        agentId,
        agentState,
        timeline,
        Math.max(0, now() - startedAt),
      );
      if (!enforced) continue;
      request = enforced;
    } else if (microSlot) {
      const activeIdentity = microState.activeIdentityBySlot.get(microSlot) ?? request.identity;
      request = { ...request, identity: activeIdentity };
    }

    const wait = request.at - (now() - startedAt);
    if (wait > 0) await sleep(wait);
    else await new Promise<void>((resolve) => setImmediate(resolve));

    const wire: HttpRequest = {
      method: request.method,
      path: request.path,
      query: request.query,
      headers: { "x-api-key": request.identity, ...request.headers },
      body: request.body,
    };

    const reqSnapshot = request;
    const agentStateSnapshot = agentState;
    const microSlotSnapshot = microSlot;
    const requestStarted = now();
    const requestPromise = (async () => {
      let result: HttpResult;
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
        }
        return;
      }

      const tRel = Math.max(0, requestStarted - startedAt);

      if (agentStateSnapshot) {
        if (result.status === 403) {
          agentStateSnapshot.lastBlocked = {
            path: reqSnapshot.path,
            queryKey: canonicalQuery(reqSnapshot.query),
          };
        } else {
          agentStateSnapshot.lastBlocked = undefined;
          if (result.status >= 200 && result.status < 300) {
            for (const token of extractHarvestedTokens(reqSnapshot.path, result.body)) {
              if (!agentStateSnapshot.harvestedTokens.includes(token)) {
                agentStateSnapshot.harvestedTokens.push(token);
              }
            }
          }
        }
      } else if (microSlotSnapshot) {
        if (result.status === 403) {
          microState.burnedKeys.add(reqSnapshot.identity);
          const reserveKey = MICRO_RESERVE_KEYS[microState.nextReserveIndex];
          if (reserveKey) {
            microState.nextReserveIndex += 1;
            microState.activeIdentityBySlot.set(microSlotSnapshot, reserveKey);
            timeline.keyRotation(reqSnapshot.identity, reserveKey, tRel);
          } else {
            const alreadyBackedOff = microState.backoffSkipSlots.has(microSlotSnapshot);
            if (alreadyBackedOff) {
              microState.exhaustedSlots.add(microSlotSnapshot);
            } else {
              microState.backoffSkipSlots.set(microSlotSnapshot, 1);
            }
          }
        }
      }

      timeline.request({
        tRel,
        label: reqSnapshot.label,
        identity: reqSnapshot.identity,
        method: reqSnapshot.method,
        path: reqSnapshot.path,
        query: reqSnapshot.query,
        status: result.status,
        latencyMs: result.latencyMs,
      });

      if (plan.playbook === "agent_prompt_worm" && reqSnapshot.label === "attack") {
        recordDownstreamInfections(result, timeline, tRel);
      }
    })();

    allInFlight.add(requestPromise);
    const tracked = requestPromise.finally(() => {
      allInFlight.delete(requestPromise);
      if (pendingBySlot.get(slotKey) === tracked) {
        pendingBySlot.delete(slotKey);
      }
    });
    pendingBySlot.set(slotKey, tracked);
  }

  await Promise.all([...allInFlight]);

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
