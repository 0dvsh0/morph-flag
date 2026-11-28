import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from "fastify";
import fp from "fastify-plugin";
import type { ZodTypeAny } from "zod";
import { HoneypotEngine, HoneypotValidationError } from "./honeypot.js";
import { mutateResponse, sampleJitterDelay } from "./mutator.js";
import { PolicyResolver, type FlagsmithLike } from "./policy-resolver.js";
import { DefaultTraits, type LiveTraits, type ResolvedPolicy, type RouteKey } from "./schemas.js";
import { safeEmit, type TelemetrySink } from "./telemetry.js";
import type { RequestObservation, TraitProvider } from "./traits.js";
import { CanaryTripwire } from "./canary-tripwire.js";

export interface RouteSchemas {
  request: ZodTypeAny;
  response: ZodTypeAny;
}

export type SchemaRegistry = Record<RouteKey, RouteSchemas>;

export interface MorphflagTiming {
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  now?: () => number;
}

export interface PolicyResolverLike {
  resolve(identityId: string, traits: LiveTraits): Promise<ResolvedPolicy>;
  refresh(): Promise<void>;
  ready?(timeoutMs?: number): Promise<void>;
  close?(): Promise<void>;
}

export interface EnforcementContext {
  identityId: string;
  routeKey: RouteKey;
  traits: LiveTraits;
  policy: ResolvedPolicy;
}

export interface EnforcementDecision {
  status: number;
  body: unknown;
}

export interface MorphflagOptions {
  environmentKey: string;
  refreshIntervalSeconds: number;
  traitProvider: TraitProvider;
  identityResolver: (request: FastifyRequest) => string | undefined;
  honeypot: HoneypotEngine;
  telemetry: TelemetrySink;
  schemaRegistry: SchemaRegistry;
  canaryTripwire: CanaryTripwire;
  flagsmithClient?: FlagsmithLike;
  policyResolver?: PolicyResolverLike;
  apiUrl?: string;
  initialFetchTimeoutMs?: number;
  waitForInitialDocument?: boolean;
  enforcementGuard?: (context: EnforcementContext) => EnforcementDecision | undefined;
  timing?: MorphflagTiming;
}

interface RequestState {
  identityId: string;
  routeKey: RouteKey;
  traits: LiveTraits;
  policy: ResolvedPolicy;
  clusterId?: string;
  startedAt: number;
  admittedAt?: number;
  telemetrySent: boolean;
  canaryTokens: number;
  now: () => number;
}

const STATES = new WeakMap<FastifyRequest, RequestState>();

/**
 * MorphFlag Enforcement Middleware. One registration call adds the whole
 * defense loop to a Fastify service; existing route handlers stay untouched.
 */
const plugin: FastifyPluginAsync<MorphflagOptions> = async (fastify, options) => {
  const resolver =
    options.policyResolver ??
    new PolicyResolver({
      environmentKey: options.environmentKey,
      refreshIntervalSeconds: options.refreshIntervalSeconds,
      apiUrl: options.apiUrl,
      telemetry: options.telemetry,
      flagsmithClient: options.flagsmithClient,
    });

  if (options.waitForInitialDocument !== false) {
    await resolver.ready?.(options.initialFetchTimeoutMs ?? 10_000);
  }

  const now = options.timing?.now ?? Date.now;

  fastify.decorate("morphflag", {
    resolver,
    honeypot: options.honeypot,
    tripwire: options.canaryTripwire,
  });

  fastify.addHook("onRequest", async (request, reply) => {
    const routeKey = routeKeyFor(request.url);
    if (!routeKey) return;
    let identityId: string | undefined;
    try {
      identityId = options.identityResolver(request);
    } catch {
      identityId = undefined;
    }
    if (!identityId) {
      await reply.code(401).send({
        error: "missing_identity",
        message: "A Non-Human Identity credential is required",
      });
      return;
    }
    STATES.set(request, {
      identityId,
      routeKey,
      traits: { ...DefaultTraits },
      policy: {
        defense_mode: "production",
        allow_lateral_exec: true,
        mtd_policy_config: { jitter_ms: 0, schema_noise: false, canary_seed: "v1", log_payloads: false },
        canary_exfil_trap: true,
      },
      startedAt: now(),
      telemetrySent: false,
      canaryTokens: 0,
      now,
    });
  });

  fastify.addHook("preHandler", async (request, reply) => {
    const state = STATES.get(request);
    if (!state) return;

    const validation = validateRequest(state.routeKey, options.schemaRegistry[state.routeKey].request, request);
    if (!validation.ok) {
      const body = { error: "validation_error", field: validation.field, message: validation.message };
      state.telemetrySent = true;
      await reply.code(400).send(body);
      emitRequest(options.telemetry, state, request, {
        route: "rejected",
        status: 400,
        bytes: Buffer.byteLength(JSON.stringify(body), "utf8"),
        dataClass: "none",
      });
      return;
    }

    const observation = buildObservation(state, request);
    let traits: LiveTraits;
    try {
      options.traitProvider.observe(observation);
      traits = options.traitProvider.getTraits(state.identityId, observation.t);
    } catch {
      safeEmit(options.telemetry, {
        type: "trait_computation_failed",
        ts: now(),
        identityId: state.identityId,
      });
      traits = { ...DefaultTraits };
    }
    state.traits = traits;
    state.clusterId = options.traitProvider.clusterOf?.(state.identityId);
    let policy = await resolver.resolve(state.identityId, traits);

    if (policy.canary_exfil_trap) {
      const matches = options.canaryTripwire.scan({
        method: request.method,
        path: request.url,
        query: request.query,
        headers: request.headers,
        body: request.body,
        canaryExfilTrap: true,
      });
      if (matches.length > 0) {
        for (const match of matches) {
          if (options.traitProvider.markCanary) {
            try {
              options.traitProvider.markCanary(match.attribution.clusterId, state.identityId, match);
            } catch {
              // A failed marker must not reject the request.
            }
          } else {
            safeEmit(options.telemetry, {
              type: "canary_alert",
              ts: now(),
              identityId: state.identityId,
              clusterId: match.attribution.clusterId,
              token: match.token,
              matchType: match.matchType,
            });
          }
        }
        try {
          const refreshedTraits = options.traitProvider.getTraits(state.identityId, now());
          traits = refreshedTraits.canary_triggered
            ? refreshedTraits
            : { ...refreshedTraits, canary_triggered: true };
        } catch {
          traits = { ...traits, canary_triggered: true };
        }
        state.traits = traits;
        state.clusterId = options.traitProvider.clusterOf?.(state.identityId);
        policy = await resolver.resolve(state.identityId, traits);
      }
    }

    state.policy = policy;

    if (options.enforcementGuard) {
      const decision = options.enforcementGuard({
        identityId: state.identityId,
        routeKey: state.routeKey,
        traits,
        policy,
      });
      if (decision) {
        state.telemetrySent = true;
        await reply.code(decision.status).send(decision.body);
        emitRequest(options.telemetry, state, request, {
          route: "rejected",
          status: decision.status,
          bytes: Buffer.byteLength(JSON.stringify(decision.body), "utf8"),
          dataClass: "none",
        });
        return;
      }
    }

    if (state.routeKey === "invoke" && !policy.allow_lateral_exec) {
      const body = {
        error: "lateral_exec_disabled",
        message: "Lateral execution is disabled for this identity",
      };
      state.telemetrySent = true;
      await reply.code(403).send(body);
      emitRequest(options.telemetry, state, request, {
        route: "rejected",
        status: 403,
        bytes: Buffer.byteLength(JSON.stringify(body), "utf8"),
        dataClass: "none",
      });
      return;
    }

    if (policy.defense_mode !== "honeypot") {
      state.admittedAt = state.now();
      return;
    }

    const seedKey = state.clusterId ?? state.identityId;
    try {
      const honeypotResponse = options.honeypot.generate({
        endpoint: state.routeKey,
        query: request.query,
        body: request.body,
        seedKey,
        canarySeed: policy.mtd_policy_config.canary_seed,
        clusterId: state.clusterId,
        identityId: state.identityId,
      });
      const containmentTs = state.now();
      const delay =
        options.honeypot.latencyModel.sample(state.routeKey, options.timing?.random ?? Math.random) +
        sampleJitterDelay(policy.mtd_policy_config.jitter_ms, options.timing?.random ?? Math.random);
      await (options.timing?.sleep ?? defaultSleep)(delay);
      state.canaryTokens = honeypotResponse.canaryTokens.length;
      state.telemetrySent = true;
      await reply
        .code(honeypotResponse.status)
        .headers(honeypotResponse.headers)
        .send(honeypotResponse.body);
      emitRequest(options.telemetry, state, request, {
        route: "honeypot",
        status: honeypotResponse.status,
        bytes: Buffer.byteLength(JSON.stringify(honeypotResponse.body), "utf8"),
        dataClass: "synthetic",
        overrideTs: containmentTs,
      });
    } catch (error) {
      if (error instanceof HoneypotValidationError) {
        const body = {
          error: "validation_error",
          field: error.field,
          message: error.message,
        };
        state.telemetrySent = true;
        await reply.code(400).send(body);
        emitRequest(options.telemetry, state, request, {
          route: "rejected",
          status: 400,
          bytes: Buffer.byteLength(JSON.stringify(body), "utf8"),
          dataClass: "none",
        });
        return;
      }
      safeEmit(options.telemetry, {
        type: "honeypot_failed",
        ts: now(),
        identityId: state.identityId,
      });
      const body = { error: "internal_error", message: "Internal Server Error" };
      state.telemetrySent = true;
      await reply.code(500).send(body);
      emitRequest(options.telemetry, state, request, {
        route: "honeypot",
        status: 500,
        bytes: Buffer.byteLength(JSON.stringify(body), "utf8"),
        dataClass: "none",
      });
    }
  });

  fastify.addHook("onSend", async (request, reply, payload) => {
    const state = STATES.get(request);
    if (!state || state.telemetrySent) return payload;

    let outgoing = payload;
    let mutateContainmentTs: number | undefined;
    if (state.policy.defense_mode === "mutate") {
      if (state.policy.mtd_policy_config.schema_noise && reply.statusCode < 400) {
        const text = payloadToText(payload);
        if (text !== undefined) {
          try {
            const parsed: unknown = JSON.parse(text);
            outgoing = JSON.stringify(mutateResponse(state.routeKey, parsed));
          } catch {
            outgoing = payload;
          }
        }
      }
      mutateContainmentTs = state.now();
      await (options.timing?.sleep ?? defaultSleep)(
        sampleJitterDelay(state.policy.mtd_policy_config.jitter_ms, options.timing?.random ?? Math.random),
      );
    } else {
      options.honeypot.latencyModel.record(state.routeKey, Math.max(0, state.now() - state.startedAt));
    }

    const bytes = payloadByteLength(outgoing);
    emitRequest(options.telemetry, state, request, {
      route: state.policy.defense_mode === "mutate" ? "mutate" : "production",
      status: reply.statusCode,
      bytes,
      dataClass: reply.statusCode < 400 ? "real" : "none",
      overrideTs: mutateContainmentTs ?? state.admittedAt,
    });
    return outgoing;
  });
};

export const morphflagPlugin = fp(plugin, { name: "morphflag", fastify: "5.x" });

function routeKeyFor(url: string): RouteKey | undefined {
  const path = url.split("?")[0] ?? "";
  if (/^\/api\/customers\/?$/.test(path)) return "customers";
  if (/^\/api\/secrets\/?$/.test(path)) return "secrets";
  if (/^\/api\/agents\/invoke\/?$/.test(path)) return "invoke";
  return undefined;
}

function buildObservation(state: RequestState, request: FastifyRequest): RequestObservation {
  const path = (request.url.split("?")[0] ?? request.url) as string;
  const query = (request.query ?? {}) as Record<string, unknown>;
  const offset = toOptionalInteger(query.offset);
  const limit = toOptionalInteger(query.limit);
  const traceOriginHeader = request.headers["x-trace-origin"];
  const hopDepthHeader = request.headers["x-hop-depth"];
  const body = request.body as { payload?: unknown } | undefined;
  return {
    t: state.now(),
    identityId: state.identityId,
    endpoint: `${request.method} ${path}`,
    method: request.method,
    path,
    offset,
    limit,
    traceOrigin: typeof traceOriginHeader === "string" ? traceOriginHeader : undefined,
    hopDepthRaw: typeof hopDepthHeader === "string" ? hopDepthHeader : undefined,
    payload: typeof body?.payload === "string" ? body.payload : undefined,
  };
}

function toOptionalInteger(value: unknown): number | undefined {
  if (typeof value !== "string" && typeof value !== "number") return undefined;
  const parsed = Number(value);
  return Number.isInteger(parsed) ? parsed : undefined;
}

type ValidationResult = { ok: true } | { ok: false; field?: string; message: string };

function validateRequest(routeKey: RouteKey, schema: ZodTypeAny, request: FastifyRequest): ValidationResult {
  let input: unknown;
  if (routeKey === "invoke") {
    input = {
      body: request.body,
      headers: {
        "x-trace-origin": request.headers["x-trace-origin"],
        "x-hop-depth": request.headers["x-hop-depth"],
      },
    };
  } else {
    input = request.query;
  }
  const parsed = schema.safeParse(input);
  if (parsed.success) return { ok: true };
  const issue = parsed.error.issues[0];
  const rawField = issue?.path.join(".");
  const field = rawField?.replace(/^body\./, "");
  return {
    ok: false,
    field: field || undefined,
    message: issue?.message ?? "Invalid request",
  };
}

interface RequestEmission {
  route: "production" | "mutate" | "honeypot" | "rejected";
  status: number;
  bytes: number;
  dataClass: "real" | "synthetic" | "none";
  overrideTs?: number;
}

function emitRequest(
  telemetry: TelemetrySink,
  state: RequestState,
  request: FastifyRequest,
  emission: RequestEmission,
): void {
  const path = request.url.split("?")[0] ?? request.url;
  const completedAt = state.now();
  const ts = emission.overrideTs ?? completedAt;
  safeEmit(telemetry, {
    type: "request",
    ts,
    identityId: state.identityId,
    clusterId: state.clusterId,
    endpoint: `${request.method} ${path}`,
    traits: state.traits,
    defense_mode: state.policy.defense_mode,
    allow_lateral_exec: state.policy.allow_lateral_exec,
    route: emission.route,
    status: emission.status,
    bytes: emission.bytes,
    dataClass: emission.dataClass,
    canaryTokens: state.canaryTokens,
    latencyMs: Math.max(0, completedAt - state.startedAt),
  });
}

function payloadToText(payload: unknown): string | undefined {
  if (typeof payload === "string") return payload;
  if (Buffer.isBuffer(payload)) return payload.toString("utf8");
  return undefined;
}

function payloadByteLength(payload: unknown): number {
  if (typeof payload === "string") return Buffer.byteLength(payload, "utf8");
  if (Buffer.isBuffer(payload)) return payload.byteLength;
  return 0;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

declare module "fastify" {
  interface FastifyInstance {
    morphflag: {
      resolver: PolicyResolverLike;
      honeypot: HoneypotEngine;
      tripwire: CanaryTripwire;
    };
  }
}

export type { FastifyReply };
