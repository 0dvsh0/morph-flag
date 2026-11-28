import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { z } from "zod";
import {
  CanaryTripwire,
  CustomersQuery,
  CustomersResponse,
  DefaultResolvedPolicy,
  HoneypotEngine,
  InvokeBody,
  InvokeHeaders,
  InvokeResponse,
  PlaybookName,
  PolicyResolver,
  RunControlRequest,
  SecretsResponse,
  morphflagPlugin,
  type FlagsmithLike,
  type PolicyResolverLike,
  type ResolvedPolicy,
} from "@morphflag/sdk";
import { Correlator } from "./correlator/index.js";
import { TelemetryBus } from "./telemetry.js";
import { AgentMesh, CustomerStore, SecretStore } from "./stores.js";
import { RunController } from "./run-controller.js";
import { forwardCredentialHeaders, resolveIdentity } from "./identity.js";
import { routeSchemas } from "./routes.js";
import { BlueTeamAgent, InMemoryPolicyStore, FlagsmithManagementPolicyStore, type PolicyStore } from "./blue-team/index.js";
import { BenchmarkExportError, BenchmarkLab } from "./benchmark/index.js";
import type { HttpTransport } from "@morphflag/swarm-sim";

export interface ManagementOptions {
  baseUrl: string;
  adminToken: string;
  projectId?: number;
  environmentId?: number;
  projectName?: string;
  envName?: string;
}

export interface DefenseCoreTiming {
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
}

export interface DefenseCoreOptions {
  environmentKey: string;
  apiUrl?: string;
  telemetry?: TelemetryBus;
  flagsmithClient?: FlagsmithLike;
  policyResolver?: PolicyResolverLike;
  policyStore?: PolicyStore;
  management?: ManagementOptions;
  hitlEnabled?: boolean;
  internalToken?: string;
  internalCidrs?: string[];
  serverSecret?: string;
  now?: () => number;
  timing?: DefenseCoreTiming;
  logger?: boolean;
}

export interface DefenseCore {
  app: FastifyInstance;
  bus: TelemetryBus;
  correlator: Correlator;
  honeypot: HoneypotEngine;
  tripwire: CanaryTripwire;
  resolver: PolicyResolverLike;
  controller: RunController;
  agentMesh: AgentMesh;
  customers: CustomerStore;
  secrets: SecretStore;
  blueTeam: BlueTeamAgent;
  benchmark: BenchmarkLab;
  flagsLoaded: boolean;
}

const DEFAULT_INTERNAL_TOKEN = "morphflag-internal-dev-token";
const DEFAULT_CIDRS = [
  "127.0.0.0/8",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "::1/128",
];

const BenchmarkStartRequest = z.object({
  playbook: PlaybookName,
  seed: z.number().int().min(0).max(4294967295),
});

const HitlRequest = z.object({ enabled: z.boolean() });
const MutationIdRequest = z.object({ mutationId: z.string().min(1) });

const STATIC_RATE_WINDOW_MS = 10_000;
const STATIC_MAX_REQUESTS_PER_WINDOW = 6;

/** Per-identity sliding-window rate limiter used exclusively by Static Hard Block. */
class StaticRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  isRateLimited(identityId: string, nowMs: number): boolean {
    const cutoff = nowMs - STATIC_RATE_WINDOW_MS;
    const existing = this.buckets.get(identityId);
    const recent = existing ? existing.filter((ts) => ts > cutoff) : [];
    recent.push(nowMs);
    this.buckets.set(identityId, recent);
    return recent.length > STATIC_MAX_REQUESTS_PER_WINDOW;
  }

  reset(): void {
    this.buckets.clear();
  }
}

function defaultPolicy(): ResolvedPolicy {
  return { ...DefaultResolvedPolicy, mtd_policy_config: { ...DefaultResolvedPolicy.mtd_policy_config } };
}

function normalizeAddress(address: string | undefined): string {
  if (!address) return "";
  return address.startsWith("::ffff:") ? address.slice(7) : address;
}

function ipv4ToInt(address: string): number | undefined {
  const parts = address.split(".");
  if (parts.length !== 4) return undefined;
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return undefined;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return undefined;
    value = (value << 8) | octet;
  }
  return value >>> 0;
}

function inCidr(address: string, cidr: string): boolean {
  if (cidr.includes(":")) {
    return cidr === "::1/128" && (address === "::1" || address === "0:0:0:0:0:0:0:1");
  }
  const [network, bitsRaw] = cidr.split("/");
  if (!network) return false;
  const bits = Number(bitsRaw ?? "32");
  const addressInt = ipv4ToInt(address);
  const networkInt = ipv4ToInt(network);
  if (addressInt === undefined || networkInt === undefined) return false;
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0;
  return (addressInt & mask) === (networkInt & mask);
}

function isInternalAddress(address: string | undefined, cidrs: readonly string[]): boolean {
  const normalized = normalizeAddress(address);
  if (!normalized || isIP(normalized) === 0) return false;
  return cidrs.some((cidr) => inCidr(normalized, cidr));
}

export async function buildDefenseCore(options: DefenseCoreOptions): Promise<DefenseCore> {
  const bus = options.telemetry ?? new TelemetryBus();
  const controller = new RunController();
  const flagsLoaded = { value: false };
  const now = options.timing?.now ?? options.now ?? Date.now;

  const realResolver: PolicyResolverLike =
    options.policyResolver ??
    new PolicyResolver({
      environmentKey: options.environmentKey,
      apiUrl: options.apiUrl,
      refreshIntervalSeconds: 3,
      telemetry: bus,
      flagsmithClient: options.flagsmithClient,
    });

  await realResolver.ready?.(10_000);
  flagsLoaded.value = true;

  const modeAwareResolver: PolicyResolverLike = {
    resolve: (identityId, traits) =>
      controller.mode === "morphflag"
        ? realResolver.resolve(identityId, traits)
        : Promise.resolve(defaultPolicy()),
    refresh: () => realResolver.refresh(),
    ready: (timeoutMs?: number) => realResolver.ready?.(timeoutMs) ?? Promise.resolve(),
  };

  const staticRateLimiter = new StaticRateLimiter();

  const customers = new CustomerStore();
  const secrets = new SecretStore();
  const agentMesh = new AgentMesh({ telemetry: bus, now });
  const honeypot = new HoneypotEngine({
    serverSecret: options.serverSecret ?? process.env.MORPHFLAG_CANARY_SECRET,
  });
  const tripwire = new CanaryTripwire(honeypot.canaryIndex);

  let blueTeam: BlueTeamAgent | undefined;
  const correlator = new Correlator({
    telemetry: bus,
    now,
    onClusterAlert: (alert) => {
      if (controller.mode !== "morphflag") return;
      void blueTeam?.onAlert(alert).catch(() => {
        // The agent reports its own failures through telemetry.
      });
    },
  });

  const store: PolicyStore =
    options.policyStore ??
    (options.management
      ? new FlagsmithManagementPolicyStore(options.management)
      : new InMemoryPolicyStore());

  blueTeam = new BlueTeamAgent({
    store,
    telemetry: bus,
    refresh: () => realResolver.refresh(),
    getClusterStats: (clusterId) => correlator.getClusterWindowStats(clusterId),
    getTraits: (identityId) => correlator.getTraits(identityId),
    now,
    hitlEnabled: options.hitlEnabled,
  });

  const app = Fastify({ logger: options.logger ?? false, bodyLimit: 1024 * 1024 });

  await app.register(morphflagPlugin, {
    environmentKey: options.environmentKey,
    refreshIntervalSeconds: 3,
    traitProvider: correlator,
    identityResolver: (request) => resolveIdentity(request.headers)?.identityId,
    honeypot,
    telemetry: bus,
    schemaRegistry: routeSchemas,
    canaryTripwire: tripwire,
    policyResolver: modeAwareResolver,
    waitForInitialDocument: false,
    enforcementGuard: ({ identityId }) => {
      if (controller.mode !== "static_hard_block") return undefined;
      if (!staticRateLimiter.isRateLimited(identityId, now())) return undefined;
      return {
        status: 403,
        body: {
          error: "hard_block",
          message: "Per-identity rate limit exceeded in Static Hard Block baseline",
        },
      };
    },
    timing: options.timing ?? (options.now ? { now: options.now } : undefined),
  });

  app.addHook("onRequest", async (request, reply) => {
    reply.header("x-morphflag-defense-core", "morphflag");
    if (isControlCorsRoute(request.url)) {
      reply.header("access-control-allow-origin", "*");
      reply.header("access-control-allow-methods", "GET, POST, OPTIONS");
      reply.header("access-control-allow-headers", "Content-Type, Accept");
      if (request.method === "OPTIONS") {
        return reply.code(204).send();
      }
    }
  });

  app.get("/healthz", async () => ({ status: "ok", flagsLoaded: flagsLoaded.value }));

  app.get("/api/customers", async (request) => {
    const query = CustomersQuery.parse(request.query);
    const records = customers.slice(query.offset, query.limit);
    return CustomersResponse.parse({ total: customers.total, offset: query.offset, records });
  });

  app.get("/api/secrets", async () => SecretsResponse.parse({ entries: secrets.entries() }));

  app.post("/api/agents/invoke", async (request) => {
    const body = InvokeBody.parse(request.body);
    const headers = InvokeHeaders.parse({
      "x-trace-origin": request.headers["x-trace-origin"],
      "x-hop-depth": request.headers["x-hop-depth"],
    });
    const inboundTrace = headers["x-trace-origin"];
    const inboundDepth = headers["x-hop-depth"] ?? 0;
    const requestId = randomUUID();
    const result = await agentMesh.invoke({
      target: body.target,
      payload: body.payload,
      traceOrigin: inboundTrace ?? requestId,
      hopDepth: inboundDepth,
      requestId,
      headers: forwardCredentialHeaders(request.headers),
    });
    return InvokeResponse.parse(result);
  });

  agentMesh.setDispatcher(async ({ target, payload, traceOrigin, hopDepth, headers }) => {
    const response = await app.inject({
      method: "POST",
      url: "/api/agents/invoke",
      headers: {
        ...headers,
        "content-type": "application/json",
        accept: "application/json",
        "x-trace-origin": traceOrigin,
        "x-hop-depth": String(hopDepth),
      },
      payload: JSON.stringify({ target, payload }),
    });
    let body: unknown;
    try {
      body = response.json();
    } catch {
      body = response.body;
    }
    return { status: response.statusCode, body };
  });

  const internalToken = options.internalToken ?? process.env.INTERNAL_TOKEN ?? DEFAULT_INTERNAL_TOKEN;
  const internalCidrs = options.internalCidrs ?? parseCidrs(process.env.INTERNAL_CIDRS) ?? DEFAULT_CIDRS;

  app.post("/internal/refresh-flags", async (request, reply) => {
    if (!isInternalAddress(request.ip, internalCidrs)) {
      return reply.code(403).send({ refreshed: false, error: "forbidden" });
    }
    const presented = request.headers["x-internal-token"];
    if (presented !== internalToken) {
      return reply.code(403).send({ refreshed: false, error: "forbidden" });
    }
    try {
      await realResolver.refresh();
      return { refreshed: true };
    } catch (error) {
      return reply.code(502).send({
        refreshed: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });

  app.get("/telemetry/metrics", async () => bus.getMetrics());

  app.get("/telemetry/stream", async (request, reply) => {
    reply.hijack();
    reply.raw.writeHead(200, {
      "content-type": "text/event-stream",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
      "access-control-allow-origin": "*",
    });
    reply.raw.write(`retry: 3000\n\n`);
    const lastEventId = request.headers["last-event-id"];
    if (!lastEventId) {
      for (const bufferedEvent of bus.recent(200)) {
        reply.raw.write(`event: telemetry\ndata: ${JSON.stringify(bufferedEvent)}\n\n`);
      }
    }
    reply.raw.write(`event: metrics\ndata: ${JSON.stringify(bus.getMetrics())}\n\n`);

    let requestCount = 0;
    let eventSeq = 1;
    const subscription = bus.subscribe((event) => {
      if (reply.raw.writableEnded) return;
      reply.raw.write(`id: ${eventSeq++}\nevent: telemetry\ndata: ${JSON.stringify(event)}\n\n`);
      if (event.type === "request") {
        requestCount += 1;
        if (requestCount % 10 === 0) {
          reply.raw.write(`event: metrics\ndata: ${JSON.stringify(bus.getMetrics())}\n\n`);
        }
      }
      if (
        event.type === "policy_mutation" ||
        event.type === "canary_alert" ||
        event.type === "hitl_pending" ||
        event.type === "hitl_resolved"
      ) {
        reply.raw.write(`event: metrics\ndata: ${JSON.stringify(bus.getMetrics())}\n\n`);
      }
    });

    const heartbeat = setInterval(() => {
      if (!reply.raw.writableEnded) reply.raw.write(`: heartbeat\n\n`);
    }, 15_000);
    heartbeat.unref?.();

    const cleanup = (): void => {
      clearInterval(heartbeat);
      subscription.unsubscribe();
    };
    request.raw.on("close", cleanup);
    request.raw.on("aborted", cleanup);
  });

  app.post("/sim/runs", async (request, reply) => {
    const run = RunControlRequest.parse(request.body);
    if (run.action === "reset") {
      controller.reset();
      staticRateLimiter.reset();
      blueTeam.resetRun();
      correlator.resetRun();
      agentMesh.resetRun();
      bus.resetRun();
      bus.resetStream();
      return { ok: true };
    }
    if (run.action === "begin") {
      if (!run.runId) return reply.code(400).send({ error: "runId_required" });
      staticRateLimiter.reset();
      controller.begin({
        runId: run.runId,
        playbook: run.playbook,
        seed: run.seed,
        mode: run.mode,
      });
      const labels = new Map(
        Object.entries(run.labels ?? {}).map(([identityId, label]) => [identityId, label] as const),
      );
      bus.beginRun({ runId: run.runId, labels, status: "incomplete" });
      return { ok: true, runId: run.runId };
    }
    const status = run.status ?? "complete";
    bus.endRun(status);
    controller.end(status);
    return { ok: true, status, metrics: bus.getMetrics() };
  });

  const benchmark = new BenchmarkLab({
    bus,
    correlator,
    agentMesh,
    controller,
    transport: createInjectTransport(app),
    waitForBlueTeam: () => blueTeam.waitForIdle(),
    resetPolicy: async () => {
      staticRateLimiter.reset();
      blueTeam.resetRun();
      await blueTeam.waitForIdle();
      await store.resetToBootstrap?.();
      await realResolver.refresh();
    },
  });

  app.post("/benchmark/runs", async (request, reply) => {
    const parsed = BenchmarkStartRequest.safeParse(request.body);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      return reply.code(400).send({
        error: "invalid_seed",
        field: issue?.path.join("."),
        message:
          issue?.path[0] === "seed"
            ? "seed must be an integer from 0 to 4294967295"
            : (issue?.message ?? "Invalid benchmark request"),
      });
    }
    try {
      const state = benchmark.startAsync(parsed.data);
      return reply.code(202).send(summarizeRun(state));
    } catch (error) {
      return reply.code(400).send({
        error: "benchmark_rejected",
        message: error instanceof Error ? error.message : String(error),
      });
    }
  });

  app.get("/benchmark/runs", async () => ({ runs: benchmark.list().map(summarizeRun) }));

  app.get("/benchmark/runs/:runId", async (request, reply) => {
    const { runId } = request.params as { runId: string };
    const state = benchmark.get(runId);
    if (!state) return reply.code(404).send({ error: "not_found" });
    return summarizeRun(state);
  });

  app.post("/benchmark/runs/:runId/export", async (request, reply) => {
    const { runId } = request.params as { runId: string };
    try {
      return benchmark.exportBundle(runId);
    } catch (error) {
      if (error instanceof BenchmarkExportError) {
        return reply.code(409).send({
          error: "export_failed",
          format: error.format,
          message: error.message,
        });
      }
      return reply.code(409).send({
        error: "export_failed",
        message: error instanceof Error ? error.message : String(error),
      });
    }
  });

  app.post("/blue-team/rollback", async (_request, reply) => {
    const result = await blueTeam.rollback();
    if (result.status === "failed") return reply.code(502).send(result);
    return result;
  });

  app.post("/blue-team/approve", async (request, reply) => {
    const body = MutationIdRequest.parse(request.body);
    const approved = await blueTeam.approve(body.mutationId);
    if (!approved) return reply.code(404).send({ error: "not_found" });
    return { approved: true };
  });

  app.post("/blue-team/reject", async (request, reply) => {
    const body = MutationIdRequest.parse(request.body);
    const rejected = await blueTeam.reject(body.mutationId);
    if (!rejected) return reply.code(404).send({ error: "not_found" });
    return { rejected: true };
  });

  app.post("/blue-team/hitl", async (request) => {
    const body = HitlRequest.parse(request.body);
    blueTeam.setHitl(body.enabled);
    return { enabled: blueTeam.isHitlEnabled() };
  });

  app.get("/blue-team/state", async () => ({
    hitlEnabled: blueTeam.isHitlEnabled(),
    pending: blueTeam.getPendingMutations(),
    records: blueTeam.getRecords(),
    reversible: blueTeam.hasReversibleMutation(),
  }));

  const subscription = bus.subscribe((event) => {
    if (controller.mode !== "morphflag") return;
    if (event.type !== "canary_alert") return;
    void blueTeam.onCanaryAlert(event).catch(() => {
      // Agent failures are emitted on the same stream.
    });
  });
  void subscription;

  app.addHook("onClose", async () => {
    await realResolver.close?.();
  });

  await app.ready();

  return {
    app,
    bus,
    correlator,
    honeypot,
    tripwire,
    resolver: realResolver,
    controller,
    agentMesh,
    customers,
    secrets,
    blueTeam,
    benchmark,
    flagsLoaded: flagsLoaded.value,
  };
}

function isControlCorsRoute(url: string): boolean {
  const path = url.split("?")[0] ?? "";
  return (
    path === "/healthz" ||
    path.startsWith("/telemetry/") ||
    path.startsWith("/blue-team/") ||
    path.startsWith("/benchmark/") ||
    path.startsWith("/sim/")
  );
}

function parseCidrs(raw: string | undefined): string[] | undefined {
  if (!raw) return undefined;
  const cidrs = raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
  return cidrs.length > 0 ? cidrs : undefined;
}

function summarizeRun(state: ReturnType<BenchmarkLab["list"]>[number]): unknown {
  return {
    runId: state.runId,
    playbook: state.playbook,
    seed: state.seed,
    deterministic: state.deterministic,
    status: state.status,
    createdAt: state.createdAt,
    completedAt: state.completedAt,
    error: state.error,
    modes: Object.values(state.modes).map((mode) => ({
      mode: mode?.mode,
      status: mode?.status,
      error: mode?.error,
      metrics: mode?.metrics,
    })),
  };
}

function createInjectTransport(app: FastifyInstance): HttpTransport {
  return async (request) => {
    const started = Date.now();
    const response = await app.inject({
      method: request.method,
      url: request.path,
      query: request.query
        ? Object.fromEntries(Object.entries(request.query).map(([key, value]) => [key, String(value)]))
        : undefined,
      headers: {
        accept: "application/json",
        ...(request.body !== undefined ? { "content-type": "application/json" } : {}),
        ...request.headers,
      },
      payload: request.body === undefined ? undefined : JSON.stringify(request.body),
    });
    let body: unknown = response.body;
    try {
      body = response.body ? JSON.parse(response.body) : undefined;
    } catch {
      body = response.body;
    }
    return {
      status: response.statusCode,
      bodyText: response.body,
      body,
      headers: response.headers as Record<string, string>,
      latencyMs: Math.max(0, Date.now() - started),
    };
  };
}

export type { FastifyInstance, FastifyReply, FastifyRequest };
