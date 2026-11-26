import { randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import Fastify, { type FastifyRequest } from "fastify";
import { afterAll, describe, expect, it } from "vitest";
import {
  CustomersQuery,
  CustomersResponse,
  InvokeBody,
  InvokeHeaders,
  InvokeResponse,
  SecretsResponse,
  buildEnvironmentDocument,
  createFixtureFlagsmith,
  nearestRank,
  type RouteKey,
  type TelemetryEvent,
} from "@morphflag/sdk";
import { forwardCredentialHeaders, resolveIdentity } from "../../apps/defense-core/src/identity.js";
import { routeSchemas } from "../../apps/defense-core/src/routes.js";
import { buildDefenseCore } from "../../apps/defense-core/src/server.js";
import { AgentMesh, CustomerStore, SecretStore } from "../../apps/defense-core/src/stores.js";

function routeKeyFor(url: string): RouteKey | undefined {
  const path = url.split("?")[0] ?? "";
  if (/^\/api\/customers\/?$/.test(path)) return "customers";
  if (/^\/api\/secrets\/?$/.test(path)) return "secrets";
  if (/^\/api\/agents\/invoke\/?$/.test(path)) return "invoke";
  return undefined;
}

function validateBareRequest(routeKey: RouteKey, request: FastifyRequest): {
  ok: true;
} | {
  ok: false;
  field?: string;
  message: string;
} {
  const input =
    routeKey === "invoke"
      ? {
          body: request.body,
          headers: {
            "x-trace-origin": request.headers["x-trace-origin"],
            "x-hop-depth": request.headers["x-hop-depth"],
          },
        }
      : request.query;
  const parsed = routeSchemas[routeKey].request.safeParse(input);
  if (parsed.success) return { ok: true };
  const issue = parsed.error.issues[0];
  const field = issue?.path.join(".").replace(/^body\./, "");
  return {
    ok: false,
    field: field || undefined,
    message: issue?.message ?? "Invalid request",
  };
}

async function buildBareApp(now: () => number) {
  const app = Fastify({ logger: false, bodyLimit: 1024 * 1024 });
  const customers = new CustomerStore();
  const secrets = new SecretStore();
  const agentMesh = new AgentMesh({ now });

  app.addHook("onRequest", async (request, reply) => {
    const routeKey = routeKeyFor(request.url);
    if (!routeKey) return;
    const identityId = resolveIdentity(request.headers)?.identityId;
    if (!identityId) {
      await reply.code(401).send({
        error: "missing_identity",
        message: "A Non-Human Identity credential is required",
      });
    }
  });

  app.addHook("preHandler", async (request, reply) => {
    const routeKey = routeKeyFor(request.url);
    if (!routeKey) return;
    const validation = validateBareRequest(routeKey, request);
    if (!validation.ok) {
      await reply.code(400).send({
        error: "validation_error",
        field: validation.field,
        message: validation.message,
      });
    }
  });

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

  await app.ready();
  return app;
}

interface RequestSpec {
  method: "GET" | "POST";
  url: string;
  query?: Record<string, string>;
  payload?: string;
  headers: Record<string, string>;
}

const DISTINCT_INVOKE_PAYLOADS = [
  "inventory cache heartbeat",
  "billing ledger reconciliation",
  "warehouse manifest verification",
  "regional uptime telemetry",
  "catalog search index refresh",
  "session quota audit",
  "notification queue depth probe",
  "pricing snapshot synchronization",
  "invoice tax rounding check",
  "support ticket archive sweep",
  "gateway certificate expiry scan",
  "preview token cleanup worker",
  "merchant payout batch summary",
  "fraud rulebook digest check",
  "shipment tracking webhook ping",
  "compliance retention dry run",
] as const;

function buildRequestSpec(index: number, identity: string): RequestSpec {
  const kind = index % 3;
  if (kind === 0) {
    const offset = String((index * 25) % 1900);
    return {
      method: "GET",
      url: "/api/customers",
      query: { offset, limit: "25" },
      headers: {
        accept: "application/json",
        "x-api-key": identity,
      },
    };
  }
  if (kind === 1) {
    return {
      method: "GET",
      url: "/api/secrets",
      headers: {
        accept: "application/json",
        "x-api-key": identity,
      },
    };
  }
  const invokeSeq = Math.floor(index / 3);
  const phrase = DISTINCT_INVOKE_PAYLOADS[invokeSeq % DISTINCT_INVOKE_PAYLOADS.length] ?? "inventory cache heartbeat";
  const roundTag = Math.floor(invokeSeq / DISTINCT_INVOKE_PAYLOADS.length).toString(36);
  return {
    method: "POST",
    url: "/api/agents/invoke",
    headers: {
      accept: "application/json",
      "content-type": "application/json",
      "x-api-key": identity,
    },
    payload: JSON.stringify({
      target: "agent_a",
      payload: `${phrase} #${roundTag}`,
    }),
  };
}

describe("M2 Legitimate Traffic & Middleware Overhead (Task 9.1)", () => {
  const start = 1_700_000_000_000;
  let fakeNow = start;
  let core: Awaited<ReturnType<typeof buildDefenseCore>> | undefined;
  let bareApp: Awaited<ReturnType<typeof buildBareApp>> | undefined;

  afterAll(async () => {
    await Promise.all([
      core?.app.close(),
      core?.resolver.close?.(),
      bareApp?.close(),
    ]);
  });

  it("matches bare handler byte-for-byte in production mode and keeps p95 overhead under 2 ms", async () => {
    core = await buildDefenseCore({
      environmentKey: buildEnvironmentDocument().api_key,
      flagsmithClient: createFixtureFlagsmith(),
      timing: {
        now: () => fakeNow,
        sleep: async () => {},
        random: () => 0.5,
      },
    });
    bareApp = await buildBareApp(() => fakeNow);

    const requestEvents: Array<Extract<TelemetryEvent, { type: "request" }>> = [];
    const subscription = core.bus.subscribe((event) => {
      if (event.type === "request") requestEvents.push(event);
    });

    const identity = "legit-overhead-key-01";
    const warmupCount = 100;
    const measuredCount = 1000;

    for (let i = 0; i < warmupCount; i += 1) {
      fakeNow += 2100;
      const spec = buildRequestSpec(i, identity);
      const bareRes = await bareApp.inject(spec);
      const coreRes = await core.app.inject(spec);
      expect(coreRes.statusCode).toBe(bareRes.statusCode);
      expect(coreRes.body).toBe(bareRes.body);
    }

    requestEvents.length = 0;
    const bareDurations: number[] = [];
    const coreDurations: number[] = [];
    const pairedOverheads: number[] = [];

    for (let i = 0; i < measuredCount; i += 1) {
      fakeNow += 2100;
      const spec = buildRequestSpec(warmupCount + i, identity);

      let bareMs: number;
      let coreMs: number;
      let bareRes: Awaited<ReturnType<typeof bareApp.inject>>;
      let coreRes: Awaited<ReturnType<typeof core.app.inject>>;

      if (i % 2 === 0) {
        const bareStart = performance.now();
        bareRes = await bareApp.inject(spec);
        bareMs = performance.now() - bareStart;

        const coreStart = performance.now();
        coreRes = await core.app.inject(spec);
        coreMs = performance.now() - coreStart;
      } else {
        const coreStart = performance.now();
        coreRes = await core.app.inject(spec);
        coreMs = performance.now() - coreStart;

        const bareStart = performance.now();
        bareRes = await bareApp.inject(spec);
        bareMs = performance.now() - bareStart;
      }

      expect(coreRes.statusCode).toBe(bareRes.statusCode);
      expect(coreRes.body).toBe(bareRes.body);

      bareDurations.push(bareMs);
      coreDurations.push(coreMs);
      pairedOverheads.push(coreMs - bareMs);
    }

    subscription.unsubscribe();

    expect(requestEvents).toHaveLength(measuredCount);
    for (const event of requestEvents) {
      expect(event.traits.swarm_score).toBe(0);
      expect(event.traits.swarm_score).toBeLessThan(0.4);
      expect(event.defense_mode).toBe("production");
      expect(event.route).toBe("production");
      expect(event.dataClass).toBe("real");
    }

    const sortedPaired = [...pairedOverheads].sort((a, b) => a - b);
    const sortedBare = [...bareDurations].sort((a, b) => a - b);
    const sortedCore = [...coreDurations].sort((a, b) => a - b);

    const pairedP50 = nearestRank(sortedPaired, 50);
    const pairedP95 = nearestRank(sortedPaired, 95);
    const diffP50 = nearestRank(sortedCore, 50) - nearestRank(sortedBare, 50);
    const diffP95 = nearestRank(sortedCore, 95) - nearestRank(sortedBare, 95);

    console.info(
      `[M2 overhead] paired p50=${pairedP50.toFixed(3)}ms p95=${pairedP95.toFixed(3)}ms | distribution p50Diff=${diffP50.toFixed(3)}ms p95Diff=${diffP95.toFixed(3)}ms`,
    );

    expect(pairedP95).toBeLessThan(2);
    expect(diffP95).toBeLessThan(2);
  });
});
