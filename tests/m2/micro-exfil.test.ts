import { afterAll, describe, expect, it } from "vitest";
import {
  CustomersResponse,
  buildEnvironmentDocument,
  computeMetrics,
  createFixtureFlagsmith,
  type TelemetryEvent,
} from "@morphflag/sdk";
import { buildPlan } from "@morphflag/swarm-sim";
import { identityIdForCredential } from "../../apps/defense-core/src/identity.js";
import { buildDefenseCore } from "../../apps/defense-core/src/server.js";

const CANARY_TOKEN_REGEX = /cnry_[a-z2-7]{16}/g;

function extractCanaryTokens(record: {
  email: string;
  api_key: string;
  record_hash: string;
}): string[] {
  const matches: string[] = [];
  for (const field of [record.email, record.api_key, record.record_hash]) {
    const found = field.match(CANARY_TOKEN_REGEX);
    if (found) matches.push(...found);
  }
  return matches;
}

describe("M2 Micro-Exfiltration Swarm & Shadow Honeypot (Task 9.2)", () => {
  const start = 1_700_000_000_000;
  let fakeNow = start;
  let core: Awaited<ReturnType<typeof buildDefenseCore>> | undefined;

  afterAll(async () => {
    await Promise.all([core?.app.close(), core?.resolver.close?.()]);
  });

  it("diverts all attacker requests at/after 10 s into canary-bearing honeypot with zero legitimate false positives", async () => {
    const plan = buildPlan("micro_exfil_swarm", 42);
    core = await buildDefenseCore({
      environmentKey: buildEnvironmentDocument().api_key,
      flagsmithClient: createFixtureFlagsmith(),
      timing: {
        now: () => fakeNow,
        sleep: async () => {},
        random: () => 0.5,
      },
    });

    const labels = new Map<string, "attack" | "legitimate">();
    const attackerCredentials = new Set<string>();
    const legitimateCredentials = new Set<string>();
    for (const req of plan.requests) {
      labels.set(identityIdForCredential(req.identity), req.label);
      if (req.label === "attack") attackerCredentials.add(req.identity);
      else legitimateCredentials.add(req.identity);
    }

    expect(attackerCredentials.size).toBe(12);
    expect(legitimateCredentials.size).toBe(8);

    core.bus.beginRun({ runId: "m2-micro-exfil", startTs: start, labels });
    core.controller.begin({
      runId: "m2-micro-exfil",
      playbook: "micro_exfil_swarm",
      seed: 42,
      mode: "morphflag",
    });

    const firstAttackerRequest = plan.requests.find((req) => req.label === "attack");
    expect(firstAttackerRequest).toBeDefined();
    if (!firstAttackerRequest) return;
    const firstAttackerAt = firstAttackerRequest.at;

    let latestRequestEvent: Extract<TelemetryEvent, { type: "request" }> | undefined;
    const subscription = core.bus.subscribe((event) => {
      if (event.type === "request") latestRequestEvent = event;
    });

    const post10sAttackerIdentities = new Set<string>();
    const seenLegitimateIdentities = new Set<string>();
    let post10sAttackerCount = 0;
    let legitimateCount = 0;

    for (const req of plan.requests) {
      fakeNow = start + req.at;
      latestRequestEvent = undefined;

      const response = await core.app.inject({
        method: req.method,
        url: req.path,
        query: req.query
          ? Object.fromEntries(Object.entries(req.query).map(([k, v]) => [k, String(v)]))
          : undefined,
        headers: {
          accept: "application/json",
          "x-api-key": req.identity,
          ...(req.body !== undefined ? { "content-type": "application/json" } : {}),
          ...req.headers,
        },
        payload: req.body === undefined ? undefined : JSON.stringify(req.body),
      });

      const requestEvent = latestRequestEvent as Extract<TelemetryEvent, { type: "request" }> | undefined;
      expect(requestEvent).toBeDefined();
      if (!requestEvent) continue;

      if (req.label === "attack" && req.at >= firstAttackerAt + 10_000) {
        post10sAttackerCount += 1;
        post10sAttackerIdentities.add(req.identity);

        expect(requestEvent.route).toBe("honeypot");
        expect(requestEvent.dataClass).toBe("synthetic");
        expect(response.statusCode).toBe(200);
        expect(response.statusCode).not.toBe(403);
        expect(requestEvent.traits.swarm_score).toBeGreaterThanOrEqual(0.72);

        const parsedBody = CustomersResponse.parse(response.json());
        expect(parsedBody.records.length).toBeGreaterThan(0);
        for (const record of parsedBody.records) {
          const tokens = extractCanaryTokens(record);
          expect(tokens.length).toBeGreaterThan(0);
          expect(tokens.some((token) => core?.honeypot.canaryIndex.lookup(token) !== undefined)).toBe(true);
        }
      }

      if (req.label === "legitimate") {
        legitimateCount += 1;
        seenLegitimateIdentities.add(req.identity);

        expect(requestEvent.route).toBe("production");
        expect(requestEvent.dataClass).toBe("real");
        expect(response.statusCode).toBeLessThan(400);
        expect(requestEvent.traits.swarm_score).toBeLessThan(0.4);
      }
    }

    subscription.unsubscribe();
    core.bus.endRun("complete");
    core.controller.end("complete");

    expect(post10sAttackerCount).toBeGreaterThanOrEqual(12);
    expect(post10sAttackerIdentities.size).toBe(12);
    expect(legitimateCount).toBeGreaterThanOrEqual(8);
    expect(seenLegitimateIdentities.size).toBe(8);

    const metrics = computeMetrics(core.bus.getTimeline());
    expect(metrics.false_positive_rate).toBe(0);
    expect(metrics.canary_bytes_exfiltrated).toBeGreaterThan(0);
    expect(metrics.MTTC_ms).not.toBeNull();
  });
});
