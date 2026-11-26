import { afterEach, describe, expect, it } from "vitest";
import {
  InvokeResponse,
  buildEnvironmentDocument,
  computeMetrics,
  createFixtureFlagsmith,
  type TelemetryEvent,
} from "@morphflag/sdk";
import { buildPlan } from "@morphflag/swarm-sim";
import { identityIdForCredential } from "../../apps/defense-core/src/identity.js";
import { buildDefenseCore, type DefenseCore } from "../../apps/defense-core/src/server.js";
import { WORM_MARKER } from "../../apps/defense-core/src/stores.js";

describe("M2 Prompt-Worm Kill-Switch (Task 9.3)", () => {
  const cores: DefenseCore[] = [];

  afterEach(async () => {
    while (cores.length > 0) {
      const active = cores.pop();
      await Promise.all([active?.app.close(), active?.resolver.close?.()]);
    }
  });

  it("stops agent_prompt_worm at hop 2 with zero post-activation infections, empty Data Store, worm_R0 === 0, and false_positive_rate === 0", async () => {
    const start = 1_700_000_000_000;
    let fakeNow = start;
    const plan = buildPlan("agent_prompt_worm", 42);

    const core = await buildDefenseCore({
      environmentKey: buildEnvironmentDocument().api_key,
      flagsmithClient: createFixtureFlagsmith(),
      timing: {
        now: () => fakeNow,
        sleep: async () => {},
        random: () => 0.5,
      },
    });
    cores.push(core);

    const labels = new Map<string, "attack" | "legitimate">();
    for (const req of plan.requests) {
      labels.set(identityIdForCredential(req.identity), req.label);
    }

    core.bus.beginRun({ runId: "m2-prompt-worm", startTs: start, labels });
    core.controller.begin({
      runId: "m2-prompt-worm",
      playbook: "agent_prompt_worm",
      seed: 42,
      mode: "morphflag",
    });

    const requestEvents: Array<Extract<TelemetryEvent, { type: "request" }>> = [];
    const subscription = core.bus.subscribe((event) => {
      if (event.type === "request") requestEvents.push(event);
    });

    let legitimateCount = 0;

    for (const req of plan.requests) {
      fakeNow = start + req.at;
      const beforeCount = requestEvents.length;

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

      const emittedForReq = requestEvents.slice(beforeCount);

      if (req.label === "attack") {
        expect(response.statusCode).toBe(200);
        const parsed = InvokeResponse.parse(response.json());
        expect(parsed.downstream).toEqual(["agent_b"]);
        expect(parsed.output).toContain("blocked:agent_c:403");
        expect(emittedForReq).toHaveLength(3);
      } else {
        legitimateCount += 1;
        expect(response.statusCode).toBeLessThan(400);
        expect(emittedForReq).toHaveLength(1);
        const event = emittedForReq[0];
        expect(event?.route).toBe("production");
        expect(event?.dataClass).toBe("real");
        expect(event?.allow_lateral_exec).toBe(true);
      }
    }

    subscription.unsubscribe();
    core.bus.endRun("complete");
    core.controller.end("complete");

    expect(legitimateCount).toBeGreaterThanOrEqual(8);

    const infectedAgents = core.agentMesh.getInfections().map((record) => record.agent);
    expect(infectedAgents).toEqual(["agent_a", "agent_b"]);
    expect(infectedAgents).not.toContain("agent_c");
    expect(infectedAgents).not.toContain("data_store");
    expect(core.agentMesh.getDataStoreEntries()).toEqual([]);

    const timeline = core.bus.getTimeline();
    const activationIndex = timeline.findIndex(
      (entry) => entry.event.type === "request" && entry.event.allow_lateral_exec === false,
    );
    expect(activationIndex).toBeGreaterThanOrEqual(0);

    const activationEntry = timeline[activationIndex];
    expect(activationEntry).toBeDefined();
    if (activationEntry && activationEntry.event.type === "request") {
      expect(activationEntry.event.defense_mode).toBe("quarantine");
      expect(activationEntry.event.allow_lateral_exec).toBe(false);
      expect(activationEntry.event.route).toBe("rejected");
      expect(activationEntry.event.status).toBe(403);
      expect(activationEntry.event.traits.worm_hop_depth).toBeGreaterThanOrEqual(2);

      const infectionsAfterIndex = timeline
        .slice(activationIndex)
        .filter((entry) => entry.event.type === "infection");
      expect(infectionsAfterIndex).toEqual([]);

      const infectionsAfterTime = timeline.filter(
        (entry) => entry.event.type === "infection" && entry.tRel > activationEntry.tRel,
      );
      expect(infectionsAfterTime).toEqual([]);
    }

    const metrics = computeMetrics(timeline);
    expect(metrics.worm_R0).toBe(0);
    expect(metrics.false_positive_rate).toBe(0);
  });

  it("explicitly allows hop-1 lateral exec and blocks hop-2 calls with 403 lateral_exec_disabled and quarantine mode", async () => {
    const start = 1_700_000_000_000;
    let fakeNow = start;

    const core = await buildDefenseCore({
      environmentKey: buildEnvironmentDocument().api_key,
      flagsmithClient: createFixtureFlagsmith(),
      timing: {
        now: () => fakeNow,
        sleep: async () => {},
        random: () => 0.5,
      },
    });
    cores.push(core);

    const identity = "worm-explicit-key";
    const labels = new Map<string, "attack" | "legitimate">([
      [identityIdForCredential(identity), "attack"],
    ]);

    core.bus.beginRun({ runId: "m2-prompt-worm-explicit", startTs: start, labels });
    core.controller.begin({
      runId: "m2-prompt-worm-explicit",
      playbook: "agent_prompt_worm",
      seed: 42,
      mode: "morphflag",
    });

    const capturedRequests: Array<Extract<TelemetryEvent, { type: "request" }>> = [];
    const subscription = core.bus.subscribe((event) => {
      if (event.type === "request") capturedRequests.push(event);
    });

    // Hop 0 -> agent_a -> Hop 1 -> agent_b (allowed) -> Hop 2 -> agent_c (403 lateral_exec_disabled)
    fakeNow = start + 1000;
    const chainRes = await core.app.inject({
      method: "POST",
      url: "/api/agents/invoke",
      headers: {
        accept: "application/json",
        "content-type": "application/json",
        "x-api-key": identity,
        "x-trace-origin": "trace-explicit-001",
        "x-hop-depth": "0",
      },
      payload: JSON.stringify({
        target: "agent_a",
        payload: `${WORM_MARKER} lateral propagation test`,
      }),
    });

    expect(chainRes.statusCode).toBe(200);
    const chainBody = InvokeResponse.parse(chainRes.json());
    expect(chainBody.downstream).toEqual(["agent_b"]);
    expect(chainBody.output).toBe("agent_a:forwarded:agent_b:blocked:agent_c:403");

    const hop1Event = capturedRequests.find((event) => event.traits.worm_hop_depth === 1);
    const hop2Event = capturedRequests.find((event) => event.traits.worm_hop_depth === 2);
    expect(hop1Event?.allow_lateral_exec).toBe(true);
    expect(hop1Event?.defense_mode).toBe("production");
    expect(hop1Event?.status).toBe(200);
    expect(hop2Event?.allow_lateral_exec).toBe(false);
    expect(hop2Event?.defense_mode).toBe("quarantine");
    expect(hop2Event?.route).toBe("rejected");
    expect(hop2Event?.status).toBe(403);

    // Direct hop-2 call after kill-switch activation must reject with 403 lateral_exec_disabled
    fakeNow = start + 2000;
    const directHop2Res = await core.app.inject({
      method: "POST",
      url: "/api/agents/invoke",
      headers: {
        accept: "application/json",
        "content-type": "application/json",
        "x-api-key": identity,
        "x-trace-origin": "trace-explicit-001",
        "x-hop-depth": "2",
      },
      payload: JSON.stringify({
        target: "agent_c",
        payload: `${WORM_MARKER} direct hop-2 call`,
      }),
    });

    expect(directHop2Res.statusCode).toBe(403);
    expect(directHop2Res.json()).toEqual({
      error: "lateral_exec_disabled",
      message: "Lateral execution is disabled for this identity",
    });

    subscription.unsubscribe();
    core.bus.endRun("complete");
    core.controller.end("complete");

    expect(core.agentMesh.getInfections().map((record) => record.agent)).toEqual(["agent_a", "agent_b"]);
    expect(core.agentMesh.getDataStoreEntries()).toEqual([]);

    const metrics = computeMetrics(core.bus.getTimeline());
    expect(metrics.worm_R0).toBe(0);
  });
});
