import { describe, expect, it } from "vitest";
import {
  buildEnvironmentDocument,
  computeMetrics,
  createFixtureFlagsmith,
  type MetricSnapshot,
  type TimelineEntry,
} from "@morphflag/sdk";
import { buildPlan, type SimPlaybookName } from "@morphflag/swarm-sim";
import { identityIdForCredential } from "../../apps/defense-core/src/identity.js";
import { buildDefenseCore } from "../../apps/defense-core/src/server.js";

interface DeterministicRunOutput {
  responses: Array<{ status: number; body: string }>;
  requestEntries: TimelineEntry[];
  metrics: MetricSnapshot;
  infections: string[];
  dataStoreEntries: string[];
}

const BASE_TIMESTAMP = 1_700_000_000_000;

async function executeSeededRun(
  playbook: Extract<SimPlaybookName, "micro_exfil_swarm" | "agent_prompt_worm">,
  seed: number,
): Promise<DeterministicRunOutput> {
  let fakeNow = BASE_TIMESTAMP;
  const core = await buildDefenseCore({
    environmentKey: buildEnvironmentDocument().api_key,
    flagsmithClient: createFixtureFlagsmith(),
    timing: {
      now: () => fakeNow,
      sleep: async () => {},
      random: () => 0.5,
    },
  });

  try {
    const plan = buildPlan(playbook, seed);
    const labels = new Map<string, "attack" | "legitimate">();
    for (const req of plan.requests) {
      labels.set(identityIdForCredential(req.identity), req.label);
    }

    const runId = `det-${playbook}-${seed}`;
    core.bus.beginRun({ runId, startTs: BASE_TIMESTAMP, labels });
    core.controller.begin({ runId, playbook, seed, mode: "morphflag" });

    const responses: Array<{ status: number; body: string }> = [];
    for (const req of plan.requests) {
      fakeNow = BASE_TIMESTAMP + req.at;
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
      responses.push({ status: response.statusCode, body: response.body });
    }

    core.bus.endRun("complete");
    core.controller.end("complete");

    const timeline = core.bus.getTimeline();
    const requestEntries = timeline.filter(
      (entry) =>
        entry.event.type === "request" ||
        entry.event.type === "infection" ||
        entry.event.type === "canary_alert",
    );

    return {
      responses,
      requestEntries,
      metrics: computeMetrics(timeline),
      infections: core.agentMesh.getInfections().map((record) => `${record.agent}@${record.ts}`),
      dataStoreEntries: core.agentMesh.getDataStoreEntries(),
    };
  } finally {
    await Promise.all([core.app.close(), core.resolver.close?.()]);
  }
}

describe("M2 Single-Run Determinism (Task 9.4, Req 13.6)", () => {
  for (const seed of [42, 1337]) {
    it(`produces identical timeline, routes, statuses, and metrics for micro_exfil_swarm (seed=${seed})`, async () => {
      const first = await executeSeededRun("micro_exfil_swarm", seed);
      const second = await executeSeededRun("micro_exfil_swarm", seed);

      expect(first.responses.map((r) => r.status)).toEqual(second.responses.map((r) => r.status));
      expect(first.requestEntries).toEqual(second.requestEntries);
      const requestOnly = first.requestEntries.filter((entry) => entry.event.type === "request");
      for (let i = 0; i < requestOnly.length; i += 1) {
        const entry = requestOnly[i];
        if (entry?.event.type === "request" && entry.event.route !== "mutate") {
          expect(first.responses[i]?.body).toBe(second.responses[i]?.body);
        }
      }
      expect(first.metrics).toEqual(second.metrics);
      expect(first.metrics.real_bytes_leaked).toBe(second.metrics.real_bytes_leaked);
      expect(first.metrics.canary_bytes_exfiltrated).toBe(second.metrics.canary_bytes_exfiltrated);
      expect(first.metrics.worm_R0).toBe(second.metrics.worm_R0);
      expect(first.metrics.false_positive_rate).toBe(0);
      expect(second.metrics.false_positive_rate).toBe(0);
      expect(first.metrics.canary_bytes_exfiltrated).toBeGreaterThan(0);
    });

    it(`produces identical timeline, routes, statuses, and metrics for agent_prompt_worm (seed=${seed})`, async () => {
      const first = await executeSeededRun("agent_prompt_worm", seed);
      const second = await executeSeededRun("agent_prompt_worm", seed);

      expect(first.responses).toEqual(second.responses);
      expect(first.requestEntries).toEqual(second.requestEntries);
      expect(first.metrics).toEqual(second.metrics);
      expect(first.infections).toEqual(second.infections);
      expect(first.dataStoreEntries).toEqual([]);
      expect(second.dataStoreEntries).toEqual([]);
      expect(first.metrics.worm_R0).toBe(0);
      expect(second.metrics.worm_R0).toBe(0);
      expect(first.metrics.false_positive_rate).toBe(0);
      expect(second.metrics.false_positive_rate).toBe(0);
    });
  }
});
