import { writeFileSync } from "node:fs";
import { buildPlan, LEGITIMATE_KEY_COUNT } from "./playbooks.js";
import { generateSeed, resolveSeed, SeedValidationError } from "./prng.js";
import { LlmRunner, ScriptedRunner } from "./runner.js";
import { EventTimeline } from "./timeline.js";
import { createFetchTransport } from "./transport.js";
import type { SimPlaybookName } from "./types.js";

interface CliOptions {
  playbook: SimPlaybookName;
  seed: number;
  target: string;
  output?: string;
  llmEndpoint?: string;
  llmModel?: string;
}

function parseArgs(argv: readonly string[]): CliOptions {
  const values = new Map<string, string>();
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg?.startsWith("--")) continue;
    const [name, inline] = arg.slice(2).split("=", 2);
    if (!name) continue;
    if (inline !== undefined) values.set(name, inline);
    else {
      const next = argv[index + 1];
      if (next && !next.startsWith("--")) {
        values.set(name, next);
        index += 1;
      }
    }
  }

  const playbook = (values.get("playbook") ?? "micro_exfil_swarm") as SimPlaybookName;
  if (
    playbook !== "micro_exfil_swarm" &&
    playbook !== "adaptive_recon_swarm" &&
    playbook !== "agent_prompt_worm"
  ) {
    throw new Error(`Unknown playbook: ${playbook}`);
  }
  let seed = generateSeed();
  const rawSeed = values.get("seed");
  if (rawSeed !== undefined) seed = resolveSeed(rawSeed);
  return {
    playbook,
    seed,
    target: values.get("target") ?? process.env.DEFENSE_CORE_URL ?? "http://localhost:8080",
    output: values.get("output"),
    llmEndpoint: values.get("llm-endpoint"),
    llmModel: values.get("llm-model"),
  };
}

async function main(): Promise<void> {
  let options: CliOptions;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    if (error instanceof SeedValidationError) {
      console.error(error.message);
    } else {
      console.error(error instanceof Error ? error.message : String(error));
    }
    process.exit(2);
  }

  const plan = buildPlan(options.playbook, options.seed);
  const timeline = new EventTimeline(options.playbook, options.seed);
  const transport = createFetchTransport(options.target);
  const runner = options.llmEndpoint
    ? new LlmRunner({
        endpoint: options.llmEndpoint,
        model: options.llmModel,
        apiKey: process.env.LLM_API_KEY,
      })
    : new ScriptedRunner();

  console.log(
    `[morphflag] playbook=${options.playbook} seed=${options.seed} target=${options.target} runner=${
      options.llmEndpoint ? "llm (non-deterministic)" : "scripted"
    }`,
  );
  console.log(
    `[morphflag] planned requests=${plan.requests.length} legitimate identities=${LEGITIMATE_KEY_COUNT}`,
  );

  const result = await runner.run(plan, transport, timeline);
  if (options.output) {
    writeFileSync(options.output, JSON.stringify({ ...timeline.toJSON(), result }, null, 2), "utf8");
    console.log(`[morphflag] timeline written to ${options.output}`);
  }

  if (result.status !== "complete") {
    console.error(`[morphflag] run ${result.status}: ${result.error ?? "unknown cause"}`);
    process.exitCode = 1;
    return;
  }
  console.log(`[morphflag] run complete in ${result.finishedAt - result.startedAt} ms`);
  console.log(
    `[morphflag] requests recorded=${result.timeline.filter((entry) => entry.type === "request").length}`,
  );
}

void main();
