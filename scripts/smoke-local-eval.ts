import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { Flagsmith } from "flagsmith-nodejs";
import {
  AllowLateralExec,
  DefenseMode,
  MtdPolicyConfig,
  type DefenseMode as DefenseModeType,
  type LiveTraits,
  type MtdPolicyConfig as MtdPolicyConfigType,
} from "@morphflag/sdk";

const DEFAULT_API_URL = "http://localhost:8000/api/v1/";
const DEFAULT_ENV_KEY_FILE = "/run/morphflag/env-key";
const INITIAL_FETCH_TIMEOUT_MS = 10_000;
const REQUIRED_FLAGS = [
  "defense_mode",
  "allow_lateral_exec",
  "mtd_policy_config",
  "canary_exfil_trap",
] as const;

const BASELINE_TRAITS: LiveTraits = {
  swarm_score: 0.0,
  cluster_sync_index: 0.0,
  exfil_slice_entropy: 0.0,
  worm_hop_depth: 0,
  canary_triggered: false,
};

interface ExpectedValues {
  defense_mode?: DefenseModeType;
  allow_lateral_exec?: boolean;
  mtd_policy_config_fields?: Partial<MtdPolicyConfigType>;
  mtd_policy_config_exact?: MtdPolicyConfigType;
}

interface SmokeTestCase {
  id: number;
  name: string;
  requirement: string;
  traitOverrides: Partial<LiveTraits>;
  expected: ExpectedValues;
}

const SMOKE_TEST_CASES: readonly SmokeTestCase[] = [
  {
    id: 1,
    name: "High_Confidence_Swarm (0.80)",
    requirement: "Req 3.3",
    traitOverrides: { swarm_score: 0.8 },
    expected: { defense_mode: "honeypot", allow_lateral_exec: true },
  },
  {
    id: 2,
    name: "High_Confidence_Swarm boundary (0.72)",
    requirement: "Req 3.3",
    traitOverrides: { swarm_score: 0.72 },
    expected: { defense_mode: "honeypot", allow_lateral_exec: true },
  },
  {
    id: 3,
    name: "Suspect_Moving_Target (0.50)",
    requirement: "Req 3.4",
    traitOverrides: { swarm_score: 0.5 },
    expected: {
      defense_mode: "mutate",
      mtd_policy_config_fields: { jitter_ms: 120, schema_noise: true },
    },
  },
  {
    id: 4,
    name: "Suspect_Moving_Target boundary (0.40)",
    requirement: "Req 3.4",
    traitOverrides: { swarm_score: 0.4 },
    expected: {
      defense_mode: "mutate",
      mtd_policy_config_fields: { jitter_ms: 120, schema_noise: true },
    },
  },
  {
    id: 5,
    name: "Confirmed_Swarm_Canary_Hit",
    requirement: "Req 3.5",
    traitOverrides: { canary_triggered: true },
    expected: {
      defense_mode: "honeypot",
      mtd_policy_config_exact: {
        jitter_ms: 180,
        schema_noise: true,
        canary_seed: "trap_alpha",
        log_payloads: true,
      },
    },
  },
  {
    id: 6,
    name: "Worm_Propagation_Detected (depth 2)",
    requirement: "Req 3.6",
    traitOverrides: { worm_hop_depth: 2 },
    expected: { allow_lateral_exec: false, defense_mode: "quarantine" },
  },
  {
    id: 7,
    name: "Below Worm threshold (depth 1)",
    requirement: "Req 3.6",
    traitOverrides: { worm_hop_depth: 1 },
    expected: { allow_lateral_exec: true, defense_mode: "production" },
  },
  {
    id: 8,
    name: "Legitimate baseline (0.10)",
    requirement: "Req 3.7",
    traitOverrides: { swarm_score: 0.1 },
    expected: {
      defense_mode: "production",
      allow_lateral_exec: true,
      mtd_policy_config_exact: {
        jitter_ms: 0,
        schema_noise: false,
        canary_seed: "v1",
        log_payloads: false,
      },
    },
  },
  {
    id: 9,
    name: "Below Suspect boundary (0.39)",
    requirement: "Req 3.7",
    traitOverrides: { swarm_score: 0.39 },
    expected: {
      defense_mode: "production",
      allow_lateral_exec: true,
      mtd_policy_config_exact: {
        jitter_ms: 0,
        schema_noise: false,
        canary_seed: "v1",
        log_payloads: false,
      },
    },
  },
  {
    id: 10,
    name: "Segment priority precedence (canary + worm + high swarm)",
    requirement: "Req 3.8",
    traitOverrides: { canary_triggered: true, worm_hop_depth: 2, swarm_score: 0.8 },
    expected: { defense_mode: "honeypot", allow_lateral_exec: false },
  },
];

function formatError(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const parts = [error.message];
  let current: unknown = error.cause;
  while (current !== undefined) {
    if (current instanceof Error) {
      parts.push(`caused by: ${current.message}`);
      current = current.cause;
    } else {
      parts.push(`caused by: ${String(current)}`);
      break;
    }
  }
  return parts.join(" | ");
}

function resolveEnvironmentKey(): string {
  const direct = process.env.FLAGSMITH_ENV_KEY?.trim();
  let key: string | undefined;
  let source: string;

  if (direct && direct.length > 0) {
    key = direct;
    source = "FLAGSMITH_ENV_KEY";
  } else {
    const keyFile = process.env.FLAGSMITH_ENV_KEY_FILE?.trim() || DEFAULT_ENV_KEY_FILE;
    source = `FLAGSMITH_ENV_KEY_FILE (${keyFile})`;
    if (!existsSync(keyFile)) {
      throw new Error(
        `Missing Flagsmith server-side Environment Key: FLAGSMITH_ENV_KEY is unset and key file does not exist at ${keyFile}`,
      );
    }
    try {
      key = readFileSync(keyFile, "utf8").trim();
    } catch (error) {
      throw new Error(`Failed to read Flagsmith Environment Key from ${keyFile}: ${formatError(error)}`);
    }
    if (!key) {
      throw new Error(`Missing Flagsmith server-side Environment Key: ${keyFile} is empty`);
    }
  }

  if (!key.startsWith("ser.")) {
    throw new Error(
      `Invalid Flagsmith Environment Key from ${source}: Local Evaluation requires a server-side key with the "ser." prefix`,
    );
  }

  return key;
}

function resolveApiUrl(): string {
  const raw = process.env.FLAGSMITH_API_URL?.trim() || DEFAULT_API_URL;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch (error) {
    throw new Error(`Invalid FLAGSMITH_API_URL "${raw}": ${formatError(error)}`);
  }
  const href = parsed.toString();
  return href.endsWith("/") ? href : `${href}/`;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  return new Promise<T>((resolvePromise, rejectPromise) => {
    const timer = setTimeout(() => rejectPromise(new Error(message)), timeoutMs);
    timer.unref?.();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolvePromise(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        rejectPromise(error);
      },
    );
  });
}

function parseJsonObject(raw: unknown): { ok: true; value: unknown } | { ok: false; error: string } {
  if (typeof raw === "string") {
    try {
      return { ok: true, value: JSON.parse(raw) as unknown };
    } catch (error) {
      return { ok: false, error: `Invalid JSON in mtd_policy_config: ${formatError(error)}` };
    }
  }
  return { ok: true, value: raw };
}

function evaluateCaseAssertions(
  expected: ExpectedValues,
  defenseModeRaw: unknown,
  allowLateralRaw: unknown,
  mtdPolicyRaw: unknown,
): {
  passed: boolean;
  reasons: string[];
  resolvedSummary: Record<string, unknown>;
} {
  const reasons: string[] = [];

  const parsedDefenseMode = DefenseMode.safeParse(defenseModeRaw);
  if (!parsedDefenseMode.success) {
    reasons.push(
      `defense_mode failed Zod validation (${JSON.stringify(defenseModeRaw)}): ${parsedDefenseMode.error.issues.map((i) => i.message).join("; ")}`,
    );
  }

  const parsedAllowLateral = AllowLateralExec.safeParse(allowLateralRaw);
  if (!parsedAllowLateral.success) {
    reasons.push(
      `allow_lateral_exec failed Zod validation (${JSON.stringify(allowLateralRaw)}): ${parsedAllowLateral.error.issues.map((i) => i.message).join("; ")}`,
    );
  }

  const parsedJson = parseJsonObject(mtdPolicyRaw);
  let parsedMtd: ReturnType<typeof MtdPolicyConfig.safeParse> | undefined;
  if (!parsedJson.ok) {
    reasons.push(parsedJson.error);
  } else {
    parsedMtd = MtdPolicyConfig.safeParse(parsedJson.value);
    if (!parsedMtd.success) {
      reasons.push(
        `mtd_policy_config failed Zod validation (${JSON.stringify(parsedJson.value)}): ${parsedMtd.error.issues.map((i) => i.message).join("; ")}`,
      );
    }
  }

  if (expected.defense_mode !== undefined && parsedDefenseMode.success) {
    if (parsedDefenseMode.data !== expected.defense_mode) {
      reasons.push(
        `defense_mode expected ${JSON.stringify(expected.defense_mode)}, got ${JSON.stringify(parsedDefenseMode.data)}`,
      );
    }
  }

  if (expected.allow_lateral_exec !== undefined && parsedAllowLateral.success) {
    if (parsedAllowLateral.data !== expected.allow_lateral_exec) {
      reasons.push(
        `allow_lateral_exec expected ${JSON.stringify(expected.allow_lateral_exec)}, got ${JSON.stringify(parsedAllowLateral.data)}`,
      );
    }
  }

  if (expected.mtd_policy_config_fields && parsedMtd?.success) {
    for (const [field, expectedFieldVal] of Object.entries(expected.mtd_policy_config_fields)) {
      const actualVal = parsedMtd.data[field as keyof MtdPolicyConfigType];
      if (actualVal !== expectedFieldVal) {
        reasons.push(
          `mtd_policy_config.${field} expected ${JSON.stringify(expectedFieldVal)}, got ${JSON.stringify(actualVal)}`,
        );
      }
    }
  }

  if (expected.mtd_policy_config_exact && parsedMtd?.success && parsedJson.ok) {
    if (!isDeepStrictEqual(parsedJson.value, expected.mtd_policy_config_exact)) {
      reasons.push(
        `mtd_policy_config expected ${JSON.stringify(expected.mtd_policy_config_exact)}, got ${JSON.stringify(parsedJson.value)}`,
      );
    }
    if (!isDeepStrictEqual(parsedMtd.data, expected.mtd_policy_config_exact)) {
      reasons.push(
        `validated mtd_policy_config expected ${JSON.stringify(expected.mtd_policy_config_exact)}, got ${JSON.stringify(parsedMtd.data)}`,
      );
    }
  }

  const resolvedSummary: Record<string, unknown> = {
    defense_mode: parsedDefenseMode.success ? parsedDefenseMode.data : defenseModeRaw,
    allow_lateral_exec: parsedAllowLateral.success ? parsedAllowLateral.data : allowLateralRaw,
    mtd_policy_config: parsedMtd?.success ? parsedMtd.data : parsedJson.ok ? parsedJson.value : mtdPolicyRaw,
  };

  return { passed: reasons.length === 0, reasons, resolvedSummary };
}

export async function runSmokeTest(): Promise<number> {
  let environmentKey: string;
  let apiUrl: string;

  try {
    environmentKey = resolveEnvironmentKey();
    apiUrl = resolveApiUrl();
  } catch (error) {
    console.error(`[smoke-local-eval] ABORT: ${formatError(error)}`);
    return 1;
  }

  const client = new Flagsmith({
    environmentKey,
    apiUrl,
    enableLocalEvaluation: true,
    environmentRefreshIntervalSeconds: 2,
    requestTimeoutSeconds: 10,
    retries: 0,
    enableAnalytics: false,
  });

  try {
    let envFlags;
    try {
      envFlags = await withTimeout(
        client.getEnvironmentFlags(),
        INITIAL_FETCH_TIMEOUT_MS,
        `Initial Environment Document fetch timed out after ${INITIAL_FETCH_TIMEOUT_MS}ms (${apiUrl})`,
      );
    } catch (error) {
      console.error(`[smoke-local-eval] ABORT: Failed to fetch initial Environment Document: ${formatError(error)}`);
      return 1;
    }

    const presentFlags = new Set(envFlags.allFlags().map((flag) => flag.featureName));
    if (presentFlags.size === 0) {
      console.error(
        `[smoke-local-eval] ABORT: Initial Environment Document returned zero flags from ${apiUrl}; run scripts/bootstrap-flagsmith.ts first.`,
      );
      return 1;
    }

    const missingFlags = REQUIRED_FLAGS.filter((name) => !presentFlags.has(name));
    if (missingFlags.length > 0) {
      console.error(
        `[smoke-local-eval] ABORT: Initial Environment Document missing required flag(s): ${missingFlags.join(", ")}. Run scripts/bootstrap-flagsmith.ts first.`,
      );
      return 1;
    }

    const runId = randomUUID().slice(0, 8);
    let passedCount = 0;

    for (const testCase of SMOKE_TEST_CASES) {
      const identityId = `smoke-${runId}-${testCase.id}`;
      const liveTraits: LiveTraits = { ...BASELINE_TRAITS, ...testCase.traitOverrides };

      let identityFlags;
      try {
        identityFlags = await client.getIdentityFlags(identityId, liveTraits);
      } catch (error) {
        console.log(`[FAIL] Case ${testCase.id}: ${testCase.name} (${testCase.requirement}) | identity=${identityId}`);
        console.log(`  traits:   ${JSON.stringify(liveTraits)}`);
        console.log(`  expected: ${JSON.stringify(testCase.expected)}`);
        console.log(`  resolved: <error: ${formatError(error)}>`);
        continue;
      }

      const defenseModeRaw = identityFlags.getFeatureValue("defense_mode");
      const allowLateralRaw = identityFlags.getFeatureValue("allow_lateral_exec");
      const mtdPolicyRaw = identityFlags.getFeatureValue("mtd_policy_config");

      const result = evaluateCaseAssertions(
        testCase.expected,
        defenseModeRaw,
        allowLateralRaw,
        mtdPolicyRaw,
      );

      if (result.passed) {
        passedCount += 1;
      }

      console.log(
        `[${result.passed ? "PASS" : "FAIL"}] Case ${testCase.id}: ${testCase.name} (${testCase.requirement}) | identity=${identityId}`,
      );
      console.log(`  traits:   ${JSON.stringify(liveTraits)}`);
      console.log(`  expected: ${JSON.stringify(testCase.expected)}`);
      console.log(`  resolved: ${JSON.stringify(result.resolvedSummary)}`);
      if (!result.passed) {
        console.log(`  reasons:  ${result.reasons.join(" | ")}`);
      }
    }

    console.log(`\n[smoke-local-eval] Summary: ${passedCount}/${SMOKE_TEST_CASES.length} cases passed.`);
    return passedCount === SMOKE_TEST_CASES.length ? 0 : 1;
  } finally {
    await client.close?.();
  }
}

function isEntrypoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return fileURLToPath(import.meta.url).toLowerCase() === resolve(entry).toLowerCase();
}

if (isEntrypoint()) {
  void runSmokeTest().then((code) => {
    process.exit(code);
  });
}
