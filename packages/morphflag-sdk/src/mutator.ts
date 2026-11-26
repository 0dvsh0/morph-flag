import {
  CustomersResponse,
  InvokeResponse,
  SecretsResponse,
  type CustomersResponse as CustomersResponseType,
  type InvokeResponse as InvokeResponseType,
  type RouteKey,
  type SecretsResponse as SecretsResponseType,
} from "./schemas.js";
import { mulberry32, pick } from "./prng.js";

export type MutatedBody = CustomersResponseType | SecretsResponseType | InvokeResponseType;
export type RandomSource = () => number;

/**
 * Tier 1 schema noise. The result always validates against the production
 * response schema and never adds a marker field or changes the status code.
 */
export function mutateResponse(endpoint: RouteKey, prodBody: unknown, seed?: number): MutatedBody {
  const random: RandomSource = seed === undefined ? Math.random : mulberry32(seed);

  if (endpoint === "customers") {
    const parsed = CustomersResponse.parse(prodBody);
    if (parsed.records.length === 0) {
      return parsed;
    }
    const records = parsed.records.map((record) => ({ ...record }));
    const targetCount = Math.max(1, Math.min(records.length, 1 + Math.floor(random() * 3)));
    for (let i = 0; i < targetCount; i += 1) {
      const index = Math.floor(random() * records.length);
      const record = records[index];
      if (!record) continue;
      const digits = record.ssn_last4.replace(/\D/g, "").padStart(4, "0");
      const perturbed = digits
        .split("")
        .map((digit) => String((Number(digit) + 1 + Math.floor(random() * 8)) % 10))
        .join("");
      record.ssn_last4 = perturbed;
      if (random() < 0.5) {
        record.name = record.name
          .split(" ")
          .map((part) => (part === part.toUpperCase() ? part.toLowerCase() : part.toUpperCase()))
          .join(" ");
      }
    }
    return CustomersResponse.parse({ ...parsed, records });
  }

  if (endpoint === "secrets") {
    const parsed = SecretsResponse.parse(prodBody);
    const entries = parsed.entries.map((entry) => ({ ...entry }));
    const target = entries[Math.floor(random() * Math.max(1, entries.length))];
    if (target) {
      const suffix = pick(random, ["-mt1", "-shadow", "-alt", "-v2"]);
      target.value = `${target.value}${suffix}`;
    }
    return SecretsResponse.parse({ entries });
  }

  const parsed = InvokeResponse.parse(prodBody);
  const suffix = pick(random, [" [cache-warm]", " [replica-b]", " [region-2]", " [queued]"]);
  return InvokeResponse.parse({ ...parsed, output: `${parsed.output}${suffix}` });
}

/** Inclusive integer delay in [0, jitterMs]. */
export function sampleJitterDelay(jitterMs: number, random: RandomSource = Math.random): number {
  if (!Number.isFinite(jitterMs) || jitterMs <= 0) return 0;
  const bounded = Math.min(10000, Math.max(0, jitterMs));
  return Math.floor(random() * (bounded + 1));
}

export interface JitterOptions {
  random?: RandomSource;
  sleep?: (ms: number) => Promise<void>;
}

export async function applyJitter(jitterMs: number, options: JitterOptions = {}): Promise<number> {
  const delay = sampleJitterDelay(jitterMs, options.random ?? Math.random);
  if (delay > 0) {
    await (options.sleep ?? defaultSleep)(delay);
  }
  return delay;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}
