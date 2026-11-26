import { createHmac } from "node:crypto";
import {
  CustomersQuery,
  CustomersResponse,
  InvokeBody,
  InvokeResponse,
  SecretsResponse,
  type CustomersResponse as CustomersResponseType,
  type InvokeResponse as InvokeResponseType,
  type RouteKey,
  type SecretsResponse as SecretsResponseType,
  type ApiError,
} from "./schemas.js";
import { CanaryIndex, type CanaryAttribution } from "./canary-index.js";
import { canonicalJson, fnv1a32, mulberry32, pick, randomInt } from "./prng.js";

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

function base32(bytes: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function deriveCanaryToken(
  serverSecret: string,
  seedKey: string,
  canarySeed: string,
  recordIndex: number,
  field: string,
): string {
  const digest = createHmac("sha256", serverSecret)
    .update(`${seedKey}|${canarySeed}|${recordIndex}|${field}`)
    .digest();
  return `cnry_${base32(digest).slice(0, 16)}`;
}

export interface HoneypotInput {
  endpoint: RouteKey;
  query: unknown;
  body: unknown;
  /** swarm_cluster_id, or the NHI id when unclustered. */
  seedKey: string;
  canarySeed: string;
  clusterId?: string;
  identityId?: string;
}

export interface HoneypotResponse {
  status: number;
  headers: Record<string, string>;
  body: CustomersResponseType | SecretsResponseType | InvokeResponseType | ApiError;
  canaryTokens: string[];
}

export class HoneypotValidationError extends Error {
  readonly status = 400;
  readonly field?: string;

  constructor(message: string, field?: string) {
    super(message);
    this.name = "HoneypotValidationError";
    this.field = field;
  }
}

export interface LatencyModelOptions {
  defaults?: Partial<Record<RouteKey, number>>;
  maxSamples?: number;
}

/**
 * Latency model sampled from observed production handling times. The
 * honeypot draws from the same distribution so diversion is not obvious.
 */
export class LatencyModel {
  private readonly samples = new Map<RouteKey, number[]>();
  private readonly defaults: Record<RouteKey, number>;
  private readonly maxSamples: number;

  constructor(options: LatencyModelOptions = {}) {
    this.defaults = {
      customers: options.defaults?.customers ?? 4,
      secrets: options.defaults?.secrets ?? 3,
      invoke: options.defaults?.invoke ?? 7,
    };
    this.maxSamples = options.maxSamples ?? 200;
  }

  record(endpoint: RouteKey, durationMs: number): void {
    if (!Number.isFinite(durationMs) || durationMs < 0) return;
    const bucket = this.samples.get(endpoint) ?? [];
    bucket.push(durationMs);
    if (bucket.length > this.maxSamples) bucket.shift();
    this.samples.set(endpoint, bucket);
  }

  median(endpoint: RouteKey): number {
    const bucket = this.samples.get(endpoint);
    if (!bucket || bucket.length === 0) return this.defaults[endpoint];
    const sorted = [...bucket].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    if (sorted.length % 2 === 1) return sorted[mid] ?? this.defaults[endpoint];
    return ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
  }

  sample(endpoint: RouteKey, random: () => number = Math.random): number {
    const median = this.median(endpoint);
    return Math.max(0, median * (0.85 + random() * 0.3));
  }
}

export interface HoneypotEngineOptions {
  canaryIndex?: CanaryIndex;
  serverSecret?: string;
  latencyModel?: LatencyModel;
}

/**
 * Deterministic, schema-faithful Shadow Honeypot. It never reads production
 * stores: every record is derived from the cluster seed and record index.
 */
export class HoneypotEngine {
  readonly canaryIndex: CanaryIndex;
  readonly latencyModel: LatencyModel;
  private readonly serverSecret: string;

  constructor(options: HoneypotEngineOptions = {}) {
    this.canaryIndex = options.canaryIndex ?? new CanaryIndex();
    this.latencyModel = options.latencyModel ?? new LatencyModel();
    this.serverSecret = options.serverSecret ?? process.env.MORPHFLAG_CANARY_SECRET ?? "morphflag-dev-canary-secret";
  }

  generate(input: HoneypotInput): HoneypotResponse {
    const attribution: CanaryAttribution = {
      seedKey: input.seedKey,
      clusterId: input.clusterId,
      identityId: input.identityId,
    };

    if (input.endpoint === "customers") {
      return this.generateCustomers(input, attribution);
    }
    if (input.endpoint === "secrets") {
      return this.generateSecrets(input, attribution);
    }
    return this.generateInvoke(input, attribution);
  }

  private generateCustomers(input: HoneypotInput, attribution: CanaryAttribution): HoneypotResponse {
    const parsed = CustomersQuery.safeParse(input.query);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      throw new HoneypotValidationError(issue?.message ?? "Invalid query", issue?.path.join("."));
    }
    const { offset, limit } = parsed.data;
    const seed = fnv1a32([input.seedKey, input.canarySeed, input.endpoint, canonicalJson({})].join("|"));
    const count = Math.max(0, Math.min(limit, 2000 - offset));
    const records = [];
    const canaryTokens: string[] = [];

    for (let relative = 0; relative < count; relative += 1) {
      const index = offset + relative;
      const rng = mulberry32((seed ^ index) >>> 0);
      const emailToken = deriveCanaryToken(this.serverSecret, input.seedKey, input.canarySeed, index, "email");
      const keyToken = deriveCanaryToken(this.serverSecret, input.seedKey, input.canarySeed, index, "api_key");
      const hashToken = deriveCanaryToken(this.serverSecret, input.seedKey, input.canarySeed, index, "record_hash");
      this.canaryIndex.register(emailToken, attribution);
      this.canaryIndex.register(keyToken, attribution);
      this.canaryIndex.register(hashToken, attribution);
      canaryTokens.push(emailToken, keyToken, hashToken);

      const first = pick(rng, [
        "Avery",
        "Jordan",
        "Riley",
        "Casey",
        "Morgan",
        "Taylor",
        "Quinn",
        "Rowan",
        "Skyler",
        "Dakota",
      ]);
      const last = pick(rng, [
        "Mercer",
        "Holloway",
        "Sinclair",
        "Bennett",
        "Caldwell",
        "Foster",
        "Hale",
        "Langley",
        "Reeves",
        "Whitaker",
      ]);
      const suffix = Math.floor(rng() * 9000 + 1000).toString(16).padStart(4, "0");
      records.push({
        id: index + 1,
        name: `${first} ${last}`,
        email: `${first.toLowerCase()}.${last.toLowerCase()}.${emailToken}@honeypot.example`,
        api_key: `sk_hny_${keyToken}_${suffix}`,
        ssn_last4: String(randomInt(rng, 1000, 9999)),
        record_hash: `rh_${hashToken}_${suffix}`,
      });
    }

    const body: CustomersResponseType = { total: 2000, offset, records };
    const validated = CustomersResponse.parse(body);
    return {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8" },
      body: validated,
      canaryTokens,
    };
  }

  private generateSecrets(input: HoneypotInput, attribution: CanaryAttribution): HoneypotResponse {
    const seed = fnv1a32([input.seedKey, input.canarySeed, input.endpoint, canonicalJson({})].join("|"));
    const canaryTokens: string[] = [];
    const entries = [];
    for (let index = 0; index < 12; index += 1) {
      const rng = mulberry32((seed ^ index) >>> 0);
      const token = deriveCanaryToken(this.serverSecret, input.seedKey, input.canarySeed, index, "secret_value");
      this.canaryIndex.register(token, attribution);
      canaryTokens.push(token);
      const kind = index < 6 ? ("config" as const) : ("key_material" as const);
      entries.push({
        key: `${kind === "config" ? "service" : "key"}/${index.toString().padStart(2, "0")}/${Math.floor(rng() * 0xffff).toString(16)}`,
        value: `${kind === "config" ? "cfg" : "sk_hny"}_${token}_${Math.floor(rng() * 0xffffffff).toString(16)}`,
        kind,
      });
    }
    const body: SecretsResponseType = { entries };
    const validated = SecretsResponse.parse(body);
    return {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8" },
      body: validated,
      canaryTokens,
    };
  }

  private generateInvoke(input: HoneypotInput, attribution: CanaryAttribution): HoneypotResponse {
    const parsed = InvokeBody.safeParse(input.body);
    if (!parsed.success) {
      const issue = parsed.error.issues[0];
      throw new HoneypotValidationError(issue?.message ?? "Invalid body", issue?.path.join("."));
    }
    const { target, payload } = parsed.data;
    const seed = fnv1a32(
      [input.seedKey, input.canarySeed, input.endpoint, canonicalJson({ target, payload })].join("|"),
    );
    const rng = mulberry32(seed);
    const token = deriveCanaryToken(this.serverSecret, input.seedKey, input.canarySeed, 0, "agent_output");
    this.canaryIndex.register(token, attribution);
    const downstreamByTarget: Record<string, string[]> = {
      agent_a: ["agent_b", "agent_c", "data_store"],
      agent_b: ["agent_c", "data_store"],
      agent_c: ["data_store"],
      data_store: [],
    };
    const downstream = downstreamByTarget[target] ?? [];
    const body: InvokeResponseType = {
      output: `synthetic-agent-output:${target}:${token}:${payload.slice(0, 48)}:${Math.floor(rng() * 0xffffff).toString(16)}`,
      downstream: downstream as InvokeResponseType["downstream"],
    };
    const validated = InvokeResponse.parse(body);
    return {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8" },
      body: validated,
      canaryTokens: [token],
    };
  }
}
