import type {
  AgentName,
  ApiError,
  Customer,
  CustomersResponse,
  DefenseMode,
  InvokeResponse,
  Route,
  SecretEntry,
  SecretsResponse,
} from "@morphflag/sdk";

export type {
  AgentName,
  ApiError,
  Customer,
  CustomersResponse,
  DefenseMode,
  InvokeResponse,
  Route,
  SecretEntry,
  SecretsResponse,
};

export interface PlaybookKeyOption {
  key: string;
  identityId: string;
  group: "legitimate" | "adaptive_recon_swarm" | "micro_exfil_swarm" | "agent_prompt_worm";
  label: string;
}

export interface LiveIdentityTelemetry {
  identityId: string;
  clusterId?: string;
  defenseMode: DefenseMode;
  allowLateralExec: boolean;
  route: Route;
  status: number;
  dataClass: "real" | "synthetic" | "none";
  canaryTokens: number;
  lastSeen: number;
  endpoint: string;
}

export const PRIMARY_LEGIT_KEY = "legit-key-00";
export const PRIMARY_RECON_KEY = "recon-0-key-00";
export const PRIMARY_MICRO_KEY = "stolen-key-00";
export const PRIMARY_WORM_KEY = "worm-injected-key";

export const WORM_MARKER = "[morphflag-worm]";

/**
 * Exact routine payloads from apps/swarm-sim/src/playbooks.ts so Normal Ops Check
 * keeps pairwise trigram Jaccard similarity below the worm correlation cutoff.
 */
export const LEGIT_INVOKE_PAYLOADS = [
  "inventory cache heartbeat alpha",
  "billing ledger reconciliation check",
  "warehouse manifest verification task",
  "regional uptime telemetry summary",
  "catalog search index refresh",
  "session quota audit ping",
  "notification queue depth probe",
  "pricing snapshot sync job",
  "invoice tax rounding check",
  "support ticket archive sweep",
  "gateway certificate expiry scan",
  "preview token cleanup worker",
] as const;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(value: number, bits: number): number {
  return (value >>> bits) | (value << (32 - bits));
}

/** Synchronous SHA-256 hex digest matching Node crypto for NHI ID resolution in browser & SSR. */
export function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15] ?? 0, 7) ^ rotr(w[i - 15] ?? 0, 18) ^ ((w[i - 15] ?? 0) >>> 3);
      const s1 = rotr(w[i - 2] ?? 0, 17) ^ rotr(w[i - 2] ?? 0, 19) ^ ((w[i - 2] ?? 0) >>> 10);
      w[i] = ((w[i - 16] ?? 0) + s0 + (w[i - 7] ?? 0) + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + (SHA256_K[i] ?? 0) + (w[i] ?? 0)) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((word) => word.toString(16).padStart(8, "0"))
    .join("");
}

/** Matches apps/defense-core/src/identity.ts: nhi_<sha256(apiKey).slice(0, 16)>. */
export function identityIdForApiKey(apiKey: string): string {
  return `nhi_${sha256Hex(apiKey).slice(0, 16)}`;
}

function buildPlaybookKeys(): PlaybookKeyOption[] {
  const options: PlaybookKeyOption[] = [];

  for (let i = 0; i < 8; i += 1) {
    const key = `legit-key-${i.toString().padStart(2, "0")}`;
    options.push({
      key,
      identityId: identityIdForApiKey(key),
      group: "legitimate",
      label: i === 0 ? `${key} (Primary Legitimate)` : key,
    });
  }

  for (let i = 0; i < 12; i += 1) {
    const key = `stolen-key-${i.toString().padStart(2, "0")}`;
    options.push({
      key,
      identityId: identityIdForApiKey(key),
      group: "micro_exfil_swarm",
      label: i === 0 ? `${key} (Micro-Exfil Primary)` : key,
    });
  }

  for (let i = 0; i < 6; i += 1) {
    const key = `stolen-reserve-${i.toString().padStart(2, "0")}`;
    options.push({
      key,
      identityId: identityIdForApiKey(key),
      group: "micro_exfil_swarm",
      label: `${key} (Micro-Exfil Reserve)`,
    });
  }

  for (let agent = 0; agent < 6; agent += 1) {
    for (let k = 0; k < 10; k += 1) {
      const key = `recon-${agent}-key-${k.toString().padStart(2, "0")}`;
      options.push({
        key,
        identityId: identityIdForApiKey(key),
        group: "adaptive_recon_swarm",
        label: agent === 0 && k === 0 ? `${key} (Adaptive Recon Primary)` : key,
      });
    }
  }

  options.push({
    key: PRIMARY_WORM_KEY,
    identityId: identityIdForApiKey(PRIMARY_WORM_KEY),
    group: "agent_prompt_worm",
    label: `${PRIMARY_WORM_KEY} (Prompt Worm)`,
  });

  return options;
}

export const ALL_PLAYBOOK_KEYS: readonly PlaybookKeyOption[] = buildPlaybookKeys();

export const PLAYBOOK_KEY_BY_IDENTITY_ID: ReadonlyMap<string, PlaybookKeyOption> = new Map(
  ALL_PLAYBOOK_KEYS.map((entry) => [entry.identityId, entry]),
);

/**
 * Default dropdown choices keep the selector readable while still resolving
 * all 87 playbook keys from telemetry.
 */
export const DROPDOWN_PRESET_KEYS: readonly PlaybookKeyOption[] = ALL_PLAYBOOK_KEYS.filter(
  (entry) => {
    if (entry.group === "adaptive_recon_swarm") {
      return entry.key.endsWith("-key-00") || entry.key.endsWith("-key-01");
    }
    return true;
  },
);

const CANARY_TOKEN_REGEX = /cnry_[a-z2-7]{16}/;

export function containsCanaryWatermark(value: string): boolean {
  return CANARY_TOKEN_REGEX.test(value);
}

export function extractCanaryToken(value: string): string | undefined {
  const match = CANARY_TOKEN_REGEX.exec(value);
  return match?.[0];
}

export function formatPostureLabel(telemetry: LiveIdentityTelemetry | undefined): string | undefined {
  if (!telemetry) return undefined;
  if (telemetry.route === "honeypot" || telemetry.defenseMode === "honeypot") {
    return "Shadow Honeypot";
  }
  if (telemetry.defenseMode === "quarantine" || !telemetry.allowLateralExec) {
    return "Quarantine";
  }
  if (telemetry.defenseMode === "mutate" || telemetry.route === "mutate") {
    return "Mutate (MTD)";
  }
  return "Production";
}

export function postureTone(
  telemetry: LiveIdentityTelemetry | undefined,
): "prod" | "amber" | "crimson" | "neutral" {
  if (!telemetry) return "neutral";
  if (telemetry.route === "honeypot" || telemetry.defenseMode === "honeypot") return "amber";
  if (telemetry.defenseMode === "quarantine" || !telemetry.allowLateralExec) return "crimson";
  if (telemetry.defenseMode === "mutate" || telemetry.route === "mutate") return "amber";
  return "prod";
}

export function isSwarmTelemetry(telemetry: LiveIdentityTelemetry): boolean {
  return (
    Boolean(telemetry.clusterId) ||
    telemetry.defenseMode !== "production" ||
    telemetry.route === "honeypot" ||
    telemetry.route === "mutate" ||
    telemetry.route === "rejected" ||
    !telemetry.allowLateralExec
  );
}

export interface PortalCallResult<T> {
  ok: boolean;
  status: number;
  latencyMs: number;
  data?: T;
  errorBody?: ApiError;
  rawText: string;
}

async function callPortal<T>(
  path: string,
  options: {
    method: "GET" | "POST";
    apiKey: string;
    body?: unknown;
    headers?: Record<string, string>;
  },
): Promise<PortalCallResult<T>> {
  const started = performance.now();
  const headers: Record<string, string> = {
    accept: "application/json",
    "x-api-key": options.apiKey,
    ...options.headers,
  };
  if (options.body !== undefined) {
    headers["content-type"] = "application/json";
  }

  const response = await fetch(`/api/portal/${path}`, {
    method: options.method,
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    cache: "no-store",
  });
  const latencyMs = Math.max(1, Math.round(performance.now() - started));
  const rawText = await response.text();
  let parsed: unknown;
  try {
    parsed = rawText ? JSON.parse(rawText) : undefined;
  } catch {
    parsed = undefined;
  }

  if (response.ok) {
    return {
      ok: true,
      status: response.status,
      latencyMs,
      data: parsed as T,
      rawText,
    };
  }

  const errorBody: ApiError =
    parsed && typeof parsed === "object" && "error" in parsed
      ? {
          error: String((parsed as { error: unknown }).error),
          field:
            "field" in parsed && typeof (parsed as { field?: unknown }).field === "string"
              ? (parsed as { field: string }).field
              : undefined,
          message:
            "message" in parsed
              ? String((parsed as { message: unknown }).message)
              : `HTTP ${response.status}`,
        }
      : {
          error: `http_${response.status}`,
          message: rawText || `Request failed with HTTP ${response.status}`,
        };

  return {
    ok: false,
    status: response.status,
    latencyMs,
    errorBody,
    rawText,
  };
}

export function fetchPortalCustomers(
  apiKey: string,
  offset: number,
  limit: number,
): Promise<PortalCallResult<CustomersResponse>> {
  const params = new URLSearchParams({
    offset: String(offset),
    limit: String(limit),
  });
  return callPortal<CustomersResponse>(`api/customers?${params.toString()}`, {
    method: "GET",
    apiKey,
  });
}

export function fetchPortalSecrets(apiKey: string): Promise<PortalCallResult<SecretsResponse>> {
  return callPortal<SecretsResponse>("api/secrets", {
    method: "GET",
    apiKey,
  });
}

export function invokePortalAgent(
  apiKey: string,
  target: AgentName,
  payload: string,
  traceHeaders?: { traceOrigin?: string; hopDepth?: number },
): Promise<PortalCallResult<InvokeResponse>> {
  const headers: Record<string, string> = {};
  if (traceHeaders?.traceOrigin) {
    headers["x-trace-origin"] = traceHeaders.traceOrigin;
  }
  if (traceHeaders?.hopDepth !== undefined) {
    headers["x-hop-depth"] = String(traceHeaders.hopDepth);
  }
  return callPortal<InvokeResponse>("api/agents/invoke", {
    method: "POST",
    apiKey,
    body: { target, payload },
    headers,
  });
}
