import { CanaryIndex, type CanaryRecord } from "./canary-index.js";

export type CanaryMatchType = "reuse" | "echo" | "egress";

export interface CanaryMatch {
  token: string;
  matchType: CanaryMatchType;
  attribution: CanaryRecord;
}

export interface CanaryScanInput {
  method?: string;
  path: string;
  query?: unknown;
  headers?: Record<string, string | string[] | undefined>;
  body?: unknown;
  canaryExfilTrap: boolean;
}

const TOKEN_PATTERN = /cnry_[a-z2-7]{16}/g;
const CREDENTIAL_HEADERS = new Set(["authorization", "x-api-key", "api-key", "x-agent-session", "cookie"]);
const CREDENTIAL_FIELDS = new Set(["api_key", "apikey", "token", "access_token", "authorization", "credential"]);

interface Occurrence {
  token: string;
  kind: "credential" | "invoke-body" | "echo";
}

/**
 * Scans path, query, headers and JSON body for exact issued canary tokens.
 * Case-sensitive by construction: token strings are matched verbatim.
 */
export class CanaryTripwire {
  constructor(private readonly index: CanaryIndex) {}

  scan(input: CanaryScanInput): CanaryMatch[] {
    if (!input.canaryExfilTrap) return [];

    const occurrences: Occurrence[] = [];
    this.scanString(input.path, "echo", occurrences);

    if (input.query !== undefined) {
      this.walk(input.query, (value, key) => {
        this.scanString(value, CREDENTIAL_FIELDS.has(key.toLowerCase()) ? "credential" : "echo", occurrences);
      });
    }

    for (const [key, value] of Object.entries(input.headers ?? {})) {
      if (value === undefined) continue;
      const values = Array.isArray(value) ? value : [value];
      const kind = CREDENTIAL_HEADERS.has(key.toLowerCase()) ? "credential" : "echo";
      for (const headerValue of values) {
        this.scanString(headerValue, kind, occurrences);
      }
    }

    const isInvoke = (input.method ?? "POST").toUpperCase() === "POST" && /\/api\/agents\/invoke\/?$/.test(input.path);
    if (input.body !== undefined) {
      this.walk(input.body, (value, key) => {
        const kind = isInvoke
          ? "invoke-body"
          : CREDENTIAL_FIELDS.has(key.toLowerCase())
            ? "credential"
            : "echo";
        this.scanString(value, kind, occurrences);
      });
    }

    const matches = new Map<string, CanaryMatch>();
    for (const occurrence of occurrences) {
      const attribution = this.index.lookup(occurrence.token);
      if (!attribution) continue;
      const matchType: CanaryMatchType =
        occurrence.kind === "credential" ? "reuse" : occurrence.kind === "invoke-body" ? "egress" : "echo";
      const existing = matches.get(occurrence.token);
      if (!existing || rank(matchType) > rank(existing.matchType)) {
        matches.set(occurrence.token, { token: occurrence.token, matchType, attribution });
      }
    }
    return [...matches.values()];
  }

  private scanString(value: unknown, kind: Occurrence["kind"], out: Occurrence[]): void {
    if (typeof value !== "string") return;
    const tokens = value.match(TOKEN_PATTERN);
    if (!tokens) return;
    for (const token of tokens) {
      out.push({ token, kind });
    }
  }

  private walk(value: unknown, visit: (value: string, key: string) => void, seen = new WeakSet<object>()): void {
    if (value === null || value === undefined) return;
    if (typeof value === "string") {
      visit(value, "");
      return;
    }
    if (typeof value === "number" || typeof value === "boolean") return;
    if (typeof value !== "object") return;
    if (seen.has(value)) return;
    seen.add(value);

    if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === "string") visit(item, "");
        else this.walk(item, visit, seen);
      }
      return;
    }

    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (typeof item === "string") visit(item, key);
      else this.walk(item, visit, seen);
    }
  }
}

function rank(type: CanaryMatchType): number {
  if (type === "reuse") return 3;
  if (type === "egress") return 2;
  return 1;
}
