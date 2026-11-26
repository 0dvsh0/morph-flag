import { createHash } from "node:crypto";
import type { IncomingHttpHeaders } from "node:http";

export interface ResolvedIdentity {
  identityId: string;
  credential: string;
  kind: "api_key" | "service_account" | "agent_session";
}

function hash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 16);
}

function headerValue(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name];
  if (Array.isArray(value)) return value[0];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

/**
 * Resolve the Non-Human Identity from Authorization, x-api-key, or
 * x-agent-session. The id is a stable key-id hash, never the raw credential.
 */
export function resolveIdentity(headers: IncomingHttpHeaders): ResolvedIdentity | undefined {
  const authorization = headerValue(headers, "authorization");
  if (authorization) {
    const match = /^Bearer\s+(.+)$/i.exec(authorization.trim());
    const credential = (match?.[1] ?? authorization).trim();
    if (credential.length > 0) {
      return { identityId: `nhi_${hash(credential)}`, credential, kind: "api_key" };
    }
  }
  const apiKey = headerValue(headers, "x-api-key");
  if (apiKey) {
    return { identityId: `nhi_${hash(apiKey)}`, credential: apiKey, kind: "api_key" };
  }
  const serviceAccount = headerValue(headers, "x-service-account");
  if (serviceAccount) {
    return { identityId: `svc_${hash(serviceAccount)}`, credential: serviceAccount, kind: "service_account" };
  }
  const session = headerValue(headers, "x-agent-session");
  if (session) {
    return { identityId: `agent_${hash(session)}`, credential: session, kind: "agent_session" };
  }
  return undefined;
}

export function identityResolver(request: { headers: IncomingHttpHeaders }): string | undefined {
  return resolveIdentity(request.headers)?.identityId;
}

/** Stable NHI id for a credential, used by the benchmark label map. */
export function identityIdForCredential(
  credential: string,
  kind: ResolvedIdentity["kind"] = "api_key",
): string {
  const prefix = kind === "service_account" ? "svc" : kind === "agent_session" ? "agent" : "nhi";
  return `${prefix}_${hash(credential)}`;
}

/** Headers safe to propagate on an internal agent-to-agent call. */
export function forwardCredentialHeaders(headers: IncomingHttpHeaders): Record<string, string> {
  const forwarded: Record<string, string> = {};
  for (const name of ["authorization", "x-api-key", "x-service-account", "x-agent-session"]) {
    const value = headerValue(headers, name);
    if (value) forwarded[name] = value;
  }
  return forwarded;
}
