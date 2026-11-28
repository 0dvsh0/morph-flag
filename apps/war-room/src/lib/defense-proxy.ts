import { existsSync } from "node:fs";
import { NextResponse, type NextRequest } from "next/server";

const ALLOWED_UPSTREAM_PATHS: Record<string, string> = {
  customers: "/api/customers",
  "api/customers": "/api/customers",
  secrets: "/api/secrets",
  "api/secrets": "/api/secrets",
  "agents/invoke": "/api/agents/invoke",
  "api/agents/invoke": "/api/agents/invoke",
};

const FORWARDED_REQUEST_HEADERS = [
  "x-api-key",
  "authorization",
  "x-service-account",
  "x-agent-session",
  "content-type",
  "accept",
  "x-trace-origin",
  "x-hop-depth",
] as const;

let cachedUpstreamOrigin: string | undefined;

function candidateOrigins(): string[] {
  const configured =
    process.env.DEFENSE_CORE_INTERNAL_URL?.trim() || process.env.DEFENSE_CORE_URL?.trim();
  if (configured) {
    return [configured.replace(/\/$/, "")];
  }
  const publicUrl = (
    process.env.NEXT_PUBLIC_DEFENSE_CORE_URL?.trim() || "http://localhost:8080"
  ).replace(/\/$/, "");
  const inDocker = existsSync("/.dockerenv");
  const candidates = inDocker
    ? ["http://defense-core:8080", publicUrl]
    : [publicUrl, "http://defense-core:8080"];
  return [...new Set(candidates)];
}

function buildForwardHeaders(request: NextRequest, hasBody: boolean): Headers {
  const headers = new Headers();
  for (const name of FORWARDED_REQUEST_HEADERS) {
    if (name === "content-type" && !hasBody) continue;
    const value = request.headers.get(name);
    if (value !== null && value.length > 0) {
      headers.set(name, value);
    }
  }
  if (!headers.has("accept")) {
    headers.set("accept", "application/json");
  }
  if (hasBody && !headers.has("content-type")) {
    headers.set("content-type", "application/json");
  }
  return headers;
}

/**
 * Thin pass-through proxy forwarding Defense Core endpoints with exact query,
 * auth headers, status code, and JSON body untouched.
 */
export async function forwardToDefenseCore(
  request: NextRequest,
  pathSegments: readonly string[],
): Promise<NextResponse> {
  const joined = pathSegments.join("/");
  const upstreamPath = ALLOWED_UPSTREAM_PATHS[joined];
  if (!upstreamPath) {
    return NextResponse.json(
      { error: "not_found", message: `Unknown upstream endpoint: /${joined}` },
      { status: 404 },
    );
  }

  const rawBody = request.method === "POST" ? await request.text() : undefined;
  const hasBody = rawBody !== undefined && rawBody.length > 0;
  const headers = buildForwardHeaders(request, hasBody);
  const search = request.nextUrl.search;

  const origins = cachedUpstreamOrigin
    ? [cachedUpstreamOrigin, ...candidateOrigins().filter((o) => o !== cachedUpstreamOrigin)]
    : candidateOrigins();

  let lastError: unknown;
  for (const origin of origins) {
    try {
      const upstream = await fetch(`${origin}${upstreamPath}${search}`, {
        method: request.method,
        headers,
        body: hasBody ? rawBody : undefined,
        cache: "no-store",
      });
      cachedUpstreamOrigin = origin;
      const bodyText = await upstream.text();
      return new NextResponse(bodyText, {
        status: upstream.status,
        headers: {
          "content-type": upstream.headers.get("content-type") ?? "application/json; charset=utf-8",
          "cache-control": "no-store",
        },
      });
    } catch (error) {
      lastError = error;
    }
  }

  return NextResponse.json(
    {
      error: "upstream_unreachable",
      message:
        lastError instanceof Error ? lastError.message : "Unable to reach upstream API service",
    },
    { status: 502 },
  );
}
