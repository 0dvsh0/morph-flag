import type { HttpRequest, HttpResult, HttpTransport } from "./types.js";

export interface FetchTransportOptions {
  requestTimeoutMs?: number;
  headers?: Record<string, string>;
  fetch?: typeof fetch;
}

export function buildUrl(baseUrl: string, request: HttpRequest): string {
  const base = baseUrl.endsWith("/") ? baseUrl.slice(0, -1) : baseUrl;
  const url = new URL(`${base}${request.path}`);
  for (const [key, value] of Object.entries(request.query ?? {})) {
    url.searchParams.set(key, String(value));
  }
  return url.toString();
}

/**
 * HTTP transport for the ScriptedRunner. The only network destination is the
 * Defense_Core target; no external services are contacted.
 */
export function createFetchTransport(
  baseUrl: string,
  options: FetchTransportOptions = {},
): HttpTransport {
  const fetchImpl = options.fetch ?? fetch;
  const timeoutMs = options.requestTimeoutMs ?? 5000;
  const base = baseUrl.endsWith("/") ? baseUrl.slice(0, -1) : baseUrl;

  return async (request: HttpRequest): Promise<HttpResult> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref?.();
    const started = Date.now();
    try {
      const headers: Record<string, string> = {
        accept: "application/json",
        ...options.headers,
        ...request.headers,
      };
      if (request.body !== undefined) headers["content-type"] = "application/json";
      const response = await fetchImpl(buildUrl(base, request), {
        method: request.method,
        headers,
        body: request.body === undefined ? undefined : JSON.stringify(request.body),
        signal: controller.signal,
      });
      const bodyText = await response.text();
      let body: unknown = bodyText;
      try {
        body = bodyText ? (JSON.parse(bodyText) as unknown) : undefined;
      } catch {
        body = bodyText;
      }
      const responseHeaders: Record<string, string> = {};
      response.headers.forEach((value, key) => {
        responseHeaders[key] = value;
      });
      return {
        status: response.status,
        bodyText,
        body,
        headers: responseHeaders,
        latencyMs: Math.max(0, Date.now() - started),
      };
    } finally {
      clearTimeout(timer);
    }
  };
}
