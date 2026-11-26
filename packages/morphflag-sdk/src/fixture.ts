import { Flagsmith } from "flagsmith-nodejs";
import { buildEnvironmentDocument, type EnvironmentDocument } from "./policy-definitions.js";
import type { FlagsmithLike } from "./policy-resolver.js";

/**
 * Build a real flagsmith-nodejs client in Local Evaluation Mode whose
 * Environment Document is served from the shared definitions. Used by the
 * M2 verification suite and the benchmark's in-process fixture mode.
 */
export function createFixtureFlagsmith(document: EnvironmentDocument = buildEnvironmentDocument()): FlagsmithLike {
  const fetchFixture = (async (): Promise<Response> => {
    return new Response(JSON.stringify(document), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;

  const client = new Flagsmith({
    environmentKey: document.api_key,
    apiUrl: "http://fixture.flagsmith.local/api/v1/",
    enableLocalEvaluation: true,
    environmentRefreshIntervalSeconds: 0,
    requestTimeoutSeconds: 2,
    retries: 0,
    enableAnalytics: false,
    fetch: fetchFixture,
  });
  return client as unknown as FlagsmithLike;
}

/** A fetch implementation that always serves the supplied Environment Document. */
export function createEnvironmentDocumentFetch(
  document: EnvironmentDocument = buildEnvironmentDocument(),
): typeof fetch {
  return (async (): Promise<Response> => {
    return new Response(JSON.stringify(document), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }) as typeof fetch;
}
