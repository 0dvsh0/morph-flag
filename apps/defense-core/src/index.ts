import { existsSync, readFileSync } from "node:fs";
import { createFixtureFlagsmith, buildEnvironmentDocument } from "@morphflag/sdk";
import { buildDefenseCore, type ManagementOptions } from "./server.js";

const DEFAULT_KEY_FILE = "/run/morphflag/env-key";
const DEFAULT_ADMIN_TOKEN_FILE = "/run/morphflag/admin-token";
const KEY_WAIT_ATTEMPTS = 30;
const KEY_WAIT_INTERVAL_MS = 2000;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

async function readEnvironmentKey(): Promise<string> {
  const direct = process.env.FLAGSMITH_ENV_KEY;
  if (direct && direct.startsWith("ser.")) return direct;

  const file = process.env.FLAGSMITH_ENV_KEY_FILE ?? DEFAULT_KEY_FILE;
  for (let attempt = 1; attempt <= KEY_WAIT_ATTEMPTS; attempt += 1) {
    if (existsSync(file)) {
      const value = readFileSync(file, "utf8").trim();
      if (value.startsWith("ser.")) return value;
    }
    if (attempt < KEY_WAIT_ATTEMPTS) await sleep(KEY_WAIT_INTERVAL_MS);
  }
  throw new Error(
    `No server-side Environment Key found in FLAGSMITH_ENV_KEY or ${file}; run the bootstrap service first`,
  );
}

function readAdminToken(): string | undefined {
  const direct = process.env.FLAGSMITH_ADMIN_TOKEN?.trim();
  if (direct) return direct;
  const file = process.env.FLAGSMITH_ADMIN_TOKEN_FILE ?? DEFAULT_ADMIN_TOKEN_FILE;
  if (existsSync(file)) {
    const value = readFileSync(file, "utf8").trim();
    if (value.length > 0) return value;
  }
  return undefined;
}

function managementOptions(): ManagementOptions | undefined {
  const adminToken = readAdminToken();
  if (!adminToken) return undefined;
  const projectId = process.env.FLAGSMITH_PROJECT_ID
    ? Number(process.env.FLAGSMITH_PROJECT_ID)
    : undefined;
  const environmentId = process.env.FLAGSMITH_ENVIRONMENT_ID
    ? Number(process.env.FLAGSMITH_ENVIRONMENT_ID)
    : undefined;
  return {
    baseUrl: process.env.FLAGSMITH_API_URL ?? "http://localhost:8000/api/v1/",
    adminToken,
    projectName: process.env.FLAGSMITH_PROJECT_NAME,
    envName: process.env.FLAGSMITH_ENV_NAME,
    projectId: Number.isInteger(projectId) ? projectId : undefined,
    environmentId: Number.isInteger(environmentId) ? environmentId : undefined,
  };
}

async function main(): Promise<void> {
  const fixtureMode = process.env.MORPHFLAG_FIXTURE === "1";
  const environmentKey = fixtureMode ? buildEnvironmentDocument().api_key : await readEnvironmentKey();
  const apiUrl = process.env.FLAGSMITH_API_URL ?? "http://localhost:8000/api/v1/";

  const core = await buildDefenseCore({
    environmentKey,
    apiUrl,
    flagsmithClient: fixtureMode ? createFixtureFlagsmith() : undefined,
    management: fixtureMode ? undefined : managementOptions(),
    hitlEnabled: process.env.MORPHFLAG_HITL === "1",
    internalToken: process.env.INTERNAL_TOKEN,
    logger: process.env.MORPHFLAG_LOG === "1",
  });

  const host = process.env.HOST ?? "0.0.0.0";
  const port = Number(process.env.PORT ?? "8080");
  await core.app.listen({ host, port });
  console.log(`[defense-core] listening on http://${host}:${port}`);
  console.log(`[defense-core] fixture=${fixtureMode} flagsLoaded=${core.flagsLoaded}`);

  const shutdown = async (): Promise<void> => {
    await core.app.close();
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());
}

void main().catch((error: unknown) => {
  console.error(`[defense-core] fatal: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
