import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

const DEFAULT_API_URL = "http://flagsmith:8000/api/v1/";
const DEFAULT_TOKEN_FILE = "/run/morphflag/admin-token";
const DEFAULT_EMAIL = "admin@morphflag.local";
const DEFAULT_PASSWORD = "MfControlPlane#2026!";
const DEFAULT_FIRST_NAME = "Defense";
const DEFAULT_LAST_NAME = "Operator";
const DEFAULT_ORG_NAME = "MorphFlag";

function normalizeBaseUrl(rawUrl) {
  return (rawUrl || DEFAULT_API_URL).replace(/\/?$/, "/");
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function writeTokenAtomically(filePath, token) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tempPath = `${filePath}.tmp-${process.pid}`;
  writeFileSync(tempPath, `${token.trim()}\n`, { encoding: "utf8", mode: 0o600 });
  renameSync(tempPath, filePath);
}

function extractResults(payload) {
  if (Array.isArray(payload)) return payload;
  if (payload && typeof payload === "object" && Array.isArray(payload.results)) {
    return payload.results;
  }
  return [];
}

async function fetchWithRetry(url, init = {}, maxAttempts = 15, intervalMs = 1000) {
  let lastError;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      const response = await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(5000),
      });
      if (response.status === 502 || response.status === 503 || response.status === 504) {
        lastError = new Error(`HTTP ${response.status}`);
      } else {
        const text = await response.text();
        let json = null;
        if (text) {
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
        }
        return { status: response.status, ok: response.ok, json };
      }
    } catch (error) {
      lastError = error;
    }
    if (attempt < maxAttempts) {
      await sleep(intervalMs);
    }
  }
  throw new Error(
    `Flagsmith API request timed out or failed: ${lastError instanceof Error ? lastError.message : String(lastError)}`,
  );
}

async function waitForApiReachable(baseUrl) {
  const healthProbe = new URL("organisations/", baseUrl).toString();
  const res = await fetchWithRetry(healthProbe, { method: "GET" }, 30, 1000);
  if (res.status >= 500) {
    throw new Error(`Flagsmith API returned server error HTTP ${res.status}`);
  }
}

async function verifyExistingToken(baseUrl, token, orgName) {
  for (const scheme of ["Api-Key", "Token"]) {
    const res = await fetchWithRetry(
      new URL("organisations/", baseUrl).toString(),
      {
        method: "GET",
        headers: {
          Authorization: `${scheme} ${token}`,
          Accept: "application/json",
        },
      },
      3,
      500,
    );
    if (res.ok) {
      const orgs = extractResults(res.json);
      if (orgs.some((org) => org && org.name === orgName) || orgs.length > 0) {
        return true;
      }
    }
  }
  return false;
}

async function loginUser(baseUrl, email, password) {
  const res = await fetchWithRetry(
    new URL("auth/login/", baseUrl).toString(),
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ email, password }),
    },
    5,
    1000,
  );
  if (!res.ok || !res.json || typeof res.json !== "object") {
    return null;
  }
  const token = res.json.key ?? res.json.auth_token;
  return typeof token === "string" && token.trim().length > 0 ? token.trim() : null;
}

async function registerAdminUser(baseUrl, email, firstName, lastName, password) {
  const res = await fetchWithRetry(
    new URL("auth/users/", baseUrl).toString(),
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        email,
        first_name: firstName,
        last_name: lastName,
        password,
        re_password: password,
      }),
    },
    5,
    1000,
  );
  if (res.status === 201 && res.json && typeof res.json === "object") {
    const token = res.json.key ?? res.json.auth_token;
    if (typeof token === "string" && token.trim().length > 0) {
      return { created: true, userToken: token.trim() };
    }
    return { created: true, userToken: null };
  }
  return { created: false, userToken: null, status: res.status };
}

async function ensureOrganisation(baseUrl, userToken, orgName) {
  const listRes = await fetchWithRetry(new URL("organisations/", baseUrl).toString(), {
    method: "GET",
    headers: {
      Authorization: `Token ${userToken}`,
      Accept: "application/json",
    },
  });
  if (!listRes.ok) {
    throw new Error(`Failed to list Flagsmith organisations (HTTP ${listRes.status})`);
  }
  const orgs = extractResults(listRes.json);
  const existing = orgs.find((org) => org && org.name === orgName);
  if (existing && typeof existing.id === "number") {
    return existing;
  }

  const createRes = await fetchWithRetry(new URL("organisations/", baseUrl).toString(), {
    method: "POST",
    headers: {
      Authorization: `Token ${userToken}`,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({ name: orgName }),
  });
  if (!createRes.ok || !createRes.json || typeof createRes.json.id !== "number") {
    throw new Error(`Failed to create Flagsmith organisation (HTTP ${createRes.status})`);
  }
  return createRes.json;
}

async function createMasterApiKey(baseUrl, userToken, orgId) {
  const createRes = await fetchWithRetry(
    new URL(`organisations/${orgId}/master-api-keys/`, baseUrl).toString(),
    {
      method: "POST",
      headers: {
        Authorization: `Token ${userToken}`,
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({
        name: "morphflag-compose-master",
        is_admin: true,
      }),
    },
  );
  if (!createRes.ok || !createRes.json || typeof createRes.json.key !== "string") {
    throw new Error(`Failed to create Flagsmith Master API Key (HTTP ${createRes.status})`);
  }
  const key = createRes.json.key.trim();
  if (!key) {
    throw new Error("Flagsmith returned an empty Master API Key");
  }
  return key;
}

async function main() {
  const baseUrl = normalizeBaseUrl(process.env.FLAGSMITH_API_URL);
  const tokenFile = process.env.FLAGSMITH_ADMIN_TOKEN_FILE || DEFAULT_TOKEN_FILE;
  const hostAdminToken = (process.env.FLAGSMITH_ADMIN_TOKEN || "").trim();
  const email = (process.env.FLAGSMITH_ADMIN_EMAIL || DEFAULT_EMAIL).trim();
  const password = process.env.FLAGSMITH_ADMIN_PASSWORD || DEFAULT_PASSWORD;
  const firstName = (process.env.FLAGSMITH_ADMIN_FIRST_NAME || DEFAULT_FIRST_NAME).trim();
  const lastName = (process.env.FLAGSMITH_ADMIN_LAST_NAME || DEFAULT_LAST_NAME).trim();
  const orgName = (process.env.FLAGSMITH_ORG_NAME || DEFAULT_ORG_NAME).trim();

  if (hostAdminToken) {
    writeTokenAtomically(tokenFile, hostAdminToken);
    console.log(`[flagsmith-init] Admin token written to ${tokenFile} from host configuration.`);
    return;
  }

  await waitForApiReachable(baseUrl);

  if (existsSync(tokenFile)) {
    const existing = readFileSync(tokenFile, "utf8").trim();
    if (existing && (await verifyExistingToken(baseUrl, existing, orgName))) {
      console.log(`[flagsmith-init] Verified existing Master API Key at ${tokenFile}.`);
      return;
    }
  }

  let userToken = await loginUser(baseUrl, email, password);
  if (!userToken) {
    const signup = await registerAdminUser(baseUrl, email, firstName, lastName, password);
    userToken = signup.userToken ?? (await loginUser(baseUrl, email, password));
    if (!userToken) {
      const detail = signup.status ? ` (signup HTTP ${signup.status})` : "";
      throw new Error(`Unable to create or authenticate initial Flagsmith admin user${detail}`);
    }
  }

  const org = await ensureOrganisation(baseUrl, userToken, orgName);
  const masterKey = await createMasterApiKey(baseUrl, userToken, org.id);

  const verified = await verifyExistingToken(baseUrl, masterKey, orgName);
  if (!verified) {
    throw new Error("Created Master API Key could not authenticate against Flagsmith API");
  }

  writeTokenAtomically(tokenFile, masterKey);
  console.log(`[flagsmith-init] Provisioned organisation "${orgName}" and wrote Master API Key to ${tokenFile}.`);
}

main().catch((error) => {
  console.error(`[flagsmith-init] error: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
