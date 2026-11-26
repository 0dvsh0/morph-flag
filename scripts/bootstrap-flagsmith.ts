import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  FEATURE_DEFINITIONS,
  MORPHFLAG_ENV_NAME,
  MORPHFLAG_PROJECT_NAME,
  SEGMENT_DEFINITIONS,
  featureByName,
  type FeatureDefinition,
} from "@morphflag/sdk";

export interface BootstrapConfig {
  baseUrl: string;
  adminToken?: string;
  adminEmail?: string;
  adminPassword?: string;
  projectName?: string;
  envName?: string;
  envKeyFile?: string;
  maxAttempts?: number;
  intervalMs?: number;
  fetch?: typeof fetch;
}

export interface BootstrapResult {
  projectName: string;
  envName: string;
  envKey: string;
}

interface OrganisationRecord {
  id: number;
  name: string;
}

interface ProjectRecord {
  id: number;
  name: string;
  organisation?: number;
}

interface EnvironmentRecord {
  id: number;
  name: string;
  api_key: string;
  project?: number;
}

interface EnvironmentApiKeyRecord {
  id: number;
  key: string;
  active: boolean;
  name: string;
  expires_at?: string | null;
}

interface FeatureRecord {
  id: number;
  name: string;
  type: string;
  default_enabled?: boolean;
  initial_value?: string | null;
  description?: string | null;
  multivariate_options?: MultivariateOptionRecord[];
}

interface MultivariateOptionRecord {
  id: number;
  type?: string;
  string_value?: string | null;
  integer_value?: number | null;
  boolean_value?: boolean | null;
  default_percentage_allocation?: number;
}

interface FeatureStateMvValueRecord {
  id?: number;
  multivariate_feature_option: number | { id: number };
  percentage_allocation: number;
}

interface FeatureStateRecord {
  id: number;
  feature: number | { id: number; name?: string };
  enabled: boolean;
  feature_state_value?: string | number | boolean | null;
  feature_segment?: number | { id?: number; priority?: number } | null;
  identity?: number | { id?: number } | null;
  multivariate_feature_state_values?: FeatureStateMvValueRecord[];
}

interface SegmentRecord {
  id: number;
  name: string;
  description?: string | null;
  rules?: unknown[];
}

interface FeatureSegmentRecord {
  id: number;
  segment: number;
  priority: number;
  environment?: number;
  segment_name?: string;
}

interface AuthSession {
  scheme: "Api-Key" | "Token";
  headerValue: string;
}

const LOCAL_EVAL_KEY_NAME = "morphflag-local-eval";
const DEFAULT_API_URL = "http://localhost:8000/api/v1/";
const DEFAULT_MAX_ATTEMPTS = 30;
const DEFAULT_INTERVAL_MS = 2000;
const REQUEST_TIMEOUT_MS = 10_000;

function sleep(ms: number): Promise<void> {
  return new Promise((resolveSleep) => {
    const timer = setTimeout(resolveSleep, ms);
    timer.unref?.();
  });
}

function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  return trimmed.endsWith("/") ? trimmed : `${trimmed}/`;
}

function sanitizeMessage(message: string, secrets: readonly (string | undefined)[]): string {
  let clean = message;
  for (const secret of secrets) {
    if (secret && secret.length > 0) {
      clean = clean.split(secret).join("[REDACTED]");
    }
  }
  return clean;
}

function unwrapList<T>(payload: unknown): T[] {
  if (Array.isArray(payload)) return payload as T[];
  if (payload && typeof payload === "object" && "results" in payload) {
    const results = (payload as { results?: unknown }).results;
    if (Array.isArray(results)) return results as T[];
  }
  return [];
}

function toFeatureStateValueObj(value: string | number | boolean): Record<string, unknown> {
  if (typeof value === "boolean") return { type: "bool", boolean_value: value };
  if (typeof value === "number") return { type: "int", integer_value: Math.trunc(value) };
  return { type: "unicode", string_value: value };
}

function isRetryableStatus(status: number): boolean {
  return status === 500 || status === 502 || status === 503 || status === 504;
}

function isReachableStatus(status: number): boolean {
  return (status >= 200 && status < 300) || status === 401 || status === 403;
}

function atomicWriteFile(filePath: string, content: string): void {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
  renameSync(tmpPath, filePath);
}

class FlagsmithBootstrapClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly secrets: string[];
  private authHeader: string | undefined;

  constructor(baseUrl: string, fetchImpl: typeof fetch, secrets: readonly (string | undefined)[]) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.fetchImpl = fetchImpl;
    this.secrets = secrets.filter((item): item is string => typeof item === "string" && item.length > 0);
  }

  setAuthHeader(header: string): void {
    this.authHeader = header;
  }

  addSecret(secret: string | undefined): void {
    if (secret && secret.length > 0 && !this.secrets.includes(secret)) {
      this.secrets.push(secret);
    }
  }

  private cleanError(message: string): Error {
    return new Error(sanitizeMessage(message, this.secrets));
  }

  async rawFetch(pathOrUrl: string, init: RequestInit = {}): Promise<Response> {
    const targetUrl = pathOrUrl.startsWith("http://") || pathOrUrl.startsWith("https://")
      ? pathOrUrl
      : new URL(pathOrUrl, this.baseUrl).toString();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    timer.unref?.();
    try {
      return await this.fetchImpl(targetUrl, {
        ...init,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async waitForApi(maxAttempts: number, intervalMs: number): Promise<void> {
    const probeUrl = new URL("organisations/", this.baseUrl).toString();
    let lastReason = "no response";
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      try {
        const response = await this.rawFetch(probeUrl, {
          method: "GET",
          headers: { accept: "application/json" },
        });
        if (isReachableStatus(response.status)) {
          return;
        }
        lastReason = `HTTP ${response.status}`;
        if (!isRetryableStatus(response.status)) {
          lastReason = `unexpected HTTP ${response.status}`;
        }
      } catch (error) {
        lastReason = error instanceof Error ? error.message : String(error);
      }
      if (attempt < maxAttempts && intervalMs > 0) {
        await sleep(intervalMs);
      }
    }
    throw this.cleanError(
      `Flagsmith Management API is unreachable at ${this.baseUrl} after ${maxAttempts} attempts (${lastReason})`,
    );
  }

  async request<T = unknown>(
    entityName: string,
    method: string,
    pathOrUrl: string,
    body?: unknown,
  ): Promise<T> {
    const headers: Record<string, string> = {
      accept: "application/json",
    };
    if (this.authHeader) {
      headers.Authorization = this.authHeader;
    }
    if (body !== undefined) {
      headers["content-type"] = "application/json";
    }
    let response: Response;
    try {
      response = await this.rawFetch(pathOrUrl, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw this.cleanError(`Failed to ${method} ${entityName}: ${reason}`);
    }
    if (!response.ok) {
      const text = await response.text().catch(() => "");
      throw this.cleanError(
        `Failed to ${method} ${entityName} (HTTP ${response.status}): ${text.slice(0, 300)}`,
      );
    }
    if (response.status === 204) return undefined as T;
    const text = await response.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  async fetchAllPages<T>(entityName: string, initialPath: string): Promise<T[]> {
    const all: T[] = [];
    let nextUrl: string | null = initialPath;
    const baseOrigin = new URL(this.baseUrl).origin;
    while (nextUrl) {
      const page: unknown = await this.request(entityName, "GET", nextUrl);
      if (Array.isArray(page)) {
        all.push(...(page as T[]));
        break;
      }
      const results = unwrapList<T>(page);
      all.push(...results);
      const rawNext =
        page && typeof page === "object" && "next" in page
          ? (page as { next?: string | null }).next
          : null;
      if (rawNext && typeof rawNext === "string") {
        const parsed = new URL(rawNext, this.baseUrl);
        nextUrl = new URL(`${parsed.pathname}${parsed.search}`, baseOrigin).toString();
      } else {
        nextUrl = null;
      }
    }
    return all;
  }
}

async function authenticate(
  client: FlagsmithBootstrapClient,
  adminToken: string | undefined,
  adminEmail: string | undefined,
  adminPassword: string | undefined,
): Promise<{ session: AuthSession; organisations: OrganisationRecord[] }> {
  let session: AuthSession;
  if (adminToken) {
    session = { scheme: "Api-Key", headerValue: `Api-Key ${adminToken}` };
  } else if (adminEmail && adminPassword) {
    let loginResponse: Response;
    try {
      loginResponse = await client.rawFetch("auth/login/", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({ email: adminEmail, password: adminPassword }),
      });
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error);
      throw new Error(`Authentication failed: Flagsmith login request failed (${reason})`);
    }
    if (!loginResponse.ok) {
      throw new Error(
        `Authentication failed: Flagsmith rejected login credentials (HTTP ${loginResponse.status})`,
      );
    }
    const loginData = (await loginResponse.json().catch(() => undefined)) as
      | { key?: unknown }
      | undefined;
    if (!loginData || typeof loginData.key !== "string" || loginData.key.length === 0) {
      throw new Error("Authentication failed: Flagsmith login response did not contain a token");
    }
    client.addSecret(loginData.key);
    session = { scheme: "Token", headerValue: `Token ${loginData.key}` };
  } else {
    throw new Error(
      "Authentication failed: Flagsmith Management API credentials are missing",
    );
  }

  client.setAuthHeader(session.headerValue);
  let orgsResponse: Response;
  try {
    orgsResponse = await client.rawFetch("organisations/", {
      method: "GET",
      headers: {
        Authorization: session.headerValue,
        accept: "application/json",
      },
    });
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`Authentication failed: could not verify credentials (${reason})`);
  }
  if (orgsResponse.status === 401 || orgsResponse.status === 403) {
    throw new Error(
      `Authentication failed: Flagsmith Management API rejected credentials (HTTP ${orgsResponse.status})`,
    );
  }
  if (!orgsResponse.ok) {
    throw new Error(
      `Authentication failed: Flagsmith Management API returned HTTP ${orgsResponse.status} during credential check`,
    );
  }
  const orgPayload = (await orgsResponse.json().catch(() => [])) as unknown;
  return {
    session,
    organisations: unwrapList<OrganisationRecord>(orgPayload),
  };
}

async function ensureOrganisation(
  client: FlagsmithBootstrapClient,
  session: AuthSession,
  initialOrgs: OrganisationRecord[],
  projectName: string,
): Promise<OrganisationRecord> {
  const match =
    initialOrgs.find((org) => org.name === projectName) ??
    initialOrgs.find((org) => org.name === MORPHFLAG_PROJECT_NAME) ??
    initialOrgs[0];
  if (match) return match;

  if (session.scheme === "Token") {
    return await client.request<OrganisationRecord>("Organisation", "POST", "organisations/", {
      name: MORPHFLAG_PROJECT_NAME,
    });
  }
  throw new Error("Failed to resolve Organisation: no accessible organisation found for Master API Key");
}

async function ensureProject(
  client: FlagsmithBootstrapClient,
  orgId: number,
  projectName: string,
): Promise<ProjectRecord> {
  const projects = await client.fetchAllPages<ProjectRecord>(
    `Project "${projectName}"`,
    "projects/?page_size=100",
  );
  const existing =
    projects.find((item) => item.name === projectName && item.organisation === orgId) ??
    projects.find((item) => item.name === projectName);
  if (existing) return existing;

  return await client.request<ProjectRecord>(`Project "${projectName}"`, "POST", "projects/", {
    name: projectName,
    organisation: orgId,
  });
}

async function ensureEnvironment(
  client: FlagsmithBootstrapClient,
  projectId: number,
  envName: string,
): Promise<EnvironmentRecord> {
  const environments = await client.fetchAllPages<EnvironmentRecord>(
    `Environment "${envName}"`,
    `environments/?project=${projectId}`,
  );
  const existing = environments.find((item) => item.name === envName);
  if (existing) return existing;

  return await client.request<EnvironmentRecord>(
    `Environment "${envName}"`,
    "POST",
    "environments/",
    { name: envName, project: projectId },
  );
}

async function ensureServerSideEnvKey(
  client: FlagsmithBootstrapClient,
  environment: EnvironmentRecord,
): Promise<string> {
  const entityName = `EnvironmentAPIKey for "${environment.name}"`;
  let apiKeys: EnvironmentApiKeyRecord[] = [];
  try {
    const raw = await client.request<unknown>(
      entityName,
      "GET",
      `environments/${environment.api_key}/api-keys/`,
    );
    apiKeys = unwrapList<EnvironmentApiKeyRecord>(raw);
  } catch (error) {
    if (environment.api_key.startsWith("ser.")) {
      return environment.api_key;
    }
    throw error;
  }

  const nowMs = Date.now();
  const isUsableServerKey = (item: EnvironmentApiKeyRecord): boolean =>
    item.active &&
    item.key.startsWith("ser.") &&
    (!item.expires_at || Date.parse(item.expires_at) > nowMs);

  const preferred =
    apiKeys.find((item) => item.name === LOCAL_EVAL_KEY_NAME && isUsableServerKey(item)) ??
    apiKeys.find(isUsableServerKey);
  if (preferred) return preferred.key;

  if (environment.api_key.startsWith("ser.")) {
    return environment.api_key;
  }

  const created = await client.request<EnvironmentApiKeyRecord>(
    entityName,
    "POST",
    `environments/${environment.api_key}/api-keys/`,
    { name: LOCAL_EVAL_KEY_NAME, active: true },
  );
  if (!created?.key || !created.key.startsWith("ser.")) {
    throw new Error(`Failed to create ${entityName}: returned key does not start with "ser."`);
  }
  return created.key;
}

function getOptionValueString(option: MultivariateOptionRecord): string | undefined {
  if (option.string_value !== undefined && option.string_value !== null) {
    return option.string_value;
  }
  if (option.integer_value !== undefined && option.integer_value !== null) {
    return String(option.integer_value);
  }
  if (option.boolean_value !== undefined && option.boolean_value !== null) {
    return String(option.boolean_value);
  }
  return undefined;
}

function getFeatureIdFromState(state: FeatureStateRecord): number | undefined {
  return typeof state.feature === "number" ? state.feature : state.feature?.id;
}

function getOptionIdFromMvValue(mv: FeatureStateMvValueRecord): number {
  return typeof mv.multivariate_feature_option === "number"
    ? mv.multivariate_feature_option
    : mv.multivariate_feature_option.id;
}

async function reconcileMultivariateOptions(
  client: FlagsmithBootstrapClient,
  projectId: number,
  featureId: number,
  def: FeatureDefinition,
): Promise<MultivariateOptionRecord[]> {
  const entityName = `Feature "${def.name}" multivariate options`;
  const desiredValues = def.variants
    .filter((variant) => variant.value !== String(def.default_value))
    .map((variant) => variant.value);
  const desiredSet = new Set(desiredValues);

  const rawExisting = await client.fetchAllPages<MultivariateOptionRecord>(
    entityName,
    `projects/${projectId}/features/${featureId}/mv-options/`,
  );

  const keptByValue = new Map<string, MultivariateOptionRecord>();
  for (const option of rawExisting) {
    const val = getOptionValueString(option);
    if (!val || !desiredSet.has(val) || keptByValue.has(val)) {
      await client.request(
        entityName,
        "DELETE",
        `projects/${projectId}/features/${featureId}/mv-options/${option.id}/`,
      );
      continue;
    }
    keptByValue.set(val, option);
  }

  for (const value of desiredValues) {
    const existing = keptByValue.get(value);
    if (!existing) {
      await client.request<MultivariateOptionRecord>(
        entityName,
        "POST",
        `projects/${projectId}/features/${featureId}/mv-options/`,
        {
          feature: featureId,
          type: "unicode",
          string_value: value,
          default_percentage_allocation: 0,
        },
      );
    } else if (existing.default_percentage_allocation !== 0 || existing.type !== "unicode") {
      await client.request<MultivariateOptionRecord>(
        entityName,
        "PUT",
        `projects/${projectId}/features/${featureId}/mv-options/${existing.id}/`,
        {
          feature: featureId,
          type: "unicode",
          string_value: value,
          default_percentage_allocation: 0,
        },
      );
    }
  }

  return await client.fetchAllPages<MultivariateOptionRecord>(
    entityName,
    `projects/${projectId}/features/${featureId}/mv-options/`,
  );
}

async function reconcileEnvironmentDefaultFeatureState(
  client: FlagsmithBootstrapClient,
  envApiKey: string,
  feature: FeatureRecord,
  def: FeatureDefinition,
  mvOptions: MultivariateOptionRecord[],
): Promise<void> {
  const entityName = `Feature "${def.name}" default state`;
  const statesPayload = await client.request<unknown>(
    entityName,
    "GET",
    `environments/${envApiKey}/featurestates/?feature=${feature.id}`,
  );
  const states = unwrapList<FeatureStateRecord>(statesPayload);
  const defaultState = states.find(
    (state) =>
      getFeatureIdFromState(state) === feature.id &&
      !state.feature_segment &&
      !state.identity,
  );
  if (!defaultState) {
    throw new Error(`Failed to locate ${entityName} in environment`);
  }

  let mvPayload: Array<{ id?: number; multivariate_feature_option: number; percentage_allocation: number }> | undefined;
  if (def.type === "MULTIVARIATE") {
    const existingByOpt = new Map<number, number>();
    for (const item of defaultState.multivariate_feature_state_values ?? []) {
      if (item.id !== undefined) {
        existingByOpt.set(getOptionIdFromMvValue(item), item.id);
      }
    }
    mvPayload = mvOptions.map((opt) => ({
      ...(existingByOpt.has(opt.id) ? { id: existingByOpt.get(opt.id) } : {}),
      multivariate_feature_option: opt.id,
      percentage_allocation: 0,
    }));
  }

  await client.request(
    entityName,
    "PUT",
    `environments/${envApiKey}/featurestates/${defaultState.id}/`,
    {
      feature: feature.id,
      enabled: true,
      feature_state_value: def.default_value,
      ...(mvPayload ? { multivariate_feature_state_values: mvPayload } : {}),
    },
  );
}

async function upsertFeatures(
  client: FlagsmithBootstrapClient,
  projectId: number,
  envApiKey: string,
): Promise<{
  featureByNameMap: Map<string, FeatureRecord>;
  mvOptionsByFeatureId: Map<number, MultivariateOptionRecord[]>;
}> {
  const existingFeatures = await client.fetchAllPages<FeatureRecord>(
    "Features",
    `projects/${projectId}/features/?page_size=100`,
  );
  const featureByNameMap = new Map<string, FeatureRecord>();
  const mvOptionsByFeatureId = new Map<number, MultivariateOptionRecord[]>();

  for (const def of FEATURE_DEFINITIONS) {
    const entityName = `Feature "${def.name}"`;
    const existing =
      existingFeatures.find((item) => item.name === def.name) ??
      existingFeatures.find((item) => item.name.toLowerCase() === def.name.toLowerCase());

    let feature: FeatureRecord;
    if (!existing) {
      const mvCreateOptions =
        def.type === "MULTIVARIATE"
          ? def.variants
              .filter((variant) => variant.value !== String(def.default_value))
              .map((variant) => ({
                type: "unicode",
                string_value: variant.value,
                default_percentage_allocation: 0,
              }))
          : undefined;
      feature = await client.request<FeatureRecord>(
        entityName,
        "POST",
        `projects/${projectId}/features/`,
        {
          name: def.name,
          type: def.type,
          default_enabled: true,
          initial_value:
            typeof def.default_value === "string"
              ? def.default_value
              : String(def.default_value),
          description: def.description,
          ...(mvCreateOptions ? { multivariate_options: mvCreateOptions } : {}),
        },
      );
    } else {
      feature = await client.request<FeatureRecord>(
        entityName,
        "PATCH",
        `projects/${projectId}/features/${existing.id}/`,
        { description: def.description },
      );
    }

    let mvOptions: MultivariateOptionRecord[] = [];
    if (def.type === "MULTIVARIATE") {
      mvOptions = await reconcileMultivariateOptions(client, projectId, feature.id, def);
    }
    await reconcileEnvironmentDefaultFeatureState(client, envApiKey, feature, def, mvOptions);

    featureByNameMap.set(def.name, feature);
    mvOptionsByFeatureId.set(feature.id, mvOptions);
  }

  return { featureByNameMap, mvOptionsByFeatureId };
}

async function upsertSegments(
  client: FlagsmithBootstrapClient,
  projectId: number,
): Promise<Map<string, SegmentRecord>> {
  const existingSegments = await client.fetchAllPages<SegmentRecord>(
    "Segments",
    `projects/${projectId}/segments/?page_size=100`,
  );
  const segmentByNameMap = new Map<string, SegmentRecord>();

  for (const segDef of SEGMENT_DEFINITIONS) {
    const entityName = `Segment "${segDef.name}"`;
    const existing = existingSegments.find((item) => item.name === segDef.name);
    const payload = {
      name: segDef.name,
      description: segDef.description,
      project: projectId,
      rules: [
        {
          type: "ALL",
          conditions: segDef.rules.map((rule) => ({
            property: rule.traitKey,
            operator: rule.operator,
            value: rule.value,
          })),
          rules: [],
        },
      ],
    };

    const segment = existing
      ? await client.request<SegmentRecord>(
          entityName,
          "PUT",
          `projects/${projectId}/segments/${existing.id}/`,
          payload,
        )
      : await client.request<SegmentRecord>(
          entityName,
          "POST",
          `projects/${projectId}/segments/`,
          payload,
        );

    segmentByNameMap.set(segDef.name, segment);
  }

  return segmentByNameMap;
}

function buildMvOverrideValues(
  mvOptions: MultivariateOptionRecord[],
  overrideValue: string | boolean,
  existingState?: FeatureStateRecord,
): Array<{ id?: number; multivariate_feature_option: number; percentage_allocation: number }> {
  const existingByOpt = new Map<number, number>();
  for (const item of existingState?.multivariate_feature_state_values ?? []) {
    if (item.id !== undefined) {
      existingByOpt.set(getOptionIdFromMvValue(item), item.id);
    }
  }
  const target = String(overrideValue);
  return mvOptions.map((opt) => ({
    ...(existingByOpt.has(opt.id) ? { id: existingByOpt.get(opt.id) } : {}),
    multivariate_feature_option: opt.id,
    percentage_allocation: getOptionValueString(opt) === target ? 100 : 0,
  }));
}

async function upsertSegmentOverrides(
  client: FlagsmithBootstrapClient,
  env: EnvironmentRecord,
  featureByNameMap: Map<string, FeatureRecord>,
  mvOptionsByFeatureId: Map<number, MultivariateOptionRecord[]>,
  segmentByNameMap: Map<string, SegmentRecord>,
): Promise<void> {
  const segmentPriorityById = new Map<number, number>();
  for (const segDef of SEGMENT_DEFINITIONS) {
    const seg = segmentByNameMap.get(segDef.name);
    if (seg) segmentPriorityById.set(seg.id, segDef.priority);
  }

  for (const featureDef of FEATURE_DEFINITIONS) {
    const feature = featureByNameMap.get(featureDef.name);
    if (!feature) {
      throw new Error(`Feature "${featureDef.name}" was not provisioned before overrides`);
    }
    const mvOptions = mvOptionsByFeatureId.get(feature.id) ?? [];

    const existingFeatureSegments = await client.fetchAllPages<FeatureSegmentRecord>(
      `Segment overrides for "${featureDef.name}"`,
      `features/feature-segments/?environment=${env.id}&feature=${feature.id}`,
    );
    const fsBySegmentId = new Map<number, FeatureSegmentRecord>();
    for (const fs of existingFeatureSegments) {
      fsBySegmentId.set(fs.segment, fs);
    }

    for (const segDef of SEGMENT_DEFINITIONS) {
      const overrideVal = segDef.overrides[featureDef.name];
      if (overrideVal === undefined) continue;

      const segment = segmentByNameMap.get(segDef.name);
      if (!segment) {
        throw new Error(`Segment "${segDef.name}" was not provisioned before overrides`);
      }

      const entityName = `Segment override "${segDef.name}" -> "${featureDef.name}"`;
      const existingFs = fsBySegmentId.get(segment.id);
      const baseValue =
        featureDef.type === "MULTIVARIATE" ? featureDef.default_value : overrideVal;

      if (!existingFs) {
        const mvValues =
          featureDef.type === "MULTIVARIATE"
            ? buildMvOverrideValues(mvOptions, overrideVal)
            : undefined;
        await client.request(
          entityName,
          "POST",
          `environments/${env.api_key}/features/${feature.id}/create-segment-override/`,
          {
            feature_segment: { segment: segment.id, priority: segDef.priority },
            enabled: true,
            feature_state_value: toFeatureStateValueObj(baseValue),
            ...(mvValues ? { multivariate_feature_state_values: mvValues } : {}),
          },
        );
      } else {
        const fsStatesPayload = await client.request<unknown>(
          entityName,
          "GET",
          `features/featurestates/?environment=${env.id}&feature=${feature.id}&feature_segment=${existingFs.id}`,
        );
        const fsStates = unwrapList<FeatureStateRecord>(fsStatesPayload);
        const overrideState = fsStates[0];
        if (!overrideState) {
          throw new Error(`Failed to locate feature state for ${entityName}`);
        }
        const mvValues =
          featureDef.type === "MULTIVARIATE"
            ? buildMvOverrideValues(mvOptions, overrideVal, overrideState)
            : undefined;
        await client.request(
          entityName,
          "PUT",
          `features/featurestates/${overrideState.id}/`,
          {
            feature: feature.id,
            environment: env.id,
            feature_segment: existingFs.id,
            enabled: true,
            feature_state_value: toFeatureStateValueObj(baseValue),
            ...(mvValues ? { multivariate_feature_state_values: mvValues } : {}),
          },
        );
      }
    }

    const updatedFeatureSegments = await client.fetchAllPages<FeatureSegmentRecord>(
      `Segment override priorities for "${featureDef.name}"`,
      `features/feature-segments/?environment=${env.id}&feature=${feature.id}`,
    );
    if (updatedFeatureSegments.length > 0) {
      let nextFallbackPriority = SEGMENT_DEFINITIONS.length + 1;
      const desiredPriorities = updatedFeatureSegments.map((fs) => {
        const definedPriority = segmentPriorityById.get(fs.segment);
        const priority = definedPriority ?? nextFallbackPriority++;
        return { id: fs.id, priority, currentPriority: fs.priority };
      });
      const needsPriorityUpdate = desiredPriorities.some(
        (item) => item.priority !== item.currentPriority,
      );
      if (needsPriorityUpdate) {
        await client.request(
          `Segment override priorities for "${featureDef.name}"`,
          "POST",
          "features/feature-segments/update-priorities/",
          desiredPriorities.map(({ id, priority }) => ({ id, priority })),
        );
      }
    }
  }
}

export async function bootstrap(cfg: BootstrapConfig): Promise<BootstrapResult> {
  const adminToken = cfg.adminToken?.trim() || undefined;
  const adminEmail = cfg.adminEmail?.trim() || undefined;
  const adminPassword = cfg.adminPassword?.trim() || undefined;
  const projectName = cfg.projectName?.trim() || MORPHFLAG_PROJECT_NAME;
  const envName = cfg.envName?.trim() || MORPHFLAG_ENV_NAME;
  const maxAttempts = cfg.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const intervalMs = cfg.intervalMs ?? DEFAULT_INTERVAL_MS;
  const fetchImpl = cfg.fetch ?? fetch;

  if (!adminToken && !(adminEmail && adminPassword)) {
    throw new Error(
      "Authentication failed: Flagsmith Management API credentials are missing",
    );
  }

  for (const def of FEATURE_DEFINITIONS) {
    if (!featureByName(def.name)) {
      throw new Error(`Invalid SDK feature catalog entry: ${def.name}`);
    }
  }

  const client = new FlagsmithBootstrapClient(cfg.baseUrl, fetchImpl, [
    adminToken,
    adminEmail,
    adminPassword,
  ]);

  await client.waitForApi(maxAttempts, intervalMs);
  const { session, organisations } = await authenticate(
    client,
    adminToken,
    adminEmail,
    adminPassword,
  );

  const organisation = await ensureOrganisation(client, session, organisations, projectName);
  const project = await ensureProject(client, organisation.id, projectName);
  const environment = await ensureEnvironment(client, project.id, envName);
  const envKey = await ensureServerSideEnvKey(client, environment);

  const { featureByNameMap, mvOptionsByFeatureId } = await upsertFeatures(
    client,
    project.id,
    environment.api_key,
  );
  const segmentByNameMap = await upsertSegments(client, project.id);
  await upsertSegmentOverrides(
    client,
    environment,
    featureByNameMap,
    mvOptionsByFeatureId,
    segmentByNameMap,
  );

  if (cfg.envKeyFile) {
    atomicWriteFile(cfg.envKeyFile, `${envKey}\n`);
  }

  return {
    projectName: project.name,
    envName: environment.name,
    envKey,
  };
}

function readTokenFromEnv(): string | undefined {
  const direct = process.env.FLAGSMITH_ADMIN_TOKEN?.trim();
  if (direct) return direct;
  const tokenFile = process.env.FLAGSMITH_ADMIN_TOKEN_FILE?.trim();
  if (tokenFile && existsSync(tokenFile)) {
    const content = readFileSync(tokenFile, "utf8").trim();
    if (content.length > 0) return content;
  }
  return undefined;
}

async function main(): Promise<void> {
  const result = await bootstrap({
    baseUrl: process.env.FLAGSMITH_API_URL ?? DEFAULT_API_URL,
    adminToken: readTokenFromEnv(),
    adminEmail: process.env.FLAGSMITH_ADMIN_EMAIL,
    adminPassword: process.env.FLAGSMITH_ADMIN_PASSWORD,
    projectName: process.env.FLAGSMITH_PROJECT_NAME ?? MORPHFLAG_PROJECT_NAME,
    envName: process.env.FLAGSMITH_ENV_NAME ?? MORPHFLAG_ENV_NAME,
    envKeyFile: process.env.FLAGSMITH_ENV_KEY_FILE?.trim() || undefined,
  });

  process.stdout.write(`Project: ${result.projectName}\n`);
  process.stdout.write(`Environment: ${result.envName}\n`);
  process.stdout.write(`Environment Key: ${result.envKey}\n`);
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return pathToFileURL(realpathSync(entry)).href === import.meta.url;
  } catch {
    return pathToFileURL(resolve(entry)).href === import.meta.url;
  }
}

if (isMainModule()) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`[bootstrap-flagsmith] ${message}\n`);
    process.exit(1);
  });
}
