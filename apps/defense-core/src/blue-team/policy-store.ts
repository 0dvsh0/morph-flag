import {
  FEATURE_DEFINITIONS,
  MORPHFLAG_ENV_NAME,
  MORPHFLAG_PROJECT_NAME,
  SEGMENT_DEFINITIONS,
  type FeatureDefinition,
  type PolicyChange,
} from "@morphflag/sdk";

/**
 * Read/write view over the Flagsmith policy. The agent plans against a
 * snapshot and applies changes through this port; tests and fixture mode use
 * the in-memory implementation, the deployed stack uses the Management API.
 */
export interface SegmentPolicyState {
  name: string;
  priority: number;
  ruleValues: Record<string, string | number | boolean>;
  overrides: Record<string, string | boolean>;
}

export interface PolicySnapshot {
  features: Record<string, string | boolean>;
  segments: Record<string, SegmentPolicyState>;
  identities: Record<string, Record<string, string | boolean>>;
}

export type PolicyValue = string | number | boolean;

export interface PolicyStore {
  snapshot(): Promise<PolicySnapshot>;
  apply(changes: readonly PolicyChange[]): Promise<void>;
  resetToBootstrap?(): Promise<void>;
}

export class PolicyStoreError extends Error {
  readonly applied: PolicyChange[];

  constructor(message: string, applied: PolicyChange[] = []) {
    super(message);
    this.name = "PolicyStoreError";
    this.applied = applied;
  }
}

/** Snapshot built from the same definitions the bootstrap script reconciles. */
export function bootstrapPolicySnapshot(): PolicySnapshot {
  const features: Record<string, string | boolean> = {};
  for (const feature of FEATURE_DEFINITIONS) {
    features[feature.name] = feature.default_value;
  }
  const segments: Record<string, SegmentPolicyState> = {};
  for (const segment of SEGMENT_DEFINITIONS) {
    const ruleValues: Record<string, string | number | boolean> = {};
    for (const rule of segment.rules) {
      ruleValues[rule.traitKey] =
        rule.operator === "GREATER_THAN_INCLUSIVE" ? Number(rule.value) : rule.value;
    }
    segments[segment.name] = {
      name: segment.name,
      priority: segment.priority,
      ruleValues,
      overrides: { ...segment.overrides },
    };
  }
  return { features, segments, identities: {} };
}

function cloneSnapshot(snapshot: PolicySnapshot): PolicySnapshot {
  return structuredClone(snapshot);
}

interface Target {
  kind: "feature" | "identity" | "segment-rule" | "segment-override";
  feature?: string;
  identity?: string;
  segment?: string;
  trait?: string;
}

function parseTarget(target: string): Target | undefined {
  const parts = target.split(":");
  if (parts[0] === "feature" && parts.length === 2 && parts[1]) {
    return { kind: "feature", feature: parts[1] };
  }
  if (parts[0] === "identity" && parts.length === 3 && parts[1] && parts[2]) {
    return { kind: "identity", identity: parts[1], feature: parts[2] };
  }
  if (parts[0] === "segment" && parts.length === 4 && parts[1] && parts[3]) {
    if (parts[2] === "rule") return { kind: "segment-rule", segment: parts[1], trait: parts[3] };
    if (parts[2] === "override") return { kind: "segment-override", segment: parts[1], feature: parts[3] };
  }
  return undefined;
}

function applyChange(snapshot: PolicySnapshot, change: PolicyChange): void {
  const target = parseTarget(change.target);
  if (!target) throw new PolicyStoreError(`Unknown policy target: ${change.target}`);

  if (target.kind === "feature" && target.feature) {
    snapshot.features[target.feature] = change.after as string | boolean;
    return;
  }
  if (target.kind === "identity" && target.identity && target.feature) {
    const identity = (snapshot.identities[target.identity] ??= {});
    identity[target.feature] = change.after as string | boolean;
    return;
  }

  const segment = target.segment ? snapshot.segments[target.segment] : undefined;
  if (!segment) throw new PolicyStoreError(`Unknown Segment: ${target.segment ?? change.target}`);
  if (target.kind === "segment-rule" && target.trait) {
    segment.ruleValues[target.trait] = change.after as PolicyValue;
    return;
  }
  if (target.kind === "segment-override" && target.feature) {
    segment.overrides[target.feature] = change.after as string | boolean;
    return;
  }
  throw new PolicyStoreError(`Unsupported policy target: ${change.target}`);
}

/**
 * Atomic in-memory policy store. A failed batch restores the pre-mutation
 * snapshot, so a partial change can never remain visible.
 */
export class InMemoryPolicyStore implements PolicyStore {
  private state: PolicySnapshot;
  readonly failuresBeforeSuccess: Map<string, number>;

  constructor(initial: PolicySnapshot = bootstrapPolicySnapshot()) {
    this.state = cloneSnapshot(initial);
    this.failuresBeforeSuccess = new Map();
  }

  async snapshot(): Promise<PolicySnapshot> {
    return cloneSnapshot(this.state);
  }

  async apply(changes: readonly PolicyChange[]): Promise<void> {
    const backup = cloneSnapshot(this.state);
    const applied: PolicyChange[] = [];
    try {
      for (const change of changes) {
        const remaining = this.failuresBeforeSuccess.get(change.target) ?? 0;
        if (remaining > 0) {
          this.failuresBeforeSuccess.set(change.target, remaining - 1);
          throw new PolicyStoreError(`Injected failure for ${change.target}`, applied);
        }
        applyChange(this.state, change);
        applied.push(change);
      }
    } catch (error) {
      this.state = backup;
      throw error instanceof PolicyStoreError ? error : new PolicyStoreError(String(error), applied);
    }
  }

  async resetToBootstrap(): Promise<void> {
    this.state = bootstrapPolicySnapshot();
  }

  /** Test hook: fail the next `count` applications of a target. */
  failNext(target: string, count = 1): void {
    this.failuresBeforeSuccess.set(target, count);
  }
}

export interface ManagementStoreOptions {
  baseUrl: string;
  adminToken: string;
  projectName?: string;
  envName?: string;
  projectId?: number;
  environmentId?: number;
  environmentApiKey?: string;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

interface ManagementProject {
  id: number;
  name: string;
}

interface ManagementEnvironment {
  id: number;
  name: string;
  api_key: string;
  project?: number;
}

interface ManagementMvOption {
  id: number;
  type?: string;
  string_value?: string | null;
  integer_value?: number | null;
  boolean_value?: boolean | null;
  default_percentage_allocation?: number;
}

interface ManagementFeature {
  id: number;
  name: string;
  type?: string;
  initial_value?: string | null;
  multivariate_options?: ManagementMvOption[];
}

interface ManagementCondition {
  id?: number;
  operator: string;
  value: string | number;
  property?: string;
  property_?: string;
  description?: string | null;
}

interface ManagementSegmentRule {
  id?: number;
  type?: string;
  conditions?: ManagementCondition[];
  rules?: ManagementSegmentRule[];
}

interface ManagementSegment {
  id: number;
  name: string;
  description?: string | null;
  priority?: number;
  rules?: ManagementSegmentRule[];
}

interface ManagementMvStateValue {
  id?: number;
  multivariate_feature_option: number | { id: number; value?: string; string_value?: string };
  percentage_allocation: number;
}

interface ManagementFeatureState {
  id: number;
  feature: number | { id: number; name?: string };
  enabled: boolean;
  feature_state_value?:
    | string
    | number
    | boolean
    | {
        type?: string | null;
        string_value?: string | null;
        integer_value?: number | null;
        boolean_value?: boolean | null;
      }
    | null;
  feature_segment?: number | { id?: number; priority?: number } | null;
  identity?: number | { id: number; identifier?: string } | null;
  multivariate_feature_state_values?: ManagementMvStateValue[];
}

interface ManagementFeatureSegment {
  id: number;
  segment: number;
  priority: number;
  environment?: number;
  segment_name?: string;
}

interface ManagementIdentity {
  id: number;
  identifier: string;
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

function getFeatureId(feature: ManagementFeatureState["feature"]): number | undefined {
  return typeof feature === "number" ? feature : feature?.id;
}

function getMvOptionId(mv: ManagementMvStateValue): number {
  return typeof mv.multivariate_feature_option === "number"
    ? mv.multivariate_feature_option
    : mv.multivariate_feature_option.id;
}

function getMvOptionStringValue(opt: ManagementMvOption): string | undefined {
  if (opt.string_value !== undefined && opt.string_value !== null) return opt.string_value;
  if (opt.integer_value !== undefined && opt.integer_value !== null) return String(opt.integer_value);
  if (opt.boolean_value !== undefined && opt.boolean_value !== null) return String(opt.boolean_value);
  return undefined;
}

function unwrapFeatureStateValue(
  raw: ManagementFeatureState["feature_state_value"],
): string | number | boolean | null | undefined {
  if (raw !== null && typeof raw === "object") {
    if (raw.type === "bool" && typeof raw.boolean_value === "boolean") return raw.boolean_value;
    if (raw.type === "int" && typeof raw.integer_value === "number") return raw.integer_value;
    if (raw.type === "unicode" && typeof raw.string_value === "string") return raw.string_value;
    if (typeof raw.boolean_value === "boolean") return raw.boolean_value;
    if (typeof raw.integer_value === "number") return raw.integer_value;
    if (typeof raw.string_value === "string") return raw.string_value;
    return undefined;
  }
  return raw;
}

function resolveFeatureStateValue(
  state: ManagementFeatureState,
  feature: ManagementFeature | undefined,
  mvOptions: readonly ManagementMvOption[],
): string | boolean {
  if (feature?.type === "MULTIVARIATE" && state.multivariate_feature_state_values?.length) {
    let best: ManagementMvStateValue | undefined;
    for (const item of state.multivariate_feature_state_values) {
      if (item.percentage_allocation > 0 && (!best || item.percentage_allocation > best.percentage_allocation)) {
        best = item;
      }
    }
    if (best) {
      if (typeof best.multivariate_feature_option === "object") {
        const direct =
          best.multivariate_feature_option.string_value ?? best.multivariate_feature_option.value;
        if (direct !== undefined) return direct;
      }
      const optId = getMvOptionId(best);
      const opt = mvOptions.find((candidate) => candidate.id === optId);
      const mapped = opt ? getMvOptionStringValue(opt) : undefined;
      if (mapped !== undefined) return mapped;
    }
  }
  const raw = unwrapFeatureStateValue(state.feature_state_value);
  if (typeof raw === "string" || typeof raw === "boolean") return raw;
  if (typeof raw === "number") return String(raw);
  return (feature?.initial_value ?? false) as string | boolean;
}

function normalizeRulesForWrite(
  rules: readonly ManagementSegmentRule[],
  traitToUpdate?: string,
  nextValue?: PolicyValue,
): Array<Record<string, unknown>> {
  return rules.map((rule) => ({
    ...(rule.id !== undefined ? { id: rule.id } : {}),
    type: rule.type ?? "ALL",
    conditions: (rule.conditions ?? []).map((condition) => {
      const prop = condition.property ?? condition.property_ ?? "";
      return {
        ...(condition.id !== undefined ? { id: condition.id } : {}),
        property: prop,
        operator: condition.operator,
        value:
          traitToUpdate && prop === traitToUpdate && nextValue !== undefined
            ? String(nextValue)
            : String(condition.value),
        ...(condition.description !== undefined ? { description: condition.description } : {}),
      };
    }),
    rules: normalizeRulesForWrite(rule.rules ?? [], traitToUpdate, nextValue),
  }));
}

/**
 * Flagsmith Management API adapter. Calls are made with the agent's own
 * credentials, so Flagsmith attributes every audit-log entry to the agent.
 */
export class FlagsmithManagementPolicyStore implements PolicyStore {
  private readonly options: ManagementStoreOptions;
  private readonly fetchImpl: typeof fetch;
  private project: ManagementProject | undefined;
  private environment: ManagementEnvironment | undefined;

  constructor(options: ManagementStoreOptions) {
    this.options = options;
    this.fetchImpl = options.fetch ?? fetch;
  }

  async snapshot(): Promise<PolicySnapshot> {
    const project = await this.loadProject();
    const env = await this.loadEnvironment(project.id);
    const [rawFeatures, rawSegments, defaultStates, identityStates] = await Promise.all([
      this.fetchAllPages<ManagementFeature>(`projects/${project.id}/features/?page_size=100`),
      this.fetchAllPages<ManagementSegment>(`projects/${project.id}/segments/?page_size=100`),
      this.fetchAllPages<ManagementFeatureState>(`environments/${env.api_key}/featurestates/?page_size=100`),
      this.fetchAllPages<ManagementFeatureState>(
        `environments/${env.api_key}/featurestates/?anyIdentity=1&page_size=100`,
      ),
    ]);

    const featureById = new Map<number, ManagementFeature>(rawFeatures.map((item) => [item.id, item]));
    const mvOptionsByFeatureId = new Map<number, ManagementMvOption[]>();
    for (const feature of rawFeatures) {
      mvOptionsByFeatureId.set(feature.id, await this.getMvOptions(project.id, feature));
    }

    const features: Record<string, string | boolean> = {};
    for (const feature of rawFeatures) {
      features[feature.name] = (feature.initial_value ?? false) as string | boolean;
    }
    for (const state of defaultStates) {
      if (state.feature_segment || state.identity) continue;
      const featureId = getFeatureId(state.feature);
      const feature = featureId !== undefined ? featureById.get(featureId) : undefined;
      if (!feature) continue;
      const mvOpts = mvOptionsByFeatureId.get(feature.id) ?? [];
      features[feature.name] = resolveFeatureStateValue(state, feature, mvOpts);
    }

    const segmentsById = new Map<number, SegmentPolicyState>();
    const segments: Record<string, SegmentPolicyState> = {};
    for (const summary of rawSegments) {
      const detail = summary.rules?.length ? summary : await this.segmentDetail(project.id, summary.id);
      const ruleValues: Record<string, string | number | boolean> = {};
      for (const rule of detail.rules ?? []) {
        for (const condition of rule.conditions ?? []) {
          const prop = condition.property ?? condition.property_;
          if (prop) {
            ruleValues[prop] =
              condition.operator === "GREATER_THAN_INCLUSIVE"
                ? Number(condition.value)
                : condition.value;
          }
        }
      }
      const definedPriority = SEGMENT_DEFINITIONS.find((s) => s.name === detail.name)?.priority;
      const entry: SegmentPolicyState = {
        name: detail.name,
        priority: detail.priority ?? definedPriority ?? 1,
        ruleValues,
        overrides: {},
      };
      segments[detail.name] = entry;
      segmentsById.set(detail.id, entry);
    }

    for (const feature of rawFeatures) {
      const featureSegments = await this.fetchAllPages<ManagementFeatureSegment>(
        `features/feature-segments/?environment=${env.id}&feature=${feature.id}`,
      );
      const mvOpts = mvOptionsByFeatureId.get(feature.id) ?? [];
      for (const fs of featureSegments) {
        const segmentState = segmentsById.get(fs.segment);
        if (!segmentState) continue;
        segmentState.priority = fs.priority;
        const overrideStates = await this.fetchAllPages<ManagementFeatureState>(
          `features/featurestates/?environment=${env.id}&feature=${feature.id}&feature_segment=${fs.id}`,
        );
        const state = overrideStates[0];
        if (state) {
          segmentState.overrides[feature.name] = resolveFeatureStateValue(state, feature, mvOpts);
        }
      }
    }

    const identities: Record<string, Record<string, string | boolean>> = {};
    for (const state of identityStates) {
      const identifier =
        state.identity && typeof state.identity === "object" ? state.identity.identifier : undefined;
      if (!identifier) continue;
      const featureId = getFeatureId(state.feature);
      const feature = featureId !== undefined ? featureById.get(featureId) : undefined;
      if (!feature) continue;
      const mvOpts = mvOptionsByFeatureId.get(feature.id) ?? [];
      const identityMap = (identities[identifier] ??= {});
      identityMap[feature.name] = resolveFeatureStateValue(state, feature, mvOpts);
    }

    return {
      features,
      segments,
      identities,
    };
  }

  async apply(changes: readonly PolicyChange[]): Promise<void> {
    const project = await this.loadProject();
    const env = await this.loadEnvironment(project.id);
    const features = await this.fetchAllPages<ManagementFeature>(
      `projects/${project.id}/features/?page_size=100`,
    );
    const segments = await this.fetchAllPages<ManagementSegment>(
      `projects/${project.id}/segments/?page_size=100`,
    );

    const applied: PolicyChange[] = [];
    try {
      for (const change of changes) {
        const target = parseTarget(change.target);
        if (!target) throw new PolicyStoreError(`Unknown policy target: ${change.target}`, applied);

        if (target.kind === "feature" && target.feature) {
          const feature = features.find((item) => item.name === target.feature);
          if (!feature) throw new PolicyStoreError(`Unknown feature: ${target.feature}`, applied);
          await this.applyEnvironmentFeatureState(
            project.id,
            env.api_key,
            feature,
            change.after as string | boolean,
          );
          applied.push(change);
          continue;
        }

        if (target.kind === "identity" && target.identity && target.feature) {
          const feature = features.find((item) => item.name === target.feature);
          if (!feature) throw new PolicyStoreError(`Unknown feature: ${target.feature}`, applied);
          await this.applyIdentityOverride(
            env.api_key,
            feature,
            target.identity,
            change.after as string | boolean,
          );
          applied.push(change);
          continue;
        }

        if (!target.segment) throw new PolicyStoreError(`Unsupported target: ${change.target}`, applied);
        const segment = segments.find((item) => item.name === target.segment);
        if (!segment) throw new PolicyStoreError(`Segment not found: ${target.segment}`, applied);

        if (target.kind === "segment-rule" && target.trait) {
          const detail = await this.segmentDetail(project.id, segment.id);
          const rules = normalizeRulesForWrite(
            detail.rules ?? [],
            target.trait,
            change.after as PolicyValue,
          );
          await this.request("PATCH", `projects/${project.id}/segments/${segment.id}/`, { rules });
          applied.push(change);
          continue;
        }

        if (target.kind === "segment-override" && target.feature) {
          const feature = features.find((item) => item.name === target.feature);
          if (!feature) throw new PolicyStoreError(`Unknown feature: ${target.feature}`, applied);
          await this.applySegmentOverride(
            project.id,
            env,
            feature,
            segment,
            change.after as string | boolean,
          );
          applied.push(change);
          continue;
        }

        throw new PolicyStoreError(`Unsupported target: ${change.target}`, applied);
      }
    } catch (error) {
      if (error instanceof PolicyStoreError) throw error;
      throw new PolicyStoreError(error instanceof Error ? error.message : String(error), applied);
    }
  }

  async resetToBootstrap(): Promise<void> {
    const project = await this.loadProject();
    const env = await this.loadEnvironment(project.id);
    const [features, segments, identityStates] = await Promise.all([
      this.fetchAllPages<ManagementFeature>(`projects/${project.id}/features/?page_size=100`),
      this.fetchAllPages<ManagementSegment>(`projects/${project.id}/segments/?page_size=100`),
      this.fetchAllPages<ManagementFeatureState>(
        `environments/${env.api_key}/featurestates/?anyIdentity=1&page_size=100`,
      ),
    ]);

    for (const state of identityStates) {
      const identityId =
        typeof state.identity === "number" ? state.identity : state.identity?.id;
      if (identityId !== undefined) {
        await this.request(
          "DELETE",
          `environments/${env.api_key}/identities/${identityId}/featurestates/${state.id}/`,
        );
      }
    }

    const mvOptionsByFeatureId = new Map<number, ManagementMvOption[]>();
    for (const def of FEATURE_DEFINITIONS) {
      const feature = features.find((item) => item.name === def.name);
      if (!feature) {
        throw new PolicyStoreError(`Feature missing during policy reset: ${def.name}`);
      }
      const mvOptions = await this.getMvOptions(project.id, feature);
      mvOptionsByFeatureId.set(feature.id, mvOptions);
      await this.applyEnvironmentFeatureState(project.id, env.api_key, feature, def.default_value, mvOptions);
    }

    const segmentByName = new Map<string, ManagementSegment>();
    for (const segDef of SEGMENT_DEFINITIONS) {
      const segment = segments.find((item) => item.name === segDef.name);
      if (!segment) {
        throw new PolicyStoreError(`Segment missing during policy reset: ${segDef.name}`);
      }
      const updated = await this.request<ManagementSegment>(
        "PUT",
        `projects/${project.id}/segments/${segment.id}/`,
        {
          name: segDef.name,
          description: segDef.description,
          project: project.id,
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
        },
      );
      segmentByName.set(segDef.name, updated);
    }

    const priorityBySegmentId = new Map<number, number>();
    for (const segDef of SEGMENT_DEFINITIONS) {
      const seg = segmentByName.get(segDef.name);
      if (seg) priorityBySegmentId.set(seg.id, segDef.priority);
    }

    for (const featureDef of FEATURE_DEFINITIONS) {
      const feature = features.find((item) => item.name === featureDef.name);
      if (!feature) continue;
      const mvOptions = mvOptionsByFeatureId.get(feature.id) ?? [];

      for (const segDef of SEGMENT_DEFINITIONS) {
        const overrideVal = segDef.overrides[featureDef.name];
        if (overrideVal === undefined) continue;
        const segment = segmentByName.get(segDef.name);
        if (!segment) continue;
        await this.applySegmentOverride(project.id, env, feature, segment, overrideVal, featureDef, mvOptions);
      }

      const featureSegments = await this.fetchAllPages<ManagementFeatureSegment>(
        `features/feature-segments/?environment=${env.id}&feature=${feature.id}`,
      );
      if (featureSegments.length > 0) {
        let fallbackPriority = SEGMENT_DEFINITIONS.length + 1;
        const priorities = featureSegments.map((fs) => ({
          id: fs.id,
          priority: priorityBySegmentId.get(fs.segment) ?? fallbackPriority++,
          currentPriority: fs.priority,
        }));
        if (priorities.some((item) => item.priority !== item.currentPriority)) {
          await this.request(
            "POST",
            "features/feature-segments/update-priorities/",
            priorities.map(({ id, priority }) => ({ id, priority })),
          );
        }
      }
    }
  }

  private async applyEnvironmentFeatureState(
    projectId: number,
    envApiKey: string,
    feature: ManagementFeature,
    value: string | boolean,
    preloadedMvOptions?: ManagementMvOption[],
  ): Promise<void> {
    const statesPayload = await this.request<unknown>(
      "GET",
      `environments/${envApiKey}/featurestates/?feature=${feature.id}`,
    );
    const states = unwrapList<ManagementFeatureState>(statesPayload);
    const defaultState = states.find(
      (state) => getFeatureId(state.feature) === feature.id && !state.feature_segment && !state.identity,
    );
    if (!defaultState) {
      throw new PolicyStoreError(`Default feature state not found for feature ${feature.name}`);
    }

    let mvValues: Array<{ id?: number; multivariate_feature_option: number; percentage_allocation: number }> | undefined;
    let stateValue: string | boolean = value;
    if (feature.type === "MULTIVARIATE") {
      const mvOptions = preloadedMvOptions ?? (await this.getMvOptions(projectId, feature));
      const controlValue = feature.initial_value ?? String(value);
      const isControl = String(value) === controlValue;
      stateValue = controlValue;
      mvValues = this.buildMvValues(mvOptions, isControl ? undefined : String(value), defaultState);
    }

    await this.request("PUT", `environments/${envApiKey}/featurestates/${defaultState.id}/`, {
      feature: feature.id,
      enabled: true,
      feature_state_value: stateValue,
      ...(mvValues ? { multivariate_feature_state_values: mvValues } : {}),
    });
  }

  private async applySegmentOverride(
    projectId: number,
    env: ManagementEnvironment,
    feature: ManagementFeature,
    segment: ManagementSegment,
    value: string | boolean,
    featureDef?: FeatureDefinition,
    preloadedMvOptions?: ManagementMvOption[],
  ): Promise<void> {
    const featureSegments = await this.fetchAllPages<ManagementFeatureSegment>(
      `features/feature-segments/?environment=${env.id}&feature=${feature.id}`,
    );
    const existingFs = featureSegments.find((item) => item.segment === segment.id);
    const isMv = feature.type === "MULTIVARIATE";
    const mvOptions = isMv ? (preloadedMvOptions ?? (await this.getMvOptions(projectId, feature))) : [];
    const baseValue = isMv
      ? (featureDef?.default_value ?? feature.initial_value ?? String(value))
      : value;

    if (!existingFs) {
      const priority =
        SEGMENT_DEFINITIONS.find((item) => item.name === segment.name)?.priority ??
        segment.priority ??
        1;
      const mvValues = isMv ? this.buildMvValues(mvOptions, String(value)) : undefined;
      await this.request(
        "POST",
        `environments/${env.api_key}/features/${feature.id}/create-segment-override/`,
        {
          feature_segment: { segment: segment.id, priority },
          enabled: true,
          feature_state_value: toFeatureStateValueObj(baseValue),
          ...(mvValues ? { multivariate_feature_state_values: mvValues } : {}),
        },
      );
      return;
    }

    const overrideStates = await this.fetchAllPages<ManagementFeatureState>(
      `features/featurestates/?environment=${env.id}&feature=${feature.id}&feature_segment=${existingFs.id}`,
    );
    const existingState = overrideStates[0];
    if (!existingState) {
      throw new PolicyStoreError(
        `Feature state missing for segment override ${segment.name}:${feature.name}`,
      );
    }
    const mvValues = isMv ? this.buildMvValues(mvOptions, String(value), existingState) : undefined;
    await this.request("PUT", `features/featurestates/${existingState.id}/`, {
      feature: feature.id,
      environment: env.id,
      feature_segment: existingFs.id,
      enabled: true,
      feature_state_value: toFeatureStateValueObj(baseValue),
      ...(mvValues ? { multivariate_feature_state_values: mvValues } : {}),
    });
  }

  private async applyIdentityOverride(
    envApiKey: string,
    feature: ManagementFeature,
    identifier: string,
    value: string | boolean,
  ): Promise<void> {
    const identity = await this.ensureIdentity(envApiKey, identifier);
    const statesPayload = await this.request<unknown>(
      "GET",
      `environments/${envApiKey}/identities/${identity.id}/featurestates/`,
    );
    const states = unwrapList<ManagementFeatureState>(statesPayload);
    const existing = states.find((state) => getFeatureId(state.feature) === feature.id);

    if (existing) {
      await this.request(
        "PUT",
        `environments/${envApiKey}/identities/${identity.id}/featurestates/${existing.id}/`,
        {
          feature: feature.id,
          enabled: true,
          feature_state_value: value,
        },
      );
      return;
    }

    await this.request("POST", `environments/${envApiKey}/identities/${identity.id}/featurestates/`, {
      feature: feature.id,
      enabled: true,
      feature_state_value: value,
    });
  }

  private async ensureIdentity(envApiKey: string, identifier: string): Promise<ManagementIdentity> {
    const search = await this.fetchAllPages<ManagementIdentity>(
      `environments/${envApiKey}/identities/?q=${encodeURIComponent(identifier)}`,
    );
    const existing = search.find((item) => item.identifier === identifier);
    if (existing) return existing;

    try {
      return await this.request<ManagementIdentity>("POST", `environments/${envApiKey}/identities/`, {
        identifier,
      });
    } catch (error) {
      const retrySearch = await this.fetchAllPages<ManagementIdentity>(
        `environments/${envApiKey}/identities/?q=${encodeURIComponent(identifier)}`,
      );
      const found = retrySearch.find((item) => item.identifier === identifier);
      if (found) return found;
      throw error;
    }
  }

  private buildMvValues(
    mvOptions: readonly ManagementMvOption[],
    activeValue: string | undefined,
    existingState?: ManagementFeatureState,
  ): Array<{ id?: number; multivariate_feature_option: number; percentage_allocation: number }> {
    const existingByOpt = new Map<number, number>();
    for (const item of existingState?.multivariate_feature_state_values ?? []) {
      if (item.id !== undefined) {
        existingByOpt.set(getMvOptionId(item), item.id);
      }
    }
    return mvOptions.map((opt) => ({
      ...(existingByOpt.has(opt.id) ? { id: existingByOpt.get(opt.id) } : {}),
      multivariate_feature_option: opt.id,
      percentage_allocation:
        activeValue !== undefined && getMvOptionStringValue(opt) === activeValue ? 100 : 0,
    }));
  }

  private async getMvOptions(
    projectId: number,
    feature: ManagementFeature,
  ): Promise<ManagementMvOption[]> {
    if (feature.type !== "MULTIVARIATE") return [];
    if (feature.multivariate_options && feature.multivariate_options.length > 0) {
      return feature.multivariate_options;
    }
    return await this.fetchAllPages<ManagementMvOption>(
      `projects/${projectId}/features/${feature.id}/mv-options/`,
    );
  }

  private async loadProject(): Promise<ManagementProject> {
    if (this.project) return this.project;
    if (this.options.projectId) {
      const project = await this.request<ManagementProject>("GET", `projects/${this.options.projectId}/`);
      this.project = project;
      return project;
    }
    const projects = await this.fetchAllPages<ManagementProject>("projects/?page_size=100");
    const name = this.options.projectName ?? MORPHFLAG_PROJECT_NAME;
    const project = projects.find((item) => item.name === name);
    if (!project) throw new PolicyStoreError(`Project not found: ${name}`);
    this.project = project;
    return project;
  }

  private async loadEnvironment(projectId: number): Promise<ManagementEnvironment> {
    if (this.environment) return this.environment;
    if (this.options.environmentApiKey) {
      const env = await this.request<ManagementEnvironment>(
        "GET",
        `environments/${this.options.environmentApiKey}/`,
      );
      this.environment = env;
      return env;
    }
    const environments = await this.fetchAllPages<ManagementEnvironment>(
      `environments/?project=${projectId}`,
    );
    const match = this.options.environmentId
      ? environments.find((item) => item.id === this.options.environmentId)
      : (environments.find((item) => item.name === (this.options.envName ?? MORPHFLAG_ENV_NAME)) ??
        environments[0]);
    if (!match) {
      throw new PolicyStoreError(
        `Environment not found for project ${projectId}: ${this.options.envName ?? this.options.environmentId ?? MORPHFLAG_ENV_NAME}`,
      );
    }
    this.environment = match;
    return match;
  }

  private async segmentDetail(projectId: number, id: number): Promise<ManagementSegment> {
    return this.request<ManagementSegment>("GET", `projects/${projectId}/segments/${id}/`);
  }

  private async fetchAllPages<T>(initialPath: string): Promise<T[]> {
    const baseOrigin = new URL(
      this.options.baseUrl.endsWith("/") ? this.options.baseUrl : `${this.options.baseUrl}/`,
    ).origin;
    const all: T[] = [];
    let nextPath: string | null = initialPath;
    while (nextPath) {
      const page: unknown = await this.request("GET", nextPath);
      if (Array.isArray(page)) {
        all.push(...(page as T[]));
        break;
      }
      all.push(...unwrapList<T>(page));
      const rawNext =
        page && typeof page === "object" && "next" in page
          ? (page as { next?: string | null }).next
          : null;
      if (rawNext && typeof rawNext === "string") {
        const parsed = new URL(rawNext, baseOrigin);
        nextPath = new URL(`${parsed.pathname}${parsed.search}`, baseOrigin).toString();
      } else {
        nextPath = null;
      }
    }
    return all;
  }

  private async request<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
    const maxTries = method === "GET" ? 2 : 1;
    let lastError: unknown;
    for (let attempt = 1; attempt <= maxTries; attempt += 1) {
      try {
        return await this.requestOnce<T>(method, path, body);
      } catch (error) {
        lastError = error;
        if (error instanceof PolicyStoreError || attempt >= maxTries) {
          throw error;
        }
      }
    }
    throw lastError;
  }

  private async requestOnce<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
    const base = this.options.baseUrl.endsWith("/") ? this.options.baseUrl : `${this.options.baseUrl}/`;
    const url =
      path.startsWith("http://") || path.startsWith("https://") ? path : new URL(path, base).toString();
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.options.timeoutMs ?? 5000);
    timeout.unref?.();
    try {
      const response = await this.fetchImpl(url, {
        method,
        headers: {
          Authorization: `Api-Key ${this.options.adminToken}`,
          "content-type": "application/json",
          accept: "application/json",
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      if (!response.ok) {
        const text = await response.text().catch(() => "");
        throw new PolicyStoreError(
          `Flagsmith Management API ${method} ${path} failed with ${response.status}: ${text.slice(0, 300)}`,
        );
      }
      if (response.status === 204) return undefined as T;
      const text = await response.text();
      return (text ? JSON.parse(text) : undefined) as T;
    } finally {
      clearTimeout(timeout);
    }
  }
}
