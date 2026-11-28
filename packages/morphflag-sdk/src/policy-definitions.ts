/**
 * Single source of truth for the MorphFlag Flagsmith schema.
 *
 * The bootstrap script, the Local Evaluation smoke test, and the in-process
 * fixture used by tests all read these definitions. Segment thresholds live
 * here and nowhere else in the codebase.
 */

export const MORPHFLAG_PROJECT_NAME = "MorphFlag";
export const MORPHFLAG_ENV_NAME = "Development";

export type FeatureType = "STANDARD" | "MULTIVARIATE";

export interface FeatureVariantDefinition {
  value: string;
  weight: number;
}

export interface FeatureDefinition {
  name: string;
  type: FeatureType;
  description: string;
  default_value: string | boolean;
  variants: FeatureVariantDefinition[];
}

export interface SegmentRuleDefinition {
  traitKey: string;
  operator: "EQUAL" | "GREATER_THAN_INCLUSIVE";
  value: string;
}

export interface SegmentDefinition {
  name: string;
  description: string;
  priority: number;
  rules: SegmentRuleDefinition[];
  /** Feature name to stringified/boolean override value. */
  overrides: Record<string, string | boolean>;
}

export const DEFAULT_MTD_POLICY_CONFIG_JSON = JSON.stringify({
  jitter_ms: 0,
  schema_noise: false,
  canary_seed: "v1",
  log_payloads: false,
});

export const CANARY_SEGMENT_POLICY_CONFIG_JSON = JSON.stringify({
  jitter_ms: 180,
  schema_noise: true,
  canary_seed: "trap_alpha",
  log_payloads: true,
});

export const SUSPECT_SEGMENT_POLICY_CONFIG_JSON = JSON.stringify({
  jitter_ms: 120,
  schema_noise: true,
});

export const DEFENSE_MODE_VARIANTS = ["production", "mutate", "honeypot", "quarantine"] as const;

/**
 * Blue-Team classification and mutation bounds. They live beside the Segment
 * definitions so no other module embeds a policy threshold literal.
 */
export const WORM_DEPTH_THRESHOLD = 2;
export const SWARM_THRESHOLD_STEP_MAX = 0.05;
export const SWARM_THRESHOLD_FLOOR = 0.3;
export const HIGH_SWARM_THRESHOLD_FLOOR = 0.5;
export const SWARM_THRESHOLD_MIN_GAP = 0.2;

export const FEATURE_DEFINITIONS: readonly FeatureDefinition[] = [
  {
    name: "defense_mode",
    type: "MULTIVARIATE",
    description: "MorphFlag defense tier resolved from live swarm traits.",
    default_value: "production",
    variants: DEFENSE_MODE_VARIANTS.map((value) => ({
      value,
      weight: value === "production" ? 100 : 0,
    })),
  },
  {
    name: "mtd_policy_config",
    type: "STANDARD",
    description: "Moving-target defense Remote Config: jitter, schema noise, canary seed.",
    default_value: DEFAULT_MTD_POLICY_CONFIG_JSON,
    variants: [],
  },
  {
    name: "allow_lateral_exec",
    type: "STANDARD",
    description: "East-west agent execution kill-switch.",
    default_value: true,
    variants: [],
  },
  {
    name: "canary_exfil_trap",
    type: "STANDARD",
    description: "Enables canary-token exfiltration detection.",
    default_value: true,
    variants: [],
  },
] as const;

export const SEGMENT_DEFINITIONS: readonly SegmentDefinition[] = [
  {
    name: "Confirmed_Swarm_Canary_Hit",
    description: "A canary token was reused, echoed, or exfiltrated.",
    priority: 1,
    rules: [{ traitKey: "canary_triggered", operator: "EQUAL", value: "true" }],
    overrides: {
      defense_mode: "honeypot",
      mtd_policy_config: CANARY_SEGMENT_POLICY_CONFIG_JSON,
    },
  },
  {
    name: "Worm_Propagation_Detected",
    description: "East-west prompt-worm lineage reached the configured depth.",
    priority: 2,
    rules: [{ traitKey: "worm_hop_depth", operator: "GREATER_THAN_INCLUSIVE", value: "2" }],
    overrides: {
      allow_lateral_exec: false,
      defense_mode: "quarantine",
    },
  },
  {
    name: "High_Confidence_Swarm",
    description: "Coordinated swarm confidence is high.",
    priority: 3,
    rules: [{ traitKey: "swarm_score", operator: "GREATER_THAN_INCLUSIVE", value: "0.72" }],
    overrides: {
      defense_mode: "honeypot",
    },
  },
  {
    name: "Suspect_Moving_Target",
    description: "Coordinated behaviour is suspected; apply silent mutation.",
    priority: 4,
    rules: [{ traitKey: "swarm_score", operator: "GREATER_THAN_INCLUSIVE", value: "0.40" }],
    overrides: {
      defense_mode: "mutate",
      mtd_policy_config: SUSPECT_SEGMENT_POLICY_CONFIG_JSON,
    },
  },
] as const;

export function featureByName(name: string): FeatureDefinition | undefined {
  return FEATURE_DEFINITIONS.find((feature) => feature.name === name);
}

export function segmentByName(name: string): SegmentDefinition | undefined {
  return SEGMENT_DEFINITIONS.find((segment) => segment.name === name);
}

// ---------------------------------------------------------------------------
// Environment Document fixture (same definitions, Flagsmith wire format)
// ---------------------------------------------------------------------------

export interface EnvironmentDocumentFeatureState {
  id: number;
  feature: { id: number; name: string; type: FeatureType };
  enabled: boolean;
  feature_state_value: string | boolean;
  django_id: number;
  featurestate_uuid: string;
  multivariate_feature_state_values: Array<{
    id: number;
    percentage_allocation: number;
    multivariate_feature_option: { id: number; value: string };
    mv_fs_value_uuid: string;
  }>;
  feature_segment?: { priority: number };
}

export interface EnvironmentDocumentSegment {
  id: number;
  name: string;
  rules: Array<{
    type: "ALL";
    conditions: Array<{ operator: string; value: string; property_: string }>;
    rules: never[];
  }>;
  feature_states: EnvironmentDocumentFeatureState[];
}

export interface EnvironmentDocument {
  id: number;
  api_key: string;
  name: string;
  project: {
    id: number;
    name: string;
    hide_disabled_flags: boolean;
    organisation: {
      id: number;
      name: string;
      feature_analytics: boolean;
      stop_serving_flags: boolean;
      persist_trait_data: boolean;
    };
    segments: EnvironmentDocumentSegment[];
  };
  feature_states: EnvironmentDocumentFeatureState[];
  identity_overrides: never[];
}

function uuidFor(kind: string, id: number): string {
  const tail = id.toString(16).padStart(12, "0");
  return `00000000-0000-4000-8000-${tail}${kind.length % 10}`.slice(0, 36);
}

function buildFeatureState(
  feature: FeatureDefinition,
  featureId: number,
  stateId: number,
  value: string | boolean,
  priority?: number,
): EnvironmentDocumentFeatureState {
  const variantValue = typeof value === "string" ? value : undefined;
  return {
    id: stateId,
    feature: { id: featureId, name: feature.name, type: feature.type },
    enabled: true,
    feature_state_value: value,
    django_id: stateId,
    featurestate_uuid: uuidFor(feature.name, stateId),
    multivariate_feature_state_values:
      feature.type === "MULTIVARIATE"
        ? feature.variants.map((variant, index) => ({
            id: index + 1,
            percentage_allocation: variant.value === variantValue ? 100 : 0,
            multivariate_feature_option: { id: index + 1, value: variant.value },
            mv_fs_value_uuid: uuidFor(`${feature.name}-variant`, index + 1),
          }))
        : [],
    ...(priority === undefined ? {} : { feature_segment: { priority } }),
  };
}

/**
 * Build a complete Flagsmith Environment Document from the same definitions
 * used by the bootstrap script. The document is accepted by the real
 * flagsmith-nodejs engine, so property and integration tests never need a
 * second implementation of the policy.
 */
export function buildEnvironmentDocument(options?: {
  environmentKey?: string;
  projectId?: number;
  environmentId?: number;
}): EnvironmentDocument {
  const environmentKey = options?.environmentKey ?? "ser.morphflag-fixture-key";
  const projectId = options?.projectId ?? 1;
  const environmentId = options?.environmentId ?? 1;

  const featureStates = FEATURE_DEFINITIONS.map((feature, index) =>
    buildFeatureState(feature, index + 1, index + 1, feature.default_value),
  );

  const segments: EnvironmentDocumentSegment[] = SEGMENT_DEFINITIONS.map((segment, segmentIndex) => {
    const overrideStates: EnvironmentDocumentFeatureState[] = [];
    for (const [featureName, overrideValue] of Object.entries(segment.overrides)) {
      const feature = featureByName(featureName);
      if (!feature) {
        throw new Error(`Unknown feature in segment definition: ${featureName}`);
      }
      const featureId = FEATURE_DEFINITIONS.findIndex((f) => f.name === featureName) + 1;
      const stateId = 1000 + segmentIndex * 10 + featureId;
      overrideStates.push(buildFeatureState(feature, featureId, stateId, overrideValue, segment.priority));
    }
    return {
      id: segmentIndex + 1,
      name: segment.name,
      rules: segment.rules.map((rule) => ({
        type: "ALL" as const,
        conditions: [{ operator: rule.operator, value: rule.value, property_: rule.traitKey }],
        rules: [] as never[],
      })),
      feature_states: overrideStates,
    };
  });

  return {
    id: environmentId,
    api_key: environmentKey,
    name: MORPHFLAG_ENV_NAME,
    project: {
      id: projectId,
      name: MORPHFLAG_PROJECT_NAME,
      hide_disabled_flags: false,
      organisation: {
        id: 1,
        name: "MorphFlag",
        feature_analytics: false,
        stop_serving_flags: false,
        persist_trait_data: false,
      },
      segments,
    },
    feature_states: featureStates,
    identity_overrides: [],
  };
}
