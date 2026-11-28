import { Flagsmith, type Flags, type FlagsmithConfig } from "flagsmith-nodejs";
import {
  AllowLateralExec,
  CanaryExfilTrap,
  DefenseMode,
  DefaultResolvedPolicy,
  MtdPolicyConfig,
  type LiveTraits,
  type ResolvedPolicy,
} from "./schemas.js";
import { safeEmit, type TelemetrySink } from "./telemetry.js";

/** Minimal surface of the Flagsmith server-side client used by the resolver. */
export interface FlagsLike {
  getFeatureValue(featureName: string): unknown;
  isFeatureEnabled(featureName: string): boolean;
}

export interface FlagsmithLike {
  getIdentityFlags(
    identifier: string,
    traits?: Record<string, string | number | boolean | null>,
  ): Promise<FlagsLike>;
  getEnvironmentFlags?(): Promise<FlagsLike>;
  updateEnvironment?(): Promise<void>;
  close?(): Promise<void>;
}

export interface PolicyResolverOptions {
  environmentKey: string;
  apiUrl?: string;
  /** Clamped to the required 2..3 second Local Evaluation polling interval. */
  refreshIntervalSeconds?: number;
  telemetry?: TelemetrySink;
  flagsmithClient?: FlagsmithLike;
}

const REFRESH_TIMEOUT_MS = 4000;
const DEFAULT_API_URL = "http://localhost:8000/api/v1/";

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function parseMtdPolicyValue(raw: unknown): unknown {
  if (typeof raw === "string") {
    try {
      return JSON.parse(raw) as unknown;
    } catch {
      return raw;
    }
  }
  return raw;
}

function createFlagsmithClient(
  environmentKey: string,
  apiUrl: string,
  refreshIntervalSeconds: number,
): FlagsmithLike {
  const config: FlagsmithConfig = {
    environmentKey,
    apiUrl,
    enableLocalEvaluation: true,
    environmentRefreshIntervalSeconds: refreshIntervalSeconds,
    requestTimeoutSeconds: 4,
    retries: 0,
    enableAnalytics: false,
  };
  return new Flagsmith(config) as unknown as FlagsmithLike;
}

/**
 * Wraps flagsmith-nodejs in Local Evaluation Mode. Contains no trait
 * thresholds and no tier-selection logic: it only validates the values that
 * Flagsmith resolved and applies documented defaults on failure.
 */
export class PolicyResolver {
  readonly refreshIntervalSeconds: number;
  private readonly client: FlagsmithLike;
  private readonly telemetry?: TelemetrySink;

  constructor(options: PolicyResolverOptions) {
    this.refreshIntervalSeconds = Math.min(3, Math.max(2, options.refreshIntervalSeconds ?? 3));
    this.telemetry = options.telemetry;
    this.client =
      options.flagsmithClient ??
      createFlagsmithClient(
        options.environmentKey,
        options.apiUrl ?? process.env.FLAGSMITH_API_URL ?? DEFAULT_API_URL,
        this.refreshIntervalSeconds,
      );
  }

  /** Wait for the initial Environment Document, with a hard deadline. */
  async ready(timeoutMs = 10_000): Promise<void> {
    const load = async (): Promise<void> => {
      if (this.client.getEnvironmentFlags) {
        await this.client.getEnvironmentFlags();
        return;
      }
      if (this.client.updateEnvironment) {
        await this.client.updateEnvironment();
        return;
      }
      await this.client.getIdentityFlags("__morphflag_warmup__", {});
    };
    await withTimeout(load(), timeoutMs, "Flagsmith initial Environment Document fetch timed out");
  }

  /**
   * Resolve the four flags for one identity. Any validation or evaluation
   * failure fails open to the documented defaults and is reported.
   */
  async resolve(identityId: string, traits: LiveTraits): Promise<ResolvedPolicy> {
    let flags: FlagsLike;
    try {
      flags = await this.client.getIdentityFlags(identityId, {
        swarm_score: traits.swarm_score,
        cluster_sync_index: traits.cluster_sync_index,
        exfil_slice_entropy: traits.exfil_slice_entropy,
        worm_hop_depth: traits.worm_hop_depth,
        canary_triggered: traits.canary_triggered,
      });
    } catch (error) {
      safeEmit(this.telemetry, {
        type: "evaluation_failed",
        ts: Date.now(),
        identityId,
        reason: errorMessage(error),
      });
      return { ...DefaultResolvedPolicy, mtd_policy_config: { ...DefaultResolvedPolicy.mtd_policy_config } };
    }

    const defenseMode = this.validateFlag(
      "defense_mode",
      flags.getFeatureValue("defense_mode"),
      DefenseMode,
      DefaultResolvedPolicy.defense_mode,
      identityId,
    );
    const allowLateralExec = this.validateFlag(
      "allow_lateral_exec",
      flags.getFeatureValue("allow_lateral_exec"),
      AllowLateralExec,
      DefaultResolvedPolicy.allow_lateral_exec,
      identityId,
    );
    const mtdPolicyConfig = this.validateFlag(
      "mtd_policy_config",
      parseMtdPolicyValue(flags.getFeatureValue("mtd_policy_config")),
      MtdPolicyConfig,
      { ...DefaultResolvedPolicy.mtd_policy_config },
      identityId,
    );
    const canaryExfilTrap = this.validateFlag(
      "canary_exfil_trap",
      flags.getFeatureValue("canary_exfil_trap"),
      CanaryExfilTrap,
      DefaultResolvedPolicy.canary_exfil_trap,
      identityId,
    );

    return {
      defense_mode: defenseMode,
      allow_lateral_exec: allowLateralExec,
      mtd_policy_config: mtdPolicyConfig,
      canary_exfil_trap: canaryExfilTrap,
    };
  }

  /**
   * Forced re-fetch used by /internal/refresh-flags. The SDK keeps the last
   * good document when this rejects; we also report refresh_failed.
   */
  async refresh(): Promise<void> {
    try {
      if (this.client.updateEnvironment) {
        await withTimeout(
          this.client.updateEnvironment(),
          REFRESH_TIMEOUT_MS,
          "Flagsmith Environment Document refresh timed out",
        );
        return;
      }
      await withTimeout(
        this.client.getIdentityFlags("__morphflag_refresh__", {}),
        REFRESH_TIMEOUT_MS,
        "Flagsmith Environment Document refresh timed out",
      );
    } catch (error) {
      safeEmit(this.telemetry, {
        type: "refresh_failed",
        ts: Date.now(),
        reason: errorMessage(error),
      });
      throw error;
    }
  }

  async close(): Promise<void> {
    await this.client.close?.();
  }

  private validateFlag<T>(
    flag: string,
    raw: unknown,
    schema: {
      safeParse(value: unknown):
        | { success: true; data: T }
        | { success: false; error: { issues: Array<{ message: string }> } };
    },
    fallback: T,
    identityId: string,
  ): T {
    const parsed = schema.safeParse(raw);
    if (parsed.success) return parsed.data;
    safeEmit(this.telemetry, {
      type: "flag_validation_failed",
      ts: Date.now(),
      identityId,
      flag,
    });
    return fallback;
  }
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, message: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(message)), timeoutMs);
    timer.unref?.();
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(error instanceof Error ? error : new Error(String(error)));
      },
    );
  });
}

export type { Flags };
