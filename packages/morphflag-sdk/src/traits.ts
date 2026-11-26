import type { CanaryMatch } from "./canary-tripwire.js";
import type { LiveTraits } from "./schemas.js";

/**
 * A single request as observed by the Swarm Correlator. `hopDepthRaw` keeps
 * the raw header so malformed values are handled tolerantly downstream.
 */
export interface RequestObservation {
  t: number;
  identityId: string;
  endpoint: string;
  method: string;
  path: string;
  offset?: number;
  limit?: number;
  traceOrigin?: string;
  hopDepthRaw?: string;
  payload?: string;
  status?: number;
  route?: string;
}

export interface TraitProvider {
  observe(observation: RequestObservation): void;
  getTraits(identityId: string, now: number): LiveTraits;
  markCanary?(clusterId: string | undefined, identityId: string, match: CanaryMatch): void;
  clusterOf?(identityId: string): string | undefined;
}
