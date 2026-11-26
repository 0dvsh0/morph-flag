import type { RequestObservation } from "@morphflag/sdk";
import { fnv1a32 } from "@morphflag/sdk";

/**
 * Pure signal-shaping functions for the Swarm Correlator. None of these are
 * policy decisions: they only turn the last 30 seconds of observations into
 * the five live traits. Defense thresholds live in Flagsmith Segments.
 */

export const WINDOW_MS = 30_000;
export const SYNC_WINDOW_MS = 2_000;
export const EDGE_COS = 0.8;
export const EDGE_TIGHT = 0.5;
export const TOP_K = 5;
export const PAYLOAD_SIMILARITY = 0.8;

export function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(1, Math.max(0, value));
}

export function evictOlder(
  observations: readonly RequestObservation[],
  now: number,
  windowMs = WINDOW_MS,
): RequestObservation[] {
  return observations.filter((observation) => observation.t >= now - windowMs && observation.t <= now);
}

export function endpointVector(observations: readonly RequestObservation[]): Map<string, number> {
  const vector = new Map<string, number>();
  for (const observation of observations) {
    vector.set(observation.endpoint, (vector.get(observation.endpoint) ?? 0) + 1);
  }
  return vector;
}

export function vectorNorm(vector: ReadonlyMap<string, number>): number {
  let sum = 0;
  for (const value of vector.values()) sum += value * value;
  return Math.sqrt(sum);
}

export function cosineSimilarity(a: ReadonlyMap<string, number>, b: ReadonlyMap<string, number>): number {
  const normA = vectorNorm(a);
  const normB = vectorNorm(b);
  if (normA === 0 || normB === 0) return 0;
  let dot = 0;
  const [small, large] = a.size <= b.size ? [a, b] : [b, a];
  for (const [key, value] of small) {
    const other = large.get(key);
    if (other !== undefined) dot += value * other;
  }
  return clamp01(dot / (normA * normB));
}

/** Mean tightness of i's requests against the nearest request of any other identity. */
export function clusterTightness(
  identityObservations: readonly RequestObservation[],
  otherObservations: readonly RequestObservation[],
  syncWindowMs = SYNC_WINDOW_MS,
): number {
  if (identityObservations.length === 0 || otherObservations.length === 0) return 0;
  const otherTimes = otherObservations.map((observation) => observation.t).sort((a, b) => a - b);
  let total = 0;
  for (const observation of identityObservations) {
    let nearest = Number.POSITIVE_INFINITY;
    for (const time of otherTimes) {
      const gap = Math.abs(time - observation.t);
      if (gap < nearest) nearest = gap;
      if (nearest === 0) break;
    }
    total += Math.max(0, 1 - nearest / syncWindowMs);
  }
  return clamp01(total / identityObservations.length);
}

export function groupByIdentity(
  observations: readonly RequestObservation[],
): Map<string, RequestObservation[]> {
  const groups = new Map<string, RequestObservation[]>();
  for (const observation of observations) {
    const list = groups.get(observation.identityId) ?? [];
    list.push(observation);
    groups.set(observation.identityId, list);
  }
  return groups;
}

export function pairTightness(
  a: readonly RequestObservation[],
  b: readonly RequestObservation[],
  syncWindowMs = SYNC_WINDOW_MS,
): number {
  const forward = clusterTightness(a, b, syncWindowMs);
  const backward = clusterTightness(b, a, syncWindowMs);
  return clamp01(Math.sqrt(forward * backward));
}

export function swarmScore(observations: readonly RequestObservation[], identityId: string): number {
  const groups = groupByIdentity(observations);
  const own = groups.get(identityId);
  if (!own || own.length === 0) return 0;
  const ownVector = endpointVector(own);
  const similarities: number[] = [];
  for (const [otherId, otherObservations] of groups) {
    if (otherId === identityId || otherObservations.length === 0) continue;
    const similarity = cosineSimilarity(ownVector, endpointVector(otherObservations));
    const tight = pairTightness(own, otherObservations);
    similarities.push(similarity * tight);
  }
  if (similarities.length === 0) return 0;
  similarities.sort((a, b) => b - a);
  const top = similarities.slice(0, TOP_K);
  const meanSimilarity = top.reduce((sum, value) => sum + value, 0) / top.length;
  return clamp01(meanSimilarity);
}

interface Interval {
  start: number;
  end: number;
  identityId: string;
}

function sliceIntervals(observations: readonly RequestObservation[]): Interval[] {
  const intervals: Interval[] = [];
  for (const observation of observations) {
    if (observation.offset === undefined) continue;
    const limit = observation.limit ?? 1;
    if (limit <= 0) continue;
    intervals.push({
      start: observation.offset,
      end: observation.offset + limit,
      identityId: observation.identityId,
    });
  }
  return intervals;
}

function mergeIntervals(intervals: readonly Interval[]): Array<{ start: number; end: number }> {
  const sorted = [...intervals].sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: Array<{ start: number; end: number }> = [];
  for (const interval of sorted) {
    const last = merged[merged.length - 1];
    if (!last || interval.start > last.end) {
      merged.push({ start: interval.start, end: interval.end });
    } else if (interval.end > last.end) {
      last.end = interval.end;
    }
  }
  return merged;
}

export function exfilSliceEntropy(observations: readonly RequestObservation[]): number {
  const intervals = sliceIntervals(observations);
  const identities = new Set(intervals.map((interval) => interval.identityId));
  if (identities.size < 2 || intervals.length < 2) return 0;

  const merged = mergeIntervals(intervals);
  const unionLength = merged.reduce((sum, interval) => sum + (interval.end - interval.start), 0);
  const sumLength = intervals.reduce((sum, interval) => sum + (interval.end - interval.start), 0);
  if (unionLength <= 0 || sumLength <= 0) return 0;
  const minStart = Math.min(...intervals.map((interval) => interval.start));
  const maxEnd = Math.max(...intervals.map((interval) => interval.end));
  const span = maxEnd - minStart;
  if (span <= 0) return 0;

  const disjointness = clamp01(unionLength / sumLength);
  const contiguity = clamp01(unionLength / span);

  const covered = new Map<string, number>();
  for (const interval of intervals) {
    covered.set(interval.identityId, (covered.get(interval.identityId) ?? 0) + (interval.end - interval.start));
  }
  let sumSquares = 0;
  for (const value of covered.values()) {
    const share = value / sumLength;
    sumSquares += share * share;
  }
  const n = identities.size;
  const rawSpread = 1 - sumSquares;
  const normalizer = n > 1 ? 1 - 1 / n : 1;
  const normalizedSpread = normalizer > 0 ? clamp01(rawSpread / normalizer) : 0;

  return clamp01(disjointness * contiguity * normalizedSpread);
}

export function parseHopDepth(raw: unknown): number | undefined {
  if (typeof raw === "number") {
    return Number.isInteger(raw) && raw >= 0 && raw <= 64 ? raw : undefined;
  }
  if (typeof raw !== "string" || raw.trim() === "") return undefined;
  if (!/^\d+$/.test(raw.trim())) return undefined;
  const parsed = Number(raw);
  return Number.isInteger(parsed) && parsed >= 0 && parsed <= 64 ? parsed : undefined;
}

export function characterNgrams(value: string, n = 3): Set<string> {
  const normalized = value.toLowerCase().replace(/\s+/g, " ").trim();
  const grams = new Set<string>();
  if (normalized.length === 0) return grams;
  if (normalized.length <= n) {
    grams.add(normalized);
    return grams;
  }
  for (let i = 0; i <= normalized.length - n; i += 1) {
    grams.add(normalized.slice(i, i + n));
  }
  return grams;
}

export function jaccard(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  const [small, large] = a.size <= b.size ? [a, b] : [b, a];
  for (const value of small) {
    if (large.has(value)) intersection += 1;
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

export function wormHopDepth(
  observations: readonly RequestObservation[],
  current: RequestObservation,
): number {
  const validLineage = parseHopDepth(current.hopDepthRaw);
  let lineageDepth = validLineage ?? 0;

  if (validLineage === undefined && current.traceOrigin && current.traceOrigin.trim() !== "") {
    const sameOrigin = observations.filter(
      (observation) => observation.traceOrigin === current.traceOrigin && observation.t <= current.t,
    );
    lineageDepth = sameOrigin.length;
  }

  const withPayload = observations
    .filter((observation) => typeof observation.payload === "string" && observation.payload.length > 0)
    .sort((a, b) => a.t - b.t);
  const currentIndex = withPayload.findIndex(
    (observation) =>
      observation.identityId === current.identityId &&
      observation.t === current.t &&
      observation.endpoint === current.endpoint,
  );

  let similarityDepth = 0;
  if (currentIndex >= 0) {
    const grams = withPayload.map((observation) => characterNgrams(observation.payload ?? ""));
    const dp = new Array<number>(withPayload.length).fill(1);
    for (let i = 0; i <= currentIndex; i += 1) {
      for (let j = 0; j < i; j += 1) {
        const left = grams[j];
        const right = grams[i];
        if (left && right && jaccard(left, right) >= PAYLOAD_SIMILARITY) {
          dp[i] = Math.max(dp[i] ?? 1, (dp[j] ?? 1) + 1);
        }
      }
    }
    similarityDepth = Math.max(0, (dp[currentIndex] ?? 1) - 1);
  }

  return Math.min(64, Math.max(0, Math.max(lineageDepth, similarityDepth)));
}

export interface ClusterResult {
  identityToCluster: Map<string, string>;
  clusters: Map<string, string[]>;
}

/**
 * Connected components over the identity graph, with stable ids inherited
 * from the previous evaluation by largest member overlap.
 */
export function buildClusters(
  observations: readonly RequestObservation[],
  previous: ReadonlyMap<string, string>,
  now: number,
): ClusterResult {
  const groups = groupByIdentity(observations);
  const identities = [...groups.keys()].sort();
  const adjacency = new Map<string, Set<string>>();
  for (const identity of identities) adjacency.set(identity, new Set());

  for (let i = 0; i < identities.length; i += 1) {
    const a = identities[i];
    if (!a) continue;
    const aObs = groups.get(a) ?? [];
    const aVector = endpointVector(aObs);
    for (let j = i + 1; j < identities.length; j += 1) {
      const b = identities[j];
      if (!b) continue;
      const bObs = groups.get(b) ?? [];
      const cosine = cosineSimilarity(aVector, endpointVector(bObs));
      if (cosine < EDGE_COS) continue;
      const tight = pairTightness(aObs, bObs);
      if (tight < EDGE_TIGHT) continue;
      adjacency.get(a)?.add(b);
      adjacency.get(b)?.add(a);
    }
  }

  const visited = new Set<string>();
  const components: string[][] = [];
  for (const identity of identities) {
    if (visited.has(identity)) continue;
    const stack = [identity];
    const component: string[] = [];
    visited.add(identity);
    while (stack.length > 0) {
      const current = stack.pop();
      if (!current) continue;
      component.push(current);
      for (const neighbor of adjacency.get(current) ?? []) {
        if (!visited.has(neighbor)) {
          visited.add(neighbor);
          stack.push(neighbor);
        }
      }
    }
    if (component.length >= 2) components.push(component.sort());
  }

  const previousClusters = new Map<string, Set<string>>();
  for (const [identity, clusterId] of previous) {
    const members = previousClusters.get(clusterId) ?? new Set<string>();
    members.add(identity);
    previousClusters.set(clusterId, members);
  }

  const identityToCluster = new Map<string, string>();
  const clusters = new Map<string, string[]>();
  const used = new Set<string>();

  const ranked = components
    .map((component) => {
      let bestId: string | undefined;
      let bestOverlap = 0;
      for (const [clusterId, members] of previousClusters) {
        if (used.has(clusterId)) continue;
        const overlap = component.filter((identity) => members.has(identity)).length;
        if (overlap > bestOverlap) {
          bestOverlap = overlap;
          bestId = clusterId;
        }
      }
      return { component, bestId, bestOverlap };
    })
    .sort((a, b) => b.bestOverlap - a.bestOverlap || b.component.length - a.component.length);

  for (const { component, bestId, bestOverlap } of ranked) {
    let clusterId: string;
    if (bestId && bestOverlap > 0 && !used.has(bestId)) {
      clusterId = bestId;
    } else {
      clusterId = `cl_${fnv1a32(`${component[0] ?? "unknown"}|${now}`).toString(16)}`;
    }
    used.add(clusterId);
    clusters.set(clusterId, component);
    for (const identity of component) identityToCluster.set(identity, clusterId);
  }

  return { identityToCluster, clusters };
}

export function clusterSyncIndex(
  identityId: string,
  observations: readonly RequestObservation[],
  identityToCluster: ReadonlyMap<string, string>,
  clusters: ReadonlyMap<string, readonly string[]>,
): number {
  const clusterId = identityToCluster.get(identityId);
  if (!clusterId) return 0;
  const members = clusters.get(clusterId);
  if (!members || members.length < 2) return 0;
  const groups = groupByIdentity(observations);
  const own = groups.get(identityId) ?? [];
  let total = 0;
  let count = 0;
  for (const member of members) {
    if (member === identityId) continue;
    const other = groups.get(member) ?? [];
    total += pairTightness(own, other);
    count += 1;
  }
  return count === 0 ? 0 : clamp01(total / count);
}

export function rangesAreComplementary(observations: readonly RequestObservation[]): boolean {
  const intervals = sliceIntervals(observations);
  const identities = new Set(intervals.map((interval) => interval.identityId));
  if (identities.size < 2 || intervals.length < 2) return false;
  const merged = mergeIntervals(intervals);
  const unionLength = merged.reduce((sum, interval) => sum + (interval.end - interval.start), 0);
  const sumLength = intervals.reduce((sum, interval) => sum + (interval.end - interval.start), 0);
  if (sumLength === 0) return false;
  const span = Math.max(...intervals.map((interval) => interval.end)) - Math.min(...intervals.map((interval) => interval.start));
  return unionLength / sumLength >= 0.8 && unionLength / span >= 0.8;
}
