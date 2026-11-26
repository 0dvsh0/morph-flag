import { randomBytes } from "node:crypto";
import { mulberry32 as sdkMulberry32 } from "@morphflag/sdk";

export const SEED_MIN = 0;
export const SEED_MAX = 4294967295;

export class SeedValidationError extends Error {
  constructor(message = "seed must be an integer from 0 to 4294967295") {
    super(message);
    this.name = "SeedValidationError";
  }
}

/** Accepts a JSON integer or a decimal string; rejects everything else. */
export function validateSeed(value: unknown): number {
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    const parsed = Number(value.trim());
    if (Number.isInteger(parsed) && parsed >= SEED_MIN && parsed <= SEED_MAX) return parsed;
    throw new SeedValidationError();
  }
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new SeedValidationError();
  }
  if (value < SEED_MIN || value > SEED_MAX) {
    throw new SeedValidationError();
  }
  return value;
}

/** Cross-cutting fallback when the operator supplies no seed. */
export function generateSeed(): number {
  return randomBytes(4).readUInt32BE(0);
}

export function resolveSeed(value: unknown): number {
  if (value === undefined || value === null || value === "") return generateSeed();
  return validateSeed(value);
}

/** The sole randomness source for a seeded simulation. */
export function mulberry32(seed: number): () => number {
  return sdkMulberry32(seed);
}

export function seededInt(seed: number, min: number, max: number): number {
  const random = mulberry32(seed);
  return min + Math.floor(random() * (max - min + 1));
}
