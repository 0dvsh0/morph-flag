export interface CanaryAttribution {
  seedKey: string;
  clusterId?: string;
  identityId?: string;
}

export interface CanaryRecord extends CanaryAttribution {
  token: string;
}

/**
 * Registry of every canary token issued by the Shadow Honeypot. Reads are
 * lock-free and exact/case-sensitive; writes only happen while generating a
 * honeypot response.
 */
export class CanaryIndex {
  private readonly byToken = new Map<string, CanaryRecord>();

  register(token: string, attribution: CanaryAttribution): void {
    this.byToken.set(token, { token, ...attribution });
  }

  lookup(token: string): CanaryRecord | undefined {
    return this.byToken.get(token);
  }

  has(token: string): boolean {
    return this.byToken.has(token);
  }

  get size(): number {
    return this.byToken.size;
  }

  clear(): void {
    this.byToken.clear();
  }

  all(): CanaryRecord[] {
    return [...this.byToken.values()];
  }
}
