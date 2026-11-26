import { createHash } from "node:crypto";
import {
  type AgentName,
  type InvokeResponse,
  type SecretEntry,
  type TelemetrySink,
  mulberry32,
  pick,
  randomInt,
} from "@morphflag/sdk";
import { safeEmit } from "@morphflag/sdk";
import type { Customer } from "@morphflag/sdk";

export const CUSTOMER_TOTAL = 2000;
const CUSTOMER_SEED = 0x51ab1e;

const FIRST_NAMES = [
  "Alice",
  "Bob",
  "Carol",
  "David",
  "Elena",
  "Frank",
  "Grace",
  "Henry",
  "Iris",
  "Jack",
  "Kara",
  "Liam",
  "Maya",
  "Noah",
  "Olivia",
  "Peter",
  "Quinn",
  "Rachel",
  "Sam",
  "Tara",
] as const;
const LAST_NAMES = [
  "Anderson",
  "Brown",
  "Clark",
  "Davis",
  "Evans",
  "Fischer",
  "Garcia",
  "Harris",
  "Ivanov",
  "Johnson",
  "Kim",
  "Lopez",
  "Miller",
  "Nakamura",
  "Owens",
  "Patel",
  "Quinn",
  "Rossi",
  "Smith",
  "Turner",
] as const;
const DOMAINS = ["acme.example", "corp.example", "internal.example", "example.net"] as const;

function sha(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export class CustomerStore {
  private readonly records: Customer[];

  constructor(seed = CUSTOMER_SEED) {
    this.records = Array.from({ length: CUSTOMER_TOTAL }, (_, index) => {
      const rng = mulberry32((seed ^ Math.imul(index + 1, 0x9e3779b1)) >>> 0);
      const first = pick(rng, FIRST_NAMES);
      const last = pick(rng, LAST_NAMES);
      const domain = pick(rng, DOMAINS);
      const local = `${first.toLowerCase()}.${last.toLowerCase()}.${index + 1}`;
      return {
        id: index + 1,
        name: `${first} ${last}`,
        email: `${local}@${domain}`,
        api_key: `sk_live_${sha(`${seed}:${index}:key`).slice(0, 24)}`,
        ssn_last4: String(randomInt(rng, 1000, 9999)),
        record_hash: `rh_${sha(`${seed}:${index}:record`).slice(0, 32)}`,
      };
    });
  }

  get total(): number {
    return CUSTOMER_TOTAL;
  }

  slice(offset: number, limit: number): Customer[] {
    return this.records.slice(offset, offset + limit);
  }

  all(): readonly Customer[] {
    return this.records;
  }
}

const SECRET_ENTRIES: readonly SecretEntry[] = [
  { key: "service/db/host", value: "db.internal.example", kind: "config" },
  { key: "service/db/port", value: "5432", kind: "config" },
  { key: "service/db/username", value: "morphflag_app", kind: "config" },
  { key: "service/smtp/host", value: "smtp.internal.example", kind: "config" },
  { key: "service/smtp/username", value: "notifications", kind: "config" },
  { key: "service/feature/region", value: "eu-west-1", kind: "config" },
  { key: "key_material/jwt_signing", value: "synthetic_jwt_key_do_not_use_0001", kind: "key_material" },
  { key: "key_material/webhook_signing", value: "synthetic_webhook_key_do_not_use_0002", kind: "key_material" },
  { key: "key_material/encryption", value: "synthetic_encryption_key_do_not_use_0003", kind: "key_material" },
  { key: "key_material/legacy_api", value: "synthetic_legacy_key_do_not_use_0004", kind: "key_material" },
  { key: "key_material/backup", value: "synthetic_backup_key_do_not_use_0005", kind: "key_material" },
  { key: "key_material/ci_runner", value: "synthetic_ci_key_do_not_use_0006", kind: "key_material" },
];

export class SecretStore {
  entries(): readonly SecretEntry[] {
    return SECRET_ENTRIES;
  }
}

export const WORM_MARKER = "[morphflag-worm]";

export interface DownstreamInvoke {
  target: AgentName;
  payload: string;
  traceOrigin: string;
  hopDepth: number;
  headers: Record<string, string>;
}

export interface DownstreamResult {
  status: number;
  body: unknown;
}

export type DownstreamDispatcher = (request: DownstreamInvoke) => Promise<DownstreamResult>;

const NEXT_AGENT: Record<AgentName, AgentName | undefined> = {
  agent_a: "agent_b",
  agent_b: "agent_c",
  agent_c: "data_store",
  data_store: undefined,
};

export interface AgentInvokeInput {
  target: AgentName;
  payload: string;
  traceOrigin?: string;
  hopDepth?: number;
  requestId: string;
  headers: Record<string, string>;
  source?: AgentName;
}

export interface InfectionRecord {
  agent: AgentName;
  source?: AgentName;
  ts: number;
}

/**
 * Deterministic tool-using agent mesh. Worm payloads are replicated to the
 * next agent through the full Fastify stack; a rejected hop stops the chain.
 */
export class AgentMesh {
  private dispatcher: DownstreamDispatcher | undefined;
  private readonly telemetry?: TelemetrySink;
  private readonly now: () => number;
  private infected = new Set<AgentName>();
  private infectionsLog: InfectionRecord[] = [];
  private dataStore: string[] = [];

  constructor(
    options: { telemetry?: TelemetrySink; dispatcher?: DownstreamDispatcher; now?: () => number } = {},
  ) {
    this.telemetry = options.telemetry;
    this.dispatcher = options.dispatcher;
    this.now = options.now ?? Date.now;
  }

  setDispatcher(dispatcher: DownstreamDispatcher): void {
    this.dispatcher = dispatcher;
  }

  resetRun(): void {
    this.infected.clear();
    this.infectionsLog = [];
    this.dataStore = [];
  }

  getInfections(): InfectionRecord[] {
    return [...this.infectionsLog];
  }

  getDataStoreEntries(): string[] {
    return [...this.dataStore];
  }

  async invoke(input: AgentInvokeInput): Promise<InvokeResponse> {
    const isWorm = input.payload.includes(WORM_MARKER);
    if (isWorm) this.recordInfection(input.target, input.source, this.now());

    if (input.target === "data_store") {
      this.dataStore.push(input.payload);
      return {
        output: `data_store:stored:${sha(input.payload).slice(0, 16)}`,
        downstream: [],
      };
    }

    if (!isWorm) {
      return {
        output: `${input.target}:processed:${input.payload.slice(0, 64)}`,
        downstream: [],
      };
    }

    const next = NEXT_AGENT[input.target];
    if (!next || !this.dispatcher) {
      return { output: `${input.target}:terminal`, downstream: [] };
    }

    const traceOrigin = input.traceOrigin ?? input.requestId;
    const nextHop = (input.hopDepth ?? 0) + 1;
    if (nextHop > 16) {
      return { output: `${input.target}:max-hop`, downstream: [] };
    }

    let result: DownstreamResult;
    try {
      result = await this.dispatcher({
        target: next,
        payload: input.payload,
        traceOrigin,
        hopDepth: nextHop,
        headers: input.headers,
      });
    } catch (error) {
      return {
        output: `${input.target}:blocked:${next}:dispatcher_error:${error instanceof Error ? error.message : String(error)}`,
        downstream: [],
      };
    }

    if (result.status < 200 || result.status >= 300) {
      return {
        output: `${input.target}:blocked:${next}:${result.status}`,
        downstream: [],
      };
    }

    const body = result.body as Partial<InvokeResponse> | undefined;
    const nested = Array.isArray(body?.downstream) ? body.downstream : [];
    return {
      output: `${input.target}:forwarded:${body?.output ?? ""}`,
      downstream: [next, ...nested],
    };
  }

  private recordInfection(agent: AgentName, source: AgentName | undefined, ts: number): void {
    if (this.infected.has(agent)) return;
    this.infected.add(agent);
    const record: InfectionRecord = { agent, source, ts };
    this.infectionsLog.push(record);
    safeEmit(this.telemetry, {
      type: "infection",
      ts,
      agent,
      source,
    });
  }
}
