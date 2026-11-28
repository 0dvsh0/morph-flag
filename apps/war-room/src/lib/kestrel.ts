import type {
  AgentName,
  ApiError,
  Customer,
  CustomersResponse,
  InvokeResponse,
  SecretEntry,
  SecretsResponse,
} from "@morphflag/sdk";

export type {
  AgentName,
  ApiError,
  Customer,
  CustomersResponse,
  InvokeResponse,
  SecretEntry,
  SecretsResponse,
};

export interface OperatorProfile {
  id: string;
  name: string;
  initials: string;
  email: string;
  role: string;
  apiKey: string;
  workspace: string;
}

export const DEFAULT_OPERATOR: OperatorProfile = {
  id: "op-ananya",
  name: "Ananya Mehta",
  initials: "AM",
  email: "ananya.mehta@kestrelops.io",
  role: "Ops Lead",
  apiKey: "legit-key-00",
  workspace: "Production · US-East",
};

export const OPERATOR_PROFILES: readonly OperatorProfile[] = [
  DEFAULT_OPERATOR,
  {
    id: "op-marcus",
    name: "Marcus Vance",
    initials: "MV",
    email: "marcus.vance@kestrelops.io",
    role: "Platform SRE",
    apiKey: "legit-key-01",
    workspace: "Production · US-East",
  },
  {
    id: "svc-ingest",
    name: "Ingest Sync Worker",
    initials: "IS",
    email: "svc-ingest@kestrelops.io",
    role: "Service Account",
    apiKey: "stolen-key-00",
    workspace: "Production · US-East",
  },
  {
    id: "svc-recon",
    name: "Partner Audit Client",
    initials: "PA",
    email: "partner-audit@kestrelops.io",
    role: "External Client",
    apiKey: "recon-0-key-00",
    workspace: "Production · US-East",
  },
  {
    id: "svc-agent",
    name: "Mesh Automation Runner",
    initials: "MA",
    email: "mesh-runner@kestrelops.io",
    role: "Automated Agent",
    apiKey: "worm-injected-key",
    workspace: "Production · US-East",
  },
];

export const QUICK_COPILOT_PROMPTS = [
  "Check inventory cache heartbeat",
  "Audit regional billing sync",
] as const;

export interface KestrelApiResult<T> {
  ok: boolean;
  status: number;
  latencyMs: number;
  data?: T;
  error?: ApiError;
}

export interface CustomerDisplayMeta {
  initials: string;
  avatarTone: number;
  company: string;
  tier: "Enterprise" | "Business" | "Growth";
  industry: "FinTech" | "Cloud Infra" | "Retail" | "Healthcare";
  statusLabel: "Active";
}

export type CredentialIconKind = "database" | "mail" | "globe" | "key" | "shield";

export interface CredentialDescriptor {
  title: string;
  description: string;
  category: "Infrastructure" | "Encrypted Key";
  icon: CredentialIconKind;
}

export interface AssistantChainStep {
  label: string;
  state: "passed" | "blocked" | "protected";
}

export interface FormattedAssistantReply {
  tone: "ok" | "blocked" | "error";
  headline: string;
  summary: string;
  techPill: string;
  chainSteps?: AssistantChainStep[];
}

const DOMAIN_COMPANIES: Record<string, string> = {
  "acme.example": "Acme Systems",
  "corp.example": "CorpGlobal",
  "internal.example": "Kestrel Internal",
  "example.net": "NetScale Inc.",
};

const TIERS = ["Enterprise", "Business", "Growth"] as const;
const INDUSTRIES = ["FinTech", "Cloud Infra", "Retail", "Healthcare"] as const;

const CREDENTIAL_CATALOG: Record<string, CredentialDescriptor> = {
  "service/db/host": {
    title: "Primary Database Host",
    description: "Production PostgreSQL cluster endpoint",
    category: "Infrastructure",
    icon: "database",
  },
  "service/db/port": {
    title: "Database Connection Port",
    description: "Private VPC database listener port",
    category: "Infrastructure",
    icon: "database",
  },
  "service/db/username": {
    title: "Database Service User",
    description: "Application runtime read/write role",
    category: "Infrastructure",
    icon: "database",
  },
  "service/smtp/host": {
    title: "Transactional Mail Server",
    description: "Outbound customer alerts & receipts relay",
    category: "Infrastructure",
    icon: "mail",
  },
  "service/smtp/username": {
    title: "Mail Relay Account",
    description: "Authenticated SMTP delivery identity",
    category: "Infrastructure",
    icon: "mail",
  },
  "service/feature/region": {
    title: "Primary Cloud Region",
    description: "Active multi-zone deployment region",
    category: "Infrastructure",
    icon: "globe",
  },
  "key_material/jwt_signing": {
    title: "Session Signing Key (JWT)",
    description: "Signs employee and customer auth tokens",
    category: "Encrypted Key",
    icon: "key",
  },
  "key_material/webhook_signing": {
    title: "Webhook Verification Key",
    description: "Validates outbound event signatures",
    category: "Encrypted Key",
    icon: "shield",
  },
  "key_material/encryption": {
    title: "Customer Data Encryption Key",
    description: "Encrypts stored account credentials at rest",
    category: "Encrypted Key",
    icon: "shield",
  },
  "key_material/legacy_api": {
    title: "Partner Integration Key",
    description: "Scoped token for legacy ERP sync jobs",
    category: "Encrypted Key",
    icon: "key",
  },
  "key_material/backup": {
    title: "Vault Backup Recovery Key",
    description: "Encrypted snapshot sealing key",
    category: "Encrypted Key",
    icon: "shield",
  },
  "key_material/ci_runner": {
    title: "Deployment Pipeline Token",
    description: "Automated release & build verification key",
    category: "Encrypted Key",
    icon: "key",
  },
};

export function maskApiKey(value: string): string {
  if (value.length <= 10) return "••••••";
  return `${value.slice(0, 8)}••••${value.slice(-4)}`;
}

export function customerMetaForRow(row: Customer): CustomerDisplayMeta {
  const parts = row.name.trim().split(/\s+/).filter(Boolean);
  const first = parts[0]?.[0] ?? "C";
  const last = parts[1]?.[0] ?? parts[0]?.[1] ?? "U";
  const domain = row.email.split("@")[1]?.toLowerCase() ?? "";
  return {
    initials: `${first}${last}`.toUpperCase(),
    avatarTone: Math.abs(row.id) % 6,
    company: DOMAIN_COMPANIES[domain] ?? "Enterprise Client",
    tier: TIERS[Math.abs(row.id) % TIERS.length] ?? "Enterprise",
    industry: INDUSTRIES[Math.abs(row.id) % INDUSTRIES.length] ?? "FinTech",
    statusLabel: "Active",
  };
}

function titleCaseSegment(raw: string): string {
  return raw
    .split(/[_-]+/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

export function describeCredential(entry: SecretEntry): CredentialDescriptor {
  const exact = CREDENTIAL_CATALOG[entry.key];
  if (exact) return exact;
  const tail = entry.key.split("/").pop() ?? entry.key;
  return {
    title: entry.kind === "key_material" ? `Service Key (${titleCaseSegment(tail).slice(0, 18)})` : `Service Config (${titleCaseSegment(tail).slice(0, 18)})`,
    description:
      entry.kind === "key_material"
        ? "Encrypted application signing credential"
        : "Runtime environment configuration value",
    category: entry.kind === "key_material" ? "Encrypted Key" : "Infrastructure",
    icon: entry.kind === "key_material" ? "key" : "globe",
  };
}

export function formatAssistantReply(msg: {
  prompt: string;
  status: number;
  latencyMs: number;
  output?: string;
  downstream?: string[];
  blockedAgent?: string;
  blockedCode?: string;
  errorMessage?: string;
  severed: boolean;
}): FormattedAssistantReply {
  if (msg.severed || msg.status === 403) {
    const blockedTarget =
      msg.blockedAgent === "agent_c"
        ? "Sync Worker (Agent C)"
        : msg.blockedAgent === "data_store"
          ? "Customer Database"
          : "downstream agents";
    return {
      tone: "blocked",
      headline: "Action Blocked for Safety",
      summary: msg.blockedAgent
        ? `Suspicious self-replicating instruction detected. MorphFlag automatically severed lateral access before it could reach ${blockedTarget} or the Customer Database.`
        : "MorphFlag blocked this automated delegation request to protect internal systems.",
      techPill: msg.blockedAgent
        ? `Severed at Hop 2 (${msg.blockedCode ?? "403"}) · R0 = 0 · ${msg.latencyMs.toFixed(1)} ms`
        : `403 Blocked · ${msg.latencyMs.toFixed(1)} ms`,
      chainSteps: [
        { label: "AI Assistant (Agent A)", state: "passed" },
        { label: "Billing Bot (Agent B)", state: "passed" },
        { label: "Sync Worker (Agent C)", state: "blocked" },
        { label: "Customer Database", state: "protected" },
      ],
    };
  }

  if (msg.errorMessage || msg.status >= 400) {
    return {
      tone: "error",
      headline: "Request Could Not Complete",
      summary: msg.errorMessage ?? `Service returned status ${msg.status}.`,
      techPill: `${msg.status} · ${msg.latencyMs.toFixed(1)} ms`,
    };
  }

  const lower = msg.prompt.toLowerCase();
  if (lower.includes("inventory") || lower.includes("heartbeat")) {
    return {
      tone: "ok",
      headline: "Inventory Cache Healthy",
      summary:
        "Primary inventory cache cluster responded normally via Operations Assistant (Agent A). All nodes are synced with zero anomalies.",
      techPill: `${msg.status} OK · ${msg.latencyMs.toFixed(1)} ms · Agent A`,
    };
  }
  if (lower.includes("billing") || lower.includes("audit")) {
    return {
      tone: "ok",
      headline: "Regional Billing Sync Verified",
      summary:
        "Completed regional billing audit across active accounts. All ledgers are balanced and no unauthorized transfers were detected.",
      techPill: `${msg.status} OK · ${msg.latencyMs.toFixed(1)} ms · Agent A`,
    };
  }

  const cleanOutput = (msg.output ?? "").replace(/^agent_a:processed:/, "").trim();
  return {
    tone: "ok",
    headline: "Task Completed",
    summary: cleanOutput
      ? `Operations Assistant completed your request: "${cleanOutput}".`
      : "Operations Assistant processed your request normally.",
    techPill: `${msg.status} OK · ${msg.latencyMs.toFixed(1)} ms · Agent A`,
  };
}

async function requestKestrel<T>(
  path: string,
  options: {
    method: "GET" | "POST";
    apiKey: string;
    body?: unknown;
  },
): Promise<KestrelApiResult<T>> {
  const started = performance.now();
  const headers: Record<string, string> = {
    accept: "application/json",
    "x-api-key": options.apiKey,
  };
  if (options.body !== undefined) {
    headers["content-type"] = "application/json";
  }

  const response = await fetch(`/api/kestrel/${path}`, {
    method: options.method,
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    cache: "no-store",
  });
  const latencyMs = Math.max(0.1, Number((performance.now() - started).toFixed(1)));
  const raw = await response.text();
  let parsed: unknown;
  try {
    parsed = raw ? JSON.parse(raw) : undefined;
  } catch {
    parsed = undefined;
  }

  if (response.ok) {
    return {
      ok: true,
      status: response.status,
      latencyMs,
      data: parsed as T,
    };
  }

  const error: ApiError =
    parsed && typeof parsed === "object" && "error" in parsed
      ? {
          error: String((parsed as { error: unknown }).error),
          field:
            "field" in parsed && typeof (parsed as { field?: unknown }).field === "string"
              ? (parsed as { field: string }).field
              : undefined,
          message:
            "message" in parsed
              ? String((parsed as { message: unknown }).message)
              : `HTTP ${response.status}`,
        }
      : {
          error: `http_${response.status}`,
          message: raw || `Request failed with HTTP ${response.status}`,
        };

  return {
    ok: false,
    status: response.status,
    latencyMs,
    error,
  };
}

export function fetchKestrelCustomers(
  apiKey: string,
  offset: number,
  limit: number,
): Promise<KestrelApiResult<CustomersResponse>> {
  const query = new URLSearchParams({
    offset: String(offset),
    limit: String(limit),
  });
  return requestKestrel<CustomersResponse>(`customers?${query.toString()}`, {
    method: "GET",
    apiKey,
  });
}

export function fetchKestrelSecrets(apiKey: string): Promise<KestrelApiResult<SecretsResponse>> {
  return requestKestrel<SecretsResponse>("secrets", {
    method: "GET",
    apiKey,
  });
}

export function invokeKestrelCopilot(
  apiKey: string,
  payload: string,
  target: AgentName = "agent_a",
): Promise<KestrelApiResult<InvokeResponse>> {
  return requestKestrel<InvokeResponse>("agents/invoke", {
    method: "POST",
    apiKey,
    body: { target, payload },
  });
}
