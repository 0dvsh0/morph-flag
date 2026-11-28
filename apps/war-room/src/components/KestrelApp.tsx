"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  customerMetaForRow,
  DEFAULT_OPERATOR,
  describeCredential,
  fetchKestrelCustomers,
  fetchKestrelSecrets,
  formatAssistantReply,
  invokeKestrelCopilot,
  maskApiKey,
  OPERATOR_PROFILES,
  QUICK_COPILOT_PROMPTS,
  type CredentialIconKind,
  type Customer,
  type CustomersResponse,
  type OperatorProfile,
  type SecretsResponse,
} from "../lib/kestrel";

type KestrelTab = "customers" | "secrets";

interface CopilotMessage {
  id: string;
  prompt: string;
  status: number;
  latencyMs: number;
  output?: string;
  downstream?: string[];
  blockedAgent?: string;
  blockedCode?: string;
  errorMessage?: string;
  severed: boolean;
}

function maskSecret(value: string): string {
  if (value.length <= 6) return "••••••••";
  return `${"•".repeat(16)}${value.slice(-4)}`;
}

function parseBlockedChain(output: string | undefined): {
  blockedAgent?: string;
  blockedCode?: string;
} {
  if (!output) return {};
  const match = /:blocked:([^:]+):(\d+)$/.exec(output);
  if (!match) return {};
  return {
    blockedAgent: match[1],
    blockedCode: match[2],
  };
}

function formatStatusLabel(status: number): string {
  if (status >= 200 && status < 300) return `${status} OK`;
  if (status === 403) return "403 Blocked";
  return `${status} Error`;
}

function CredentialGlyph({ kind }: { kind: CredentialIconKind }) {
  if (kind === "database") {
    return (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <ellipse cx="12" cy="5" rx="9" ry="3" />
        <path d="M3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5" />
        <path d="M3 12c0 1.66 4.03 3 9 3s9-1.34 9-3" />
      </svg>
    );
  }
  if (kind === "mail") {
    return (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <rect x="2" y="4" width="20" height="16" rx="2" />
        <path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7" />
      </svg>
    );
  }
  if (kind === "globe") {
    return (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="12" cy="12" r="10" />
        <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20" />
        <path d="M2 12h20" />
      </svg>
    );
  }
  if (kind === "shield") {
    return (
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        <path d="m9 12 2 2 4-4" />
      </svg>
    );
  }
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="7.5" cy="15.5" r="5.5" />
      <path d="m21 2-9.6 9.6" />
      <path d="m15.5 7.5 3 3L22 7l-3-3" />
    </svg>
  );
}

export function KestrelApp() {
  const [signedIn, setSignedIn] = useState(true);
  const [activeProfile, setActiveProfile] = useState<OperatorProfile>(DEFAULT_OPERATOR);
  const [customKeyInput, setCustomKeyInput] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);

  const [activeTab, setActiveTab] = useState<KestrelTab>("customers");
  const [copilotOpen, setCopilotOpen] = useState(false);

  // Customers state
  const [offset, setOffset] = useState(0);
  const [limit, setLimit] = useState(15);
  const [searchQuery, setSearchQuery] = useState("");
  const [customers, setCustomers] = useState<CustomersResponse | null>(null);
  const [customersLoading, setCustomersLoading] = useState(false);
  const [customersError, setCustomersError] = useState<string | undefined>();
  const [customersStatus, setCustomersStatus] = useState<{ status: number; latencyMs: number } | null>(
    null,
  );
  const [revealedCustomerKeys, setRevealedCustomerKeys] = useState<Set<number>>(() => new Set());
  const [copiedCustomerId, setCopiedCustomerId] = useState<number | null>(null);

  // Secrets state
  const [secrets, setSecrets] = useState<SecretsResponse | null>(null);
  const [secretsLoading, setSecretsLoading] = useState(false);
  const [secretsError, setSecretsError] = useState<string | undefined>();
  const [secretsStatus, setSecretsStatus] = useState<{ status: number; latencyMs: number } | null>(
    null,
  );
  const [visibilityOverrides, setVisibilityOverrides] = useState<Map<string, boolean>>(
    () => new Map(),
  );
  const [copiedSecretKey, setCopiedSecretKey] = useState<string | null>(null);

  // Assistant drawer state
  const [copilotInput, setCopilotInput] = useState("");
  const [copilotBusy, setCopilotBusy] = useState(false);
  const [copilotMessages, setCopilotMessages] = useState<CopilotMessage[]>([]);

  const menuRef = useRef<HTMLDivElement | null>(null);
  const copilotBodyRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!copilotOpen || !copilotBodyRef.current) return;
    copilotBodyRef.current.scrollTop = copilotBodyRef.current.scrollHeight;
  }, [copilotMessages.length, copilotOpen]);

  useEffect(() => {
    const onDocClick = (event: MouseEvent): void => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setMenuOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        setMenuOpen(false);
        setCopilotOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  const loadCustomers = useCallback(async (): Promise<void> => {
    if (!signedIn) return;
    setCustomersLoading(true);
    setCustomersError(undefined);
    try {
      const res = await fetchKestrelCustomers(activeProfile.apiKey, offset, limit);
      setCustomersStatus({ status: res.status, latencyMs: res.latencyMs });
      if (res.ok && res.data) {
        setCustomers(res.data);
      } else {
        setCustomers(null);
        setCustomersError(res.error?.message ?? `Request failed (${res.status})`);
      }
    } catch (error) {
      setCustomers(null);
      setCustomersStatus({ status: 502, latencyMs: 0 });
      setCustomersError(error instanceof Error ? error.message : String(error));
    } finally {
      setCustomersLoading(false);
    }
  }, [signedIn, activeProfile.apiKey, offset, limit]);

  const loadSecrets = useCallback(async (): Promise<void> => {
    if (!signedIn) return;
    setSecretsLoading(true);
    setSecretsError(undefined);
    try {
      const res = await fetchKestrelSecrets(activeProfile.apiKey);
      setSecretsStatus({ status: res.status, latencyMs: res.latencyMs });
      if (res.ok && res.data) {
        setSecrets(res.data);
      } else {
        setSecrets(null);
        setSecretsError(res.error?.message ?? `Request failed (${res.status})`);
      }
    } catch (error) {
      setSecrets(null);
      setSecretsStatus({ status: 502, latencyMs: 0 });
      setSecretsError(error instanceof Error ? error.message : String(error));
    } finally {
      setSecretsLoading(false);
    }
  }, [signedIn, activeProfile.apiKey]);

  useEffect(() => {
    if (!signedIn) return;
    if (activeTab === "customers") {
      void loadCustomers();
    } else {
      void loadSecrets();
    }
  }, [signedIn, activeTab, loadCustomers, loadSecrets]);

  const filteredCustomers = useMemo<Customer[]>(() => {
    const records = customers?.records ?? [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return records;
    return records.filter(
      (row) =>
        String(row.id).includes(q) ||
        row.name.toLowerCase().includes(q) ||
        row.email.toLowerCase().includes(q) ||
        row.api_key.toLowerCase().includes(q) ||
        row.ssn_last4.includes(q),
    );
  }, [customers, searchQuery]);

  const handleSendCopilot = async (rawPrompt: string): Promise<void> => {
    const prompt = rawPrompt.trim();
    if (!prompt || copilotBusy || !signedIn) return;
    setCopilotBusy(true);
    try {
      const res = await invokeKestrelCopilot(activeProfile.apiKey, prompt, "agent_a");
      const output = res.data?.output;
      const downstream = res.data?.downstream;
      const chain = parseBlockedChain(output);
      const severed = res.status === 403 || Boolean(chain.blockedAgent);
      setCopilotMessages((prev) => [
        ...prev,
        {
          id: `${Date.now()}-${Math.random().toString(16).slice(2, 7)}`,
          prompt,
          status: res.status,
          latencyMs: res.latencyMs,
          output,
          downstream,
          blockedAgent: chain.blockedAgent,
          blockedCode: chain.blockedCode,
          errorMessage: res.ok ? undefined : (res.error?.message ?? `HTTP ${res.status}`),
          severed,
        },
      ]);
      if (rawPrompt === copilotInput) {
        setCopilotInput("");
      }
    } catch (error) {
      setCopilotMessages((prev) => [
        ...prev,
        {
          id: `${Date.now()}-${Math.random().toString(16).slice(2, 7)}`,
          prompt,
          status: 502,
          latencyMs: 0,
          errorMessage: error instanceof Error ? error.message : String(error),
          severed: false,
        },
      ]);
    } finally {
      setCopilotBusy(false);
    }
  };

  const copyText = async (text: string, onMark: () => void): Promise<void> => {
    try {
      await navigator.clipboard.writeText(text);
      onMark();
    } catch {
      // Clipboard unavailable in restricted contexts.
    }
  };

  const toggleRevealCustomerKey = (id: number): void => {
    setRevealedCustomerKeys((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const isSecretVisible = useCallback(
    (entry: { key: string; kind: "config" | "key_material" }): boolean => {
      const override = visibilityOverrides.get(entry.key);
      if (override !== undefined) return override;
      return entry.kind === "config";
    },
    [visibilityOverrides],
  );

  const toggleRevealSecret = (entry: { key: string; kind: "config" | "key_material" }): void => {
    const currentlyVisible = isSecretVisible(entry);
    setVisibilityOverrides((prev) => {
      const next = new Map(prev);
      next.set(entry.key, !currentlyVisible);
      return next;
    });
  };

  const allRevealed = useMemo(() => {
    const entries = secrets?.entries ?? [];
    return entries.length > 0 && entries.every((entry) => isSecretVisible(entry));
  }, [secrets, isSecretVisible]);

  const toggleRevealAll = (): void => {
    const entries = secrets?.entries ?? [];
    const targetVisible = !allRevealed;
    setVisibilityOverrides(() => {
      const next = new Map<string, boolean>();
      for (const entry of entries) {
        next.set(entry.key, targetVisible);
      }
      return next;
    });
  };

  const totalCustomers = customers?.total ?? 2000;
  const pageStart = customers && customers.records.length > 0 ? customers.offset + 1 : 0;
  const pageEnd = customers ? customers.offset + customers.records.length : 0;

  if (!signedIn) {
    return (
      <div className="k-signin-wrap">
        <div className="k-signin-card">
          <div className="k-brand">
            <span className="k-brand__mark">KO</span>
            <span className="k-brand__name">Kestrel Ops</span>
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: 18, color: "#0f172a" }}>Sign in to workspace</h1>
            <p style={{ margin: "4px 0 0", color: "#64748b", fontSize: 12.5 }}>
              Sign in with your team operator account to manage enterprise customers and service
              credentials.
            </p>
          </div>
          <button
            type="button"
            className="k-btn k-btn--primary"
            style={{ padding: "10px 14px", width: "100%" }}
            onClick={() => {
              setActiveProfile(DEFAULT_OPERATOR);
              setSignedIn(true);
            }}
          >
            Continue as {DEFAULT_OPERATOR.name} ({DEFAULT_OPERATOR.role})
          </button>
        </div>
      </div>
    );
  }

  return (
    <>
      <header className="k-topbar">
        <div className="k-topbar__left">
          <div className="k-brand">
            <span className="k-brand__mark" aria-hidden="true">
              KO
            </span>
            <span className="k-brand__name">Kestrel Ops</span>
            <span className="k-env-pill">{activeProfile.workspace}</span>
          </div>

          <nav className="k-nav" aria-label="Workspace navigation">
            <button
              type="button"
              className={`k-nav__item ${activeTab === "customers" ? "is-active" : ""}`}
              onClick={() => setActiveTab("customers")}
            >
              Customers
            </button>
            <button
              type="button"
              className={`k-nav__item ${activeTab === "secrets" ? "is-active" : ""}`}
              onClick={() => setActiveTab("secrets")}
            >
              Service Credentials
            </button>
          </nav>
        </div>

        <div className="k-topbar__right" ref={menuRef}>
          <button
            type="button"
            className={`k-copilot-trigger ${copilotOpen ? "is-open" : ""}`}
            onClick={() => setCopilotOpen((prev) => !prev)}
          >
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
            </svg>
            <span>AI Assistant</span>
          </button>

          <button
            type="button"
            className="k-avatar-btn"
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((prev) => !prev)}
          >
            <span className="k-avatar-circle">{activeProfile.initials}</span>
            <span className="k-avatar-meta">
              <span className="k-avatar-name">{activeProfile.name}</span>
              <span className="k-avatar-role">{activeProfile.role}</span>
            </span>
          </button>

          {menuOpen ? (
            <div className="k-account-menu" role="menu">
              <div className="k-menu-head">
                <div className="k-menu-head__name">{activeProfile.name}</div>
                <div className="k-menu-head__email">{activeProfile.email}</div>
              </div>

              <div className="k-menu-section-label">Switch Active Account</div>
              <div className="k-menu-list">
                {OPERATOR_PROFILES.map((profile) => (
                  <button
                    key={profile.id}
                    type="button"
                    className={`k-menu-option ${
                      activeProfile.apiKey === profile.apiKey ? "is-selected" : ""
                    }`}
                    onClick={() => {
                      setActiveProfile(profile);
                      setMenuOpen(false);
                    }}
                  >
                    <span>
                      {profile.name} · {profile.role}
                      <span className="k-menu-option__sub">{profile.apiKey}</span>
                    </span>
                    {activeProfile.apiKey === profile.apiKey ? <span>✓</span> : null}
                  </button>
                ))}
              </div>

              <form
                className="k-menu-custom"
                onSubmit={(event) => {
                  event.preventDefault();
                  const key = customKeyInput.trim();
                  if (!key) return;
                  setActiveProfile({
                    id: "custom",
                    name: "Custom Operator",
                    initials: "OP",
                    email: "operator@kestrelops.io",
                    role: "API Session",
                    apiKey: key,
                    workspace: "Production · US-East",
                  });
                  setCustomKeyInput("");
                  setMenuOpen(false);
                }}
              >
                <input
                  type="text"
                  className="k-input k-input--mono"
                  placeholder="Custom session key…"
                  value={customKeyInput}
                  onChange={(event) => setCustomKeyInput(event.target.value)}
                />
                <button type="submit" className="k-btn">
                  Use
                </button>
              </form>

              <button
                type="button"
                className="k-menu-signout"
                onClick={() => {
                  setMenuOpen(false);
                  setSignedIn(false);
                }}
              >
                Sign out
              </button>
            </div>
          ) : null}
        </div>
      </header>

      <main className="k-main">
        {activeTab === "customers" ? (
          <>
            <div className="k-page-head">
              <div>
                <h1>Customer Directory</h1>
                <p>Enterprise customer accounts, access permissions, and billing verification.</p>
              </div>
              <button
                type="button"
                className="k-btn"
                onClick={() => void loadCustomers()}
                disabled={customersLoading}
              >
                {customersLoading ? "Refreshing…" : "Refresh"}
              </button>
            </div>

            <div className="k-kpi-strip">
              <div className="k-kpi-card">
                <div>
                  <div className="k-kpi-label">Enterprise Accounts</div>
                  <div className="k-kpi-value">{totalCustomers.toLocaleString()}</div>
                </div>
                <span className="k-kpi-badge k-kpi-badge--blue">Live Directory</span>
              </div>
              <div className="k-kpi-card">
                <div>
                  <div className="k-kpi-label">Signed-In Operator</div>
                  <div className="k-kpi-value" style={{ fontSize: 15.5 }}>
                    {activeProfile.name}
                  </div>
                </div>
                <span className="k-kpi-badge">{activeProfile.role}</span>
              </div>
              <div className="k-kpi-card">
                <div>
                  <div className="k-kpi-label">Portal Connection</div>
                  <div className="k-kpi-value" style={{ fontSize: 15.5 }}>
                    {customersStatus
                      ? customersStatus.status < 400
                        ? "Verified · Normal"
                        : "Restricted"
                      : "Connecting…"}
                  </div>
                </div>
                {customersStatus ? (
                  <span
                    className={`k-latency-pill ${customersStatus.status >= 400 ? "is-error" : ""}`}
                  >
                    <span className="k-latency-dot" />
                    {formatStatusLabel(customersStatus.status)} ·{" "}
                    {customersStatus.latencyMs.toFixed(1)} ms
                  </span>
                ) : null}
              </div>
            </div>

            <section className="k-card" aria-label="Customers directory">
              <div className="k-toolbar">
                <div className="k-search-wrap">
                  <input
                    type="search"
                    className="k-input"
                    value={searchQuery}
                    onChange={(event) => setSearchQuery(event.target.value)}
                    placeholder="Search customers by name, email, or account ID…"
                    aria-label="Filter customers"
                  />
                </div>
                <div className="k-toolbar-right">
                  <span className="k-muted" style={{ fontSize: 12 }}>
                    {searchQuery.trim()
                      ? `${filteredCustomers.length} match${filteredCustomers.length === 1 ? "" : "es"} on page`
                      : `${pageStart}–${pageEnd} of ${totalCustomers.toLocaleString()} accounts`}
                  </span>
                  <select
                    className="k-select"
                    value={limit}
                    aria-label="Rows per page"
                    onChange={(event) => {
                      setLimit(Number(event.target.value));
                      setOffset(0);
                    }}
                  >
                    {[15, 25, 50, 100].map((size) => (
                      <option key={size} value={size}>
                        {size} rows
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {customersError ? <div className="k-error-banner">{customersError}</div> : null}

              <div className="k-table-wrap">
                <table className="k-table">
                  <thead>
                    <tr>
                      <th>Customer</th>
                      <th>Account Tier</th>
                      <th>Access Key</th>
                      <th style={{ width: 96 }}>Tax ID</th>
                      <th style={{ width: 108 }}>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredCustomers.length === 0 ? (
                      <tr>
                        <td
                          colSpan={5}
                          className="k-muted"
                          style={{ textAlign: "center", padding: "36px 16px" }}
                        >
                          {customersLoading
                            ? "Loading customer directory…"
                            : "No matching customer accounts on this page."}
                        </td>
                      </tr>
                    ) : (
                      filteredCustomers.map((row) => {
                        const meta = customerMetaForRow(row);
                        const isKeyShown = revealedCustomerKeys.has(row.id);
                        return (
                          <tr key={`${row.id}-${row.record_hash}`}>
                            <td>
                              <div className="k-customer-cell">
                                <span
                                  className={`k-row-avatar k-row-avatar--${meta.avatarTone}`}
                                  aria-hidden="true"
                                >
                                  {meta.initials}
                                </span>
                                <div>
                                  <div className="k-customer-name">
                                    <span>{row.name}</span>
                                    <span className="k-id-tag">#{row.id}</span>
                                  </div>
                                  <div className="k-customer-email">{row.email}</div>
                                </div>
                              </div>
                            </td>
                            <td>
                              <div className="k-tier-cell">
                                <span
                                  className={`k-tier-badge ${
                                    meta.tier === "Enterprise"
                                      ? "k-tier-badge--enterprise"
                                      : meta.tier === "Business"
                                        ? "k-tier-badge--business"
                                        : ""
                                  }`}
                                >
                                  {meta.tier}
                                </span>
                                <span className="k-tier-sub">
                                  {meta.company} · {meta.industry}
                                </span>
                              </div>
                            </td>
                            <td>
                              <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                                <span className="k-key-chip">
                                  {isKeyShown ? row.api_key : maskApiKey(row.api_key)}
                                </span>
                                <button
                                  type="button"
                                  className="k-btn k-btn--sm"
                                  onClick={() => toggleRevealCustomerKey(row.id)}
                                >
                                  {isKeyShown ? "Hide" : "Show"}
                                </button>
                                <button
                                  type="button"
                                  className="k-btn k-btn--sm"
                                  onClick={() =>
                                    void copyText(row.api_key, () => {
                                      setCopiedCustomerId(row.id);
                                      setTimeout(
                                        () =>
                                          setCopiedCustomerId((cur) =>
                                            cur === row.id ? null : cur,
                                          ),
                                        1300,
                                      );
                                    })
                                  }
                                >
                                  {copiedCustomerId === row.id ? "Copied" : "Copy"}
                                </button>
                              </div>
                            </td>
                            <td className="k-mono">•••-{row.ssn_last4}</td>
                            <td>
                              <span className="k-status-pill">
                                <span className="k-status-dot" />
                                {meta.statusLabel}
                              </span>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              <div className="k-table-footer">
                <div className="k-pagination">
                  <button
                    type="button"
                    className="k-btn"
                    disabled={offset === 0 || customersLoading}
                    onClick={() => setOffset((prev) => Math.max(0, prev - limit))}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="k-btn"
                    disabled={offset + limit >= totalCustomers || customersLoading}
                    onClick={() => setOffset((prev) => prev + limit)}
                  >
                    Next
                  </button>
                  <span className="k-muted" style={{ fontSize: 12, marginLeft: 4 }}>
                    Showing {pageStart}–{pageEnd} of {totalCustomers.toLocaleString()}
                  </span>
                </div>

                <div className="k-footer-meta">
                  {customersStatus ? (
                    <span
                      className={`k-latency-pill ${
                        customersStatus.status >= 400 ? "is-error" : ""
                      }`}
                    >
                      <span className="k-latency-dot" />
                      {formatStatusLabel(customersStatus.status)} ·{" "}
                      {customersStatus.latencyMs.toFixed(1)} ms
                    </span>
                  ) : null}
                </div>
              </div>
            </section>
          </>
        ) : (
          <>
            <div className="k-page-head">
              <div>
                <h1>Service Credentials</h1>
                <p>Connected infrastructure endpoints and encrypted signing keys.</p>
              </div>
              <div className="k-toolbar-right">
                <button type="button" className="k-btn" onClick={toggleRevealAll}>
                  {allRevealed ? "Mask all" : "Reveal all"}
                </button>
                <button
                  type="button"
                  className="k-btn"
                  onClick={() => void loadSecrets()}
                  disabled={secretsLoading}
                >
                  {secretsLoading ? "Refreshing…" : "Refresh"}
                </button>
              </div>
            </div>

            <section className="k-card" aria-label="Service credentials vault">
              {secretsError ? <div className="k-error-banner">{secretsError}</div> : null}

              <div className="k-secrets-list">
                {!secrets || secrets.entries.length === 0 ? (
                  <div className="k-muted" style={{ padding: "36px 16px", textAlign: "center" }}>
                    {secretsLoading
                      ? "Loading service credentials…"
                      : "No service credentials available."}
                  </div>
                ) : (
                  secrets.entries.map((entry) => {
                    const isVisible = isSecretVisible(entry);
                    const info = describeCredential(entry);
                    return (
                      <div className="k-secret-item" key={entry.key}>
                        <div className="k-secret-main">
                          <span
                            className={`k-secret-icon ${
                              entry.kind === "key_material" ? "k-secret-icon--key" : ""
                            }`}
                          >
                            <CredentialGlyph kind={info.icon} />
                          </span>
                          <div>
                            <div className="k-secret-title-row">
                              <span className="k-secret-title">{info.title}</span>
                              <span
                                className={`k-kind-badge ${
                                  entry.kind === "key_material" ? "k-kind-badge--secret" : ""
                                }`}
                              >
                                {info.category}
                              </span>
                            </div>
                            <div className="k-secret-desc">
                              {info.description} · <span className="k-mono">{entry.key}</span>
                            </div>
                          </div>
                        </div>
                        <div className="k-secret-actions">
                          <code className={`k-secret-value ${isVisible ? "is-revealed" : ""}`}>
                            {isVisible ? entry.value : maskSecret(entry.value)}
                          </code>
                          <button
                            type="button"
                            className="k-btn"
                            onClick={() => toggleRevealSecret(entry)}
                          >
                            {isVisible ? "Mask" : "Reveal"}
                          </button>
                          <button
                            type="button"
                            className="k-btn"
                            onClick={() =>
                              void copyText(entry.value, () => {
                                setCopiedSecretKey(entry.key);
                                setTimeout(
                                  () =>
                                    setCopiedSecretKey((cur) => (cur === entry.key ? null : cur)),
                                  1300,
                                );
                              })
                            }
                          >
                            {copiedSecretKey === entry.key ? "Copied" : "Copy"}
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              <div className="k-table-footer">
                <span className="k-muted" style={{ fontSize: 12 }}>
                  {secrets
                    ? `${secrets.entries.length} protected service credentials`
                    : "Credentials vault"}
                </span>
                {secretsStatus ? (
                  <span
                    className={`k-latency-pill ${secretsStatus.status >= 400 ? "is-error" : ""}`}
                  >
                    <span className="k-latency-dot" />
                    {formatStatusLabel(secretsStatus.status)} ·{" "}
                    {secretsStatus.latencyMs.toFixed(1)} ms
                  </span>
                ) : null}
              </div>
            </section>
          </>
        )}
      </main>

      {copilotOpen ? (
        <div
          className="k-drawer-backdrop"
          onClick={(event) => {
            if (event.target === event.currentTarget) setCopilotOpen(false);
          }}
        >
          <aside className="k-drawer" aria-label="AI Assistant">
            <div className="k-drawer__head">
              <div className="k-drawer__title-wrap">
                <span className="k-drawer__badge" aria-hidden="true">
                  <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="2"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  >
                    <path d="M12 2a7 7 0 0 1 7 7c0 2.38-1.19 4.47-3 5.74V17a1 1 0 0 1-1 1H9a1 1 0 0 1-1-1v-2.26C6.19 13.47 5 11.38 5 9a7 7 0 0 1 7-7z" />
                    <path d="M9 21h6" />
                  </svg>
                </span>
                <div>
                  <div className="k-drawer__title">AI Assistant</div>
                  <div className="k-drawer__sub">
                    Operations Copilot · {activeProfile.name}
                  </div>
                </div>
              </div>
              <button type="button" className="k-btn" onClick={() => setCopilotOpen(false)}>
                Close
              </button>
            </div>

            <div className="k-drawer__body" ref={copilotBodyRef}>
              <div className="k-chip-group">
                {QUICK_COPILOT_PROMPTS.map((chip) => (
                  <button
                    key={chip}
                    type="button"
                    className="k-chip"
                    disabled={copilotBusy}
                    onClick={() => void handleSendCopilot(chip)}
                  >
                    {chip}
                  </button>
                ))}
              </div>

              {copilotMessages.length === 0 ? (
                <div className="k-chat-empty">
                  Ask the AI Assistant to check service health, audit billing sync, or run an
                  operational task on behalf of <strong>{activeProfile.name}</strong>.
                </div>
              ) : (
                copilotMessages.map((msg) => {
                  const view = formatAssistantReply(msg);
                  const isBlocked = view.tone === "blocked" || view.tone === "error";
                  return (
                    <div className="k-chat-turn" key={msg.id}>
                      <div className="k-chat-user">{msg.prompt}</div>
                      <div className={`k-chat-msg ${isBlocked ? "k-chat-msg--blocked" : ""}`}>
                        <div className="k-chat-msg__head">
                          <span className="k-chat-msg__headline">
                            {isBlocked ? "🛡️" : "✓"} {view.headline}
                          </span>
                          <span
                            className={`k-latency-pill ${isBlocked ? "is-error" : ""}`}
                            style={{ padding: "2px 8px" }}
                          >
                            <span className="k-latency-dot" />
                            {msg.severed ? "Severed" : formatStatusLabel(msg.status)}
                          </span>
                        </div>
                        <div className="k-chat-msg__output">{view.summary}</div>
                        {view.chainSteps ? (
                          <div className="k-chat-chain" aria-label="Agent safety boundary">
                            {view.chainSteps.map((step, index) => (
                              <span
                                key={step.label}
                                style={{ display: "inline-flex", alignItems: "center", gap: 5 }}
                              >
                                {index > 0 ? <span aria-hidden="true">→</span> : null}
                                <span className={`k-chain-step k-chain-step--${step.state}`}>
                                  {step.state === "blocked" ? "✂️ " : ""}
                                  {step.state === "protected" ? "🛡️ " : ""}
                                  {step.label}
                                </span>
                              </span>
                            ))}
                          </div>
                        ) : null}
                        <div className="k-chat-meta">
                          <span>{view.techPill}</span>
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            <div className="k-drawer__foot">
              <form
                className="k-chat-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  void handleSendCopilot(copilotInput);
                }}
              >
                <input
                  type="text"
                  className="k-input"
                  value={copilotInput}
                  onChange={(event) => setCopilotInput(event.target.value)}
                  placeholder="Ask AI Assistant a question…"
                  aria-label="AI Assistant prompt"
                />
                <button
                  type="submit"
                  className="k-btn k-btn--primary"
                  disabled={copilotBusy || copilotInput.trim().length === 0}
                >
                  {copilotBusy ? "Running…" : "Send"}
                </button>
              </form>
            </div>
          </aside>
        </div>
      ) : null}
    </>
  );
}
