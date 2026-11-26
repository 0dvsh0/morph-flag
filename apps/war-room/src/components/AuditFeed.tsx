"use client";

import { AUDIT_RETENTION, type AuditEntry, type AuditEntryType, type TopologyState } from "../state/types";

const TYPE_LABELS: Record<AuditEntryType, string> = {
  flag_evaluation: "flag evaluation",
  policy_mutation: "policy mutation",
  canary_alert: "canary alert",
  rollback: "rollback",
  hitl_pending: "HITL pending",
  hitl_resolved: "HITL resolved",
  diagnosis: "diagnosis",
  infection: "infection",
  mutation_failed: "mutation failed",
};

function formatValue(value: unknown): string {
  if (value === undefined) return "—";
  if (value === null) return "null";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function formatTs(ts: number): string {
  const date = new Date(ts);
  if (Number.isNaN(date.getTime())) return String(ts);
  return date.toISOString();
}

function actorLabel(entry: AuditEntry): string {
  if (entry.actor === "blue_team_agent") return "Blue-Team Agent";
  if (entry.actor === "human_operator") return "Human operator";
  return "—";
}

export function AuditFeed({ state }: { state: TopologyState }) {
  const entries = state.audit.slice(0, AUDIT_RETENTION);

  return (
    <section className="panel audit" aria-label="Audit feed">
      <div className="panel__head">
        <div>
          <h2>Audit feed</h2>
          <p className="panel__sub">
            newest first · {entries.length} of {AUDIT_RETENTION} retained
          </p>
        </div>
        <span className={`stream-chip ${state.connected ? "is-live" : "is-down"}`}>
          {state.connected ? "LIVE" : "DISCONNECTED"}
        </span>
      </div>

      {entries.length === 0 ? (
        <p className="empty-state">
          No audit events yet. Flag evaluations, policy mutations, and canary alerts appear here.
        </p>
      ) : (
        <div className="audit-scroll">
          <table className="audit-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Event</th>
                <th>Identity / cluster</th>
                <th>Flag / Segment</th>
                <th>Previous → New</th>
                <th>Actor</th>
                <th>Mutation</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={entry.id} className={`audit-row audit-row--${entry.type}`}>
                  <td className="audit-ts">{formatTs(entry.ts)}</td>
                  <td>
                    <span className={`type-tag type-tag--${entry.type}`}>
                      {TYPE_LABELS[entry.type]}
                    </span>
                  </td>
                  <td className="audit-id">
                    {entry.identityId ?? entry.clusterId ?? "—"}
                    {entry.identityId && entry.clusterId ? (
                      <span className="audit-sub">cluster {entry.clusterId}</span>
                    ) : null}
                  </td>
                  <td className="audit-flag">{entry.flag ?? "—"}</td>
                  <td className="audit-change">
                    <span className="audit-before">{formatValue(entry.previous)}</span>
                    <span className="audit-arrow">→</span>
                    <span className="audit-after">{formatValue(entry.next)}</span>
                  </td>
                  <td>{actorLabel(entry)}</td>
                  <td className="audit-mutation">{entry.mutationId ?? "—"}</td>
                  <td>
                    <span className={`result-tag result-tag--${entry.result}`}>
                      {entry.result}
                    </span>
                    <span className="audit-sub">{entry.description}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
