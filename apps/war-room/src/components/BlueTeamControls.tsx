"use client";

import { useEffect, useRef, useState } from "react";
import {
  approveMutation,
  fetchBlueTeamState,
  rejectMutation,
  rollbackPolicy,
  setHitl,
  type BlueTeamState,
  type PolicyChange,
} from "../lib/api";

type RollbackPhase = "idle" | "running" | "success" | "error";

function changeSummary(changes: PolicyChange[]): string {
  return changes
    .map((change) => `${change.target}: ${JSON.stringify(change.before)} → ${JSON.stringify(change.after)}`)
    .join(" · ");
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function BlueTeamControls({
  blueTeam,
  fallbackReversible,
  onRefresh,
}: {
  blueTeam: BlueTeamState | null;
  fallbackReversible: boolean;
  onRefresh: () => void;
}) {
  const [rollbackPhase, setRollbackPhase] = useState<RollbackPhase>("idle");
  const [rollbackMessage, setRollbackMessage] = useState<string | undefined>();
  const [hitlBusy, setHitlBusy] = useState(false);
  const [pendingBusy, setPendingBusy] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const resetTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (resetTimer.current) clearTimeout(resetTimer.current);
    };
  }, []);

  const reversible = blueTeam?.reversible ?? fallbackReversible;
  const rollbackDisabled = rollbackPhase === "running" || !reversible;

  const scheduleReset = (): void => {
    if (resetTimer.current) clearTimeout(resetTimer.current);
    resetTimer.current = setTimeout(() => {
      setRollbackPhase("idle");
      setRollbackMessage(undefined);
    }, 5_000);
  };

  const handleRollback = async (): Promise<void> => {
    if (rollbackDisabled) return;
    setError(undefined);
    setRollbackPhase("running");
    setRollbackMessage(undefined);
    try {
      const result = await rollbackPolicy();
      if (result.status === "failed") {
        setRollbackPhase("error");
        setRollbackMessage(result.error);
        scheduleReset();
      } else if (result.status === "nothing_to_rollback") {
        setRollbackPhase("error");
        setRollbackMessage("No reversible policy mutation is available.");
        scheduleReset();
      } else {
        setRollbackPhase("success");
        setRollbackMessage(
          `Restored ${result.changes.length} value(s) from mutation ${result.mutationId}.`,
        );
      }
      onRefresh();
    } catch (rollbackError) {
      setRollbackPhase("error");
      setRollbackMessage(errorMessage(rollbackError));
      scheduleReset();
    }
  };

  const handleToggle = async (): Promise<void> => {
    if (!blueTeam || hitlBusy) return;
    setHitlBusy(true);
    setError(undefined);
    try {
      await setHitl(!blueTeam.hitlEnabled);
      onRefresh();
    } catch (toggleError) {
      setError(errorMessage(toggleError));
    } finally {
      setHitlBusy(false);
    }
  };

  const handleDecision = async (mutationId: string, approve: boolean): Promise<void> => {
    setPendingBusy(mutationId);
    setError(undefined);
    try {
      if (approve) await approveMutation(mutationId);
      else await rejectMutation(mutationId);
      onRefresh();
    } catch (decisionError) {
      setError(errorMessage(decisionError));
    } finally {
      setPendingBusy(undefined);
    }
  };

  return (
    <section className="panel controls" aria-label="Blue-Team controls">
      <div className="panel__head">
        <div>
          <h2>Flagsmith control</h2>
          <p className="panel__sub">
            {blueTeam ? `${blueTeam.records.length} applied mutation(s)` : "loading Blue-Team state"}
          </p>
        </div>
        <button
          type="button"
          className="rollback-button"
          onClick={() => void handleRollback()}
          disabled={rollbackDisabled}
          title={
            reversible
              ? "Restore the most recent applied policy mutation"
              : "No reversible policy mutation is available"
          }
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8" />
              <path d="M3 3v5h5" />
            </svg>
            {rollbackPhase === "running" ? "Rolling back…" : "Rollback Policy"}
          </span>
        </button>
      </div>

      {rollbackMessage ? (
        <p className={`control-message control-message--${rollbackPhase}`}>{rollbackMessage}</p>
      ) : null}
      {!reversible && rollbackPhase !== "running" ? (
        <p className="control-hint">No reversible mutation in the audit history.</p>
      ) : null}

      <div className="hitl-row">
        <div>
          <p className="hitl-title">Human-in-the-loop approval</p>
          <p className="panel__sub">
            Hold every proposed policy mutation until an operator approves or rejects it.
          </p>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={blueTeam?.hitlEnabled ?? false}
          className={`toggle ${blueTeam?.hitlEnabled ? "is-on" : ""}`}
          onClick={() => void handleToggle()}
          disabled={!blueTeam || hitlBusy}
        >
          <span className="toggle__knob" />
          <span className="toggle__label">{blueTeam?.hitlEnabled ? "ON" : "OFF"}</span>
        </button>
      </div>

      {error ? <p className="control-message control-message--error">{error}</p> : null}

      <div className="pending">
        <div className="pending__head">
          <h3>Pending approvals</h3>
          <span className="pending__count">{blueTeam?.pending.length ?? 0}</span>
        </div>
        {!blueTeam || blueTeam.pending.length === 0 ? (
          <p className="empty-state empty-state--small">No pending policy proposals.</p>
        ) : (
          <ul className="pending-list">
            {blueTeam.pending.map((mutation) => (
              <li className="pending-item" key={mutation.id}>
                <div className="pending-item__head">
                  <span className="pending-item__class">{mutation.diagnosis.attackClass}</span>
                  <span className="pending-item__expiry">
                    expires {new Date(mutation.expiresAt).toISOString()}
                  </span>
                </div>
                <p className="pending-item__cluster">
                  cluster {mutation.diagnosis.clusterId} · {mutation.diagnosis.identityIds.length} identities
                </p>
                <p className="pending-item__changes">{changeSummary(mutation.changes)}</p>
                <div className="pending-item__actions">
                  <button
                    type="button"
                    className="button button--approve"
                    onClick={() => void handleDecision(mutation.id, true)}
                    disabled={pendingBusy === mutation.id}
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    className="button button--reject"
                    onClick={() => void handleDecision(mutation.id, false)}
                    disabled={pendingBusy === mutation.id}
                  >
                    Reject
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
