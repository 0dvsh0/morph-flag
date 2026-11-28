"use client";

import Link from "next/link";
import { useCallback, useEffect, useReducer, useState } from "react";
import type { MetricSnapshot, TelemetryEvent } from "@morphflag/sdk";
import { AuditFeed } from "./AuditFeed";
import { BlueTeamControls } from "./BlueTeamControls";
import { MetricsPanel } from "./MetricsPanel";
import { Topology } from "./Topology";
import { DEFENSE_CORE_URL, fetchBlueTeamState, type BlueTeamState } from "../lib/api";
import {
  createInitialState,
  hasReversibleMutation,
  reduce,
} from "../state/types";

const RECONNECT_MS = 3_000;

function parseTelemetry(data: string): TelemetryEvent | undefined {
  try {
    const value: unknown = JSON.parse(data);
    if (value && typeof value === "object" && "type" in value) {
      return value as TelemetryEvent;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function WarRoom() {
  const [state, dispatch] = useReducer(reduce, undefined, createInitialState);
  const [blueTeam, setBlueTeam] = useState<BlueTeamState | null>(null);

  const refreshBlueTeam = useCallback(async (): Promise<void> => {
    try {
      setBlueTeam(await fetchBlueTeamState());
    } catch {
      // Keep the last known control state; the stream indicator covers outages.
    }
  }, []);

  useEffect(() => {
    let source: EventSource | undefined;
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
    let disposed = false;

    const connect = (): void => {
      if (disposed) return;
      source = new EventSource(`${DEFENSE_CORE_URL}/telemetry/stream`);
      source.onopen = () => {
        dispatch({ type: "stream_status", status: "connected" });
      };
      source.addEventListener("telemetry", (event) => {
        const message = event as MessageEvent<string>;
        const parsed = parseTelemetry(message.data);
        if (parsed) dispatch(parsed);
      });
      source.addEventListener("metrics", (event) => {
        const message = event as MessageEvent<string>;
        try {
          const parsed: unknown = JSON.parse(message.data);
          if (!parsed || typeof parsed !== "object") return;
          const metrics =
            "metrics" in parsed && parsed.metrics && typeof parsed.metrics === "object"
              ? (parsed.metrics as MetricSnapshot)
              : (parsed as MetricSnapshot);
          dispatch({ type: "metrics", metrics });
        } catch {
          // Ignore malformed metric frames; the next frame carries a full snapshot.
        }
      });
      source.onerror = () => {
        dispatch({ type: "stream_status", status: "disconnected" });
        source?.close();
        source = undefined;
        if (disposed) return;
        if (reconnectTimer) clearTimeout(reconnectTimer);
        reconnectTimer = setTimeout(connect, RECONNECT_MS);
      };
    };

    connect();

    return () => {
      disposed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      source?.close();
    };
  }, []);

  useEffect(() => {
    void refreshBlueTeam();
    const interval = setInterval(() => void refreshBlueTeam(), 5_000);
    return () => clearInterval(interval);
  }, [refreshBlueTeam]);

  const latest = state.audit[0];
  useEffect(() => {
    if (!latest) return;
    if (
      latest.type === "policy_mutation" ||
      latest.type === "rollback" ||
      latest.type === "hitl_pending" ||
      latest.type === "hitl_resolved" ||
      latest.type === "mutation_failed"
    ) {
      void refreshBlueTeam();
    }
  }, [latest, refreshBlueTeam]);

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand__mark" aria-hidden="true">
            <svg
              width="22"
              height="22"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="m9 12 2 2 4-4" />
            </svg>
          </div>
          <div>
            <h1>MorphFlag War-Room</h1>
            <p className="brand__sub">
              Tactical Moving-Target Defense · Flagsmith local evaluation
            </p>
          </div>
        </div>
        <div className="topbar__right">
          <span className={`stream-chip ${state.connected ? "is-live" : "is-down"}`}>
            {state.connected ? "Stream Live" : "Stream Disconnected"}
          </span>
          {state.stale ? <span className="stale-pill">Stale Topology</span> : null}
          <Link className="nav-link" href="/portal">
            <span>Portal Demo</span>
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="square"
              strokeLinejoin="miter"
            >
              <path d="m9 18 6-6-6-6" />
            </svg>
          </Link>
          <Link className="nav-link" href="/benchmark">
            <span>Benchmark Lab</span>
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="square"
              strokeLinejoin="miter"
            >
              <path d="m9 18 6-6-6-6" />
            </svg>
          </Link>
        </div>
      </header>

      {state.stale ? (
        <div className="stale-banner" role="status">
          Telemetry stream disconnected. The last rendered topology and audit entries are
          preserved; reconnecting every 3 seconds.
        </div>
      ) : null}

      <main className="layout">
        <div className="layout__main">
          <Topology state={state} />
          <AuditFeed state={state} />
        </div>
        <aside className="layout__side">
          <MetricsPanel metrics={state.metrics} />
          <BlueTeamControls
            blueTeam={blueTeam}
            fallbackReversible={hasReversibleMutation(state)}
            onRefresh={() => void refreshBlueTeam()}
          />
        </aside>
      </main>

      <footer className="footer">
        <span>Defense Core · {DEFENSE_CORE_URL}</span>
        <span>
          {state.audit.length} audit entries · {state.nodes.size} identities tracked
        </span>
      </footer>
    </div>
  );
}
