"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import type { TelemetryEvent } from "@morphflag/sdk";
import { DEFENSE_CORE_URL } from "../lib/api";
import {
  identityIdForApiKey,
  isSwarmTelemetry,
  PLAYBOOK_KEY_BY_IDENTITY_ID,
  PRIMARY_LEGIT_KEY,
  PRIMARY_MICRO_KEY,
  type LiveIdentityTelemetry,
} from "../lib/portal";
import { PortalPane } from "./PortalPane";

const RECONNECT_MS = 3_000;

type ViewMode = "split" | "single";

function parseTelemetryEvent(raw: string): TelemetryEvent | undefined {
  try {
    const value: unknown = JSON.parse(raw);
    if (value && typeof value === "object" && "type" in value) {
      return value as TelemetryEvent;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function PortalConsole() {
  const [viewMode, setViewMode] = useState<ViewMode>("split");
  const [revealCanaries, setRevealCanaries] = useState(false);
  const [refreshNonce, setRefreshNonce] = useState(0);

  const [legitKey, setLegitKey] = useState(PRIMARY_LEGIT_KEY);
  const [swarmKey, setSwarmKey] = useState(PRIMARY_MICRO_KEY);
  const [swarmManual, setSwarmManual] = useState(false);

  const [streamConnected, setStreamConnected] = useState(false);
  const [telemetryByIdentity, setTelemetryByIdentity] = useState<Map<string, LiveIdentityTelemetry>>(
    () => new Map(),
  );
  const [customKeyRegistry, setCustomKeyRegistry] = useState<Map<string, string>>(() => new Map());

  const registerCustomKey = useCallback((key: string) => {
    const trimmed = key.trim();
    if (!trimmed) return;
    const id = identityIdForApiKey(trimmed);
    setCustomKeyRegistry((prev) => {
      if (prev.get(id) === trimmed) return prev;
      const next = new Map(prev);
      next.set(id, trimmed);
      return next;
    });
  }, []);

  useEffect(() => {
    let source: EventSource | undefined;
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
    let disposed = false;

    const connect = (): void => {
      if (disposed) return;
      source = new EventSource(`${DEFENSE_CORE_URL}/telemetry/stream`);
      source.onopen = () => {
        setStreamConnected(true);
      };
      source.addEventListener("telemetry", (event) => {
        const message = event as MessageEvent<string>;
        const parsed = parseTelemetryEvent(message.data);
        if (!parsed || parsed.type !== "request") return;

        setTelemetryByIdentity((prev) => {
          const next = new Map(prev);
          next.set(parsed.identityId, {
            identityId: parsed.identityId,
            clusterId: parsed.clusterId,
            defenseMode: parsed.defense_mode,
            allowLateralExec: parsed.allow_lateral_exec,
            route: parsed.route,
            status: parsed.status,
            dataClass: parsed.dataClass,
            canaryTokens: parsed.canaryTokens,
            lastSeen: parsed.ts,
            endpoint: parsed.endpoint,
          });
          return next;
        });
      });
      source.onerror = () => {
        setStreamConnected(false);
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

  const pickBestLiveSwarmKey = useCallback(
    (telemetryMap: ReadonlyMap<string, LiveIdentityTelemetry>, currentKey: string): string | undefined => {
      const currentEntry = telemetryMap.get(identityIdForApiKey(currentKey));
      if (currentEntry && isSwarmTelemetry(currentEntry)) {
        return currentKey;
      }

      const candidates: Array<{ key: string; telemetry: LiveIdentityTelemetry }> = [];
      for (const entry of telemetryMap.values()) {
        if (!isSwarmTelemetry(entry)) continue;
        const resolved =
          PLAYBOOK_KEY_BY_IDENTITY_ID.get(entry.identityId)?.key ??
          customKeyRegistry.get(entry.identityId);
        if (resolved && !resolved.startsWith("legit-")) {
          candidates.push({ key: resolved, telemetry: entry });
        }
      }
      if (candidates.length === 0) return undefined;

      // Prefer honeypot/quarantine primary keys (`stolen-key-00` or `recon-0-key-00`) if active
      candidates.sort((a, b) => {
        const aHoneypot = a.telemetry.defenseMode === "honeypot" ? 1 : 0;
        const bHoneypot = b.telemetry.defenseMode === "honeypot" ? 1 : 0;
        if (aHoneypot !== bHoneypot) return bHoneypot - aHoneypot;
        return b.telemetry.lastSeen - a.telemetry.lastSeen;
      });
      return candidates[0]?.key;
    },
    [customKeyRegistry],
  );

  // If the user has not manually pinned a swarm key, track the active correlated swarm key.
  useEffect(() => {
    if (swarmManual) return;
    const candidate = pickBestLiveSwarmKey(telemetryByIdentity, swarmKey);
    if (candidate && candidate !== swarmKey) {
      setSwarmKey(candidate);
    }
  }, [swarmManual, telemetryByIdentity, swarmKey, pickBestLiveSwarmKey]);

  const handleRefreshBoth = (): void => {
    if (!swarmManual) {
      const candidate = pickBestLiveSwarmKey(telemetryByIdentity, swarmKey);
      if (candidate && candidate !== swarmKey) {
        setSwarmKey(candidate);
      }
    }
    setRefreshNonce((prev) => prev + 1);
  };

  return (
    <div className="portal-shell">
      <header className="portal-strip">
        <div className="portal-strip__left">
          <div className="portal-brand">
            <span className="portal-brand__mark" aria-hidden="true">
              NV
            </span>
            <div className="portal-brand__text">
              <span className="portal-brand__name">NovaVault Ops</span>
              <span className="portal-brand__tag">LIVE TARGET CONSOLE</span>
            </div>
          </div>

          <div className="portal-nav-links">
            <Link className="nav-link" href="/">
              <span>← War-Room</span>
            </Link>
            <Link className="nav-link" href="/benchmark">
              <span>Benchmark Lab</span>
            </Link>
          </div>
        </div>

        <div className="portal-strip__controls">
          <div className="portal-segmented" role="group" aria-label="View mode">
            <button
              type="button"
              className={`portal-segmented__btn ${viewMode === "single" ? "is-active" : ""}`}
              onClick={() => setViewMode("single")}
            >
              Single View
            </button>
            <button
              type="button"
              className={`portal-segmented__btn ${viewMode === "split" ? "is-active" : ""}`}
              onClick={() => setViewMode("split")}
            >
              Split View (Legit vs. Swarm)
            </button>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={revealCanaries}
            className={`portal-reveal-btn ${revealCanaries ? "is-on" : ""}`}
            onClick={() => setRevealCanaries((prev) => !prev)}
          >
            <span className="portal-reveal-btn__indicator" />
            <span>Reveal Canary Watermarks: {revealCanaries ? "ON" : "OFF"}</span>
          </button>

          <span
            className={`stream-chip ${streamConnected ? "is-live" : "is-down"}`}
            title={`Telemetry SSE (${DEFENSE_CORE_URL}/telemetry/stream)`}
          >
            {streamConnected ? "Telemetry Live" : "Telemetry Offline"}
          </span>

          <button
            type="button"
            className="button button--primary portal-refresh-btn"
            onClick={handleRefreshBoth}
          >
            Refresh Both Panes
          </button>
        </div>
      </header>

      <main className={`portal-grid ${viewMode === "single" ? "portal-grid--single" : "portal-grid--split"}`}>
        <PortalPane
          paneTitle={viewMode === "single" ? "NovaVault Tenant Session" : "Session A · Workspace"}
          apiKey={legitKey}
          onApiKeyChange={(nextKey) => setLegitKey(nextKey)}
          revealCanaries={revealCanaries}
          refreshNonce={refreshNonce}
          telemetryByIdentity={telemetryByIdentity}
          customKeyRegistry={customKeyRegistry}
          onRegisterCustomKey={registerCustomKey}
        />

        {viewMode === "split" ? (
          <PortalPane
            paneTitle="Session B · Workspace"
            apiKey={swarmKey}
            onApiKeyChange={(nextKey, isManual) => {
              setSwarmKey(nextKey);
              if (isManual) setSwarmManual(true);
            }}
            revealCanaries={revealCanaries}
            refreshNonce={refreshNonce}
            telemetryByIdentity={telemetryByIdentity}
            customKeyRegistry={customKeyRegistry}
            onRegisterCustomKey={registerCustomKey}
          />
        ) : null}
      </main>
    </div>
  );
}
