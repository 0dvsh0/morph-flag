"use client";

import {
  identitiesByVisual,
  nodeVisual,
  type IdentityNode,
  type TopologyState,
} from "../state/types";

function NodeCard({ node }: { node: IdentityNode }) {
  const visual = nodeVisual(node.mode, node.allowLateralExec);
  return (
    <article
      className={[
        "node",
        `node--${visual.color}`,
        visual.dashed ? "node--dashed" : "",
        visual.severed ? "node--severed" : "",
      ]
        .filter(Boolean)
        .join(" ")}
    >
      <header className="node__header">
        <span className="node__id" title={node.identityId}>
          {node.identityId}
        </span>
        <span className={`mode-tag mode-tag--${visual.color}`}>{visual.label}</span>
      </header>
      <p className="node__meta">
        {node.endpoint} · {node.status}
      </p>
      {node.clusterId ? <p className="node__cluster">cluster {node.clusterId}</p> : null}
      {visual.severed ? (
        <p className="node__severed">east-west lateral exec severed</p>
      ) : null}
    </article>
  );
}

export function Topology({ state }: { state: TopologyState }) {
  const production = identitiesByVisual(state, "production");
  const honeypot = identitiesByVisual(state, "honeypot");
  const clusters = new Map<string, IdentityNode[]>();
  for (const node of honeypot) {
    const key = node.clusterId ?? "unclustered";
    const members = clusters.get(key) ?? [];
    members.push(node);
    clusters.set(key, members);
  }
  const meshEdges = [...state.nodes.values()]
    .filter(
      (node) =>
        node.endpoint.endsWith("/api/agents/invoke") || state.severedEdges.has(node.identityId),
    )
    .sort((a, b) => a.identityId.localeCompare(b.identityId));
  const total = state.nodes.size;

  return (
    <section className="panel topology" aria-label="Live identity topology">
      <div className="panel__head">
        <div>
          <h2>Live topology</h2>
          <p className="panel__sub">
            {total === 0
              ? "No identities observed yet"
              : `${total} identities · ${honeypot.length} diverted · ${state.severedEdges.size} severed edges`}
          </p>
        </div>
        {state.stale ? <span className="stale-pill">STALE</span> : null}
      </div>

      {total === 0 ? (
        <p className="empty-state">
          No data — waiting for telemetry events from the Defense Core.
        </p>
      ) : (
        <div className="topology-grid">
          <div className="topology-column">
            <div className="hub hub--production">
              <span className="hub__dot" />
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="square" strokeLinejoin="miter" style={{ marginRight: 4 }}>
                <rect x="2" y="2" width="20" height="8" />
                <rect x="2" y="14" width="20" height="8" />
                <line x1="6" y1="6" x2="6.01" y2="6" />
                <line x1="6" y1="18" x2="6.01" y2="18" />
              </svg>
              Production Active
            </div>
            <div className="hub-nodes">
              {production.length === 0 ? (
                <p className="empty-state empty-state--small">No production nodes</p>
              ) : (
                production.map((node) => <NodeCard key={node.identityId} node={node} />)
              )}
            </div>
          </div>

          <div className="topology-column">
            <div className="hub hub--honeypot">
              <span className="hub__dot" />
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" style={{ marginRight: 4 }}>
                <circle cx="12" cy="12" r="10" />
                <circle cx="12" cy="12" r="6" />
                <circle cx="12" cy="12" r="2" />
              </svg>
              Shadow Honeypot
            </div>
            <div className="hub-nodes">
              {honeypot.length === 0 ? (
                <p className="empty-state empty-state--small">No diverted identities</p>
              ) : (
                [...clusters.entries()]
                  .sort(([a], [b]) => a.localeCompare(b))
                  .map(([clusterId, nodes]) => (
                    <div className="cluster" key={clusterId}>
                      <p className="cluster__title">swarm_cluster_id · {clusterId}</p>
                      <div className="cluster__nodes">
                        {nodes.map((node) => (
                          <NodeCard key={node.identityId} node={node} />
                        ))}
                      </div>
                    </div>
                  ))
              )}
            </div>
          </div>
        </div>
      )}

      <div className="mesh-panel">
        <div className="mesh-panel__head">
          <h3>East-west agent mesh</h3>
          <span className="panel__sub">POST /api/agents/invoke edges</span>
        </div>
        {meshEdges.length === 0 ? (
          <p className="empty-state empty-state--small">No agent-mesh edges observed</p>
        ) : (
          <ul className="mesh-edges">
            {meshEdges.map((node) => {
              const severed = state.severedEdges.has(node.identityId);
              return (
                <li className="mesh-edge" key={node.identityId}>
                  <span className="mesh-edge__id">{node.identityId}</span>
                  <span
                    className={`mesh-edge__line ${severed ? "is-severed" : "is-open"}`}
                    aria-hidden="true"
                  >
                    <span className="mesh-edge__cut">{severed ? "✕" : "→"}</span>
                  </span>
                  <span className={`mesh-edge__state ${severed ? "is-severed" : "is-open"}`}>
                    {severed ? "severed" : "open"}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div className="legend" aria-label="Topology legend">
        <span className="legend__item">
          <span className="legend__swatch legend__swatch--green" /> production
        </span>
        <span className="legend__item">
          <span className="legend__swatch legend__swatch--amber" /> mutate (dashed)
        </span>
        <span className="legend__item">
          <span className="legend__swatch legend__swatch--red" /> honeypot / quarantine
        </span>
        <span className="legend__item">
          <span className="legend__swatch legend__swatch--severed" /> severed edge
        </span>
      </div>
    </section>
  );
}
