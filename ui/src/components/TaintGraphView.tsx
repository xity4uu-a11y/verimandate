import { useMemo, useState } from 'react';
import { copyTextToClipboard } from '../lib/exportUtils';
import {
  computeNewTaintLabels,
  formatKindLabel,
  formatLatencyUs,
  formatTimeShort,
  formatTimestamp,
  formatUsd,
  getVerdictTone,
  shortHash
} from '../lib/format';
import { computeTaintGraphLayout, type EdgeStyleKind } from '../lib/graphLayout';
import type { FlightEntry, FlightRecorderBundle } from '../types/api';
import { CheckIcon, CopyIcon } from './Icons';
import { StatusBadge, TaintPill } from './StatusBadge';

interface TaintGraphViewProps {
  bundle: FlightRecorderBundle;
}

type NodeFilter = 'all' | 'blocked' | 'tainted';

function accentColorForVerdict(verdict: string): string {
  const tone = getVerdictTone(verdict);
  switch (tone) {
    case 'pass':
      return 'var(--pass-stroke)';
    case 'warn':
      return 'var(--warn-stroke)';
    case 'fail':
      return 'var(--fail-stroke)';
    default:
      return 'var(--neutral-stroke)';
  }
}

function markerIdForEdge(kind: EdgeStyleKind): string {
  switch (kind) {
    case 'blocked':
      return 'url(#vm-arrow-blocked)';
    case 'cosigned':
      return 'url(#vm-arrow-cosigned)';
    case 'tainted':
      return 'url(#vm-arrow-tainted)';
    default:
      return 'url(#vm-arrow-normal)';
  }
}

function truncateLabel(text: string, maxLen: number): string {
  if (text.length <= maxLen) {
    return text;
  }
  return `${text.slice(0, maxLen - 1)}…`;
}

export function TaintGraphView({ bundle }: TaintGraphViewProps) {
  const defaultSelectedSeq = useMemo(() => {
    const blocked = bundle.entries.find(
      (e) => e.verdict === 'deny' || e.verdict === 'require_approval'
    );
    return blocked?.seq ?? bundle.entries[0]?.seq ?? 1;
  }, [bundle]);

  const [selectedSeq, setSelectedSeq] = useState<number>(defaultSelectedSeq);
  const [zoom, setZoom] = useState<number>(1);
  const [filter, setFilter] = useState<NodeFilter>('all');
  const [copiedField, setCopiedField] = useState<string | null>(null);

  // Keep selectedSeq valid when session switches
  const resolvedSeq = useMemo(() => {
    if (bundle.entries.some((e) => e.seq === selectedSeq)) {
      return selectedSeq;
    }
    return defaultSelectedSeq;
  }, [bundle.entries, selectedSeq, defaultSelectedSeq]);

  const entryBySeq = useMemo(() => {
    const map = new Map<number, FlightEntry>();
    for (const entry of bundle.entries) {
      map.set(entry.seq, entry);
    }
    return map;
  }, [bundle.entries]);

  const layout = useMemo(
    () => computeTaintGraphLayout(bundle.taint_graph),
    [bundle.taint_graph]
  );

  const selectedEntry = entryBySeq.get(resolvedSeq) ?? bundle.entries[0] ?? null;

  const matchingSeqs = useMemo(() => {
    if (filter === 'all') {
      return null;
    }
    const set = new Set<number>();
    for (const node of bundle.taint_graph.nodes) {
      if (
        filter === 'blocked' &&
        (node.verdict === 'deny' ||
          node.verdict === 'cosigned_deny' ||
          node.verdict === 'require_approval')
      ) {
        set.add(node.seq);
      } else if (filter === 'tainted' && node.taint.length > 0) {
        set.add(node.seq);
      }
    }
    return set;
  }, [bundle.taint_graph.nodes, filter]);

  const handleCopy = async (field: string, value: string) => {
    const ok = await copyTextToClipboard(value);
    if (ok) {
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1600);
    }
  };

  const newTaints = selectedEntry
    ? computeNewTaintLabels(selectedEntry.taint_before, selectedEntry.taint_after)
    : [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="graph-workspace">
        {/* Interactive SVG Provenance Graph */}
        <section className="panel" aria-label="Taint Flow Provenance Graph">
          <div className="panel-header">
            <div className="panel-title-group">
              <h2 className="panel-title">Taint Flow Provenance Graph</h2>
              <p className="panel-subtitle">
                Click any node to inspect SHA-256 chain hashes, taint delta, rule ID, and latency.
              </p>
            </div>

            <div className="action-row">
              <div className="segmented" role="group" aria-label="Filter graph nodes">
                <button
                  type="button"
                  className={`segmented-btn ${filter === 'all' ? 'segmented-btn-active' : ''}`}
                  onClick={() => setFilter('all')}
                >
                  All
                </button>
                <button
                  type="button"
                  className={`segmented-btn ${filter === 'blocked' ? 'segmented-btn-active' : ''}`}
                  onClick={() => setFilter('blocked')}
                >
                  Intercepted
                </button>
                <button
                  type="button"
                  className={`segmented-btn ${filter === 'tainted' ? 'segmented-btn-active' : ''}`}
                  onClick={() => setFilter('tainted')}
                >
                  Tainted
                </button>
              </div>

              <div className="segmented" role="group" aria-label="Zoom graph">
                <button
                  type="button"
                  className="segmented-btn"
                  onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.15).toFixed(2))))}
                  aria-label="Zoom out"
                >
                  -
                </button>
                <button
                  type="button"
                  className="segmented-btn tabular"
                  onClick={() => setZoom(1)}
                  title="Reset zoom"
                >
                  {Math.round(zoom * 100)}%
                </button>
                <button
                  type="button"
                  className="segmented-btn"
                  onClick={() => setZoom((z) => Math.min(1.5, Number((z + 0.15).toFixed(2))))}
                  aria-label="Zoom in"
                >
                  +
                </button>
              </div>
            </div>
          </div>

          <div className="graph-canvas-wrap">
            {layout.nodes.length === 0 ? (
              <div className="empty-state">No provenance graph nodes recorded in this session.</div>
            ) : (
              <svg
                className="graph-svg"
                width={Math.round(layout.width * zoom)}
                height={Math.round(layout.height * zoom)}
                viewBox={`0 0 ${layout.width} ${layout.height}`}
                role="img"
                aria-label="Interactive MCP taint provenance directed acyclic graph"
              >
                <defs>
                  <marker
                    id="vm-arrow-normal"
                    markerWidth="8"
                    markerHeight="8"
                    refX="7"
                    refY="4"
                    orient="auto"
                  >
                    <path d="M0,1 L7,4 L0,7 Z" fill="var(--neutral-stroke)" />
                  </marker>
                  <marker
                    id="vm-arrow-tainted"
                    markerWidth="8"
                    markerHeight="8"
                    refX="7"
                    refY="4"
                    orient="auto"
                  >
                    <path d="M0,1 L7,4 L0,7 Z" fill="var(--warn-stroke)" />
                  </marker>
                  <marker
                    id="vm-arrow-blocked"
                    markerWidth="8"
                    markerHeight="8"
                    refX="7"
                    refY="4"
                    orient="auto"
                  >
                    <path d="M0,1 L7,4 L0,7 Z" fill="var(--fail-stroke)" />
                  </marker>
                  <marker
                    id="vm-arrow-cosigned"
                    markerWidth="8"
                    markerHeight="8"
                    refX="7"
                    refY="4"
                    orient="auto"
                  >
                    <path d="M0,1 L7,4 L0,7 Z" fill="var(--pass-stroke)" />
                  </marker>
                </defs>

                {/* Provenance Edges */}
                {layout.edges.map((item) => {
                  const edgeClass = `graph-edge-path graph-edge-${item.styleKind}`;
                  const labelFill =
                    item.styleKind === 'blocked'
                      ? 'var(--fail-text)'
                      : item.styleKind === 'cosigned'
                        ? 'var(--pass-text)'
                        : item.styleKind === 'tainted'
                          ? 'var(--warn-text)'
                          : 'var(--text-muted)';
                  const badgeBg =
                    item.styleKind === 'blocked'
                      ? 'var(--fail-bg)'
                      : item.styleKind === 'cosigned'
                        ? 'var(--pass-bg)'
                        : 'var(--bg-surface)';
                  const badgeStroke =
                    item.styleKind === 'blocked'
                      ? 'var(--fail-border)'
                      : item.styleKind === 'cosigned'
                        ? 'var(--pass-border)'
                        : 'var(--border-default)';

                  const edgeText = truncateLabel(item.edge.label, 20);
                  const pillWidth = Math.max(54, edgeText.length * 6.2 + 14);

                  return (
                    <g key={item.id}>
                      <path
                        d={item.path}
                        className={edgeClass}
                        markerEnd={markerIdForEdge(item.styleKind)}
                      />
                      {edgeText && (
                        <g transform={`translate(${item.labelX}, ${item.labelY})`}>
                          <rect
                            x={-pillWidth / 2}
                            y={-10}
                            width={pillWidth}
                            height={18}
                            rx={9}
                            fill={badgeBg}
                            stroke={badgeStroke}
                            strokeWidth={1}
                          />
                          <text
                            x={0}
                            y={2}
                            textAnchor="middle"
                            fontSize={10}
                            fontFamily="var(--font-mono)"
                            fill={labelFill}
                          >
                            {edgeText}
                          </text>
                        </g>
                      )}
                    </g>
                  );
                })}

                {/* Provenance Nodes */}
                {layout.nodes.map((item) => {
                  const isSelected = item.node.seq === resolvedSeq;
                  const dimmed = matchingSeqs !== null && !matchingSeqs.has(item.node.seq);
                  const accent = accentColorForVerdict(item.node.verdict);
                  const taintPreview = item.node.taint.slice(0, 2);

                  return (
                    <g
                      key={item.node.id}
                      className={`graph-node-group ${isSelected ? 'graph-node-selected' : ''}`}
                      transform={`translate(${item.x}, ${item.y})`}
                      opacity={dimmed ? 0.35 : 1}
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect sequence ${item.node.seq} ${item.node.label}`}
                      onClick={() => setSelectedSeq(item.node.seq)}
                      onKeyDown={(evt) => {
                        if (evt.key === 'Enter' || evt.key === ' ') {
                          evt.preventDefault();
                          setSelectedSeq(item.node.seq);
                        }
                      }}
                    >
                      <rect
                        className="graph-node-rect"
                        width={item.width}
                        height={item.height}
                        rx={10}
                      />
                      <rect x={0} y={0} width={5} height={item.height} rx={2} fill={accent} />

                      {/* Seq & Verdict Header */}
                      <text
                        x={14}
                        y={21}
                        fontSize={10.5}
                        fontFamily="var(--font-mono)"
                        fill="var(--text-muted)"
                      >
                        #{item.node.seq} · {formatKindLabel(item.node.kind)}
                      </text>
                      <circle cx={item.width - 14} cy={17} r={4} fill={accent} />

                      {/* Tool Label */}
                      <text
                        x={14}
                        y={45}
                        fontSize={13}
                        fontWeight={600}
                        fontFamily="var(--font-sans)"
                        fill="var(--text-primary)"
                      >
                        {truncateLabel(item.node.label, 24)}
                      </text>

                      {/* Taint Chips or Clean State */}
                      {taintPreview.length === 0 ? (
                        <text
                          x={14}
                          y={73}
                          fontSize={10.5}
                          fontFamily="var(--font-mono)"
                          fill="var(--text-muted)"
                        >
                          clean context
                        </text>
                      ) : (
                        taintPreview.map((taintLabel, idx) => {
                          const chipText = truncateLabel(taintLabel, 14);
                          const chipX = 14 + idx * 102;
                          return (
                            <g key={taintLabel} transform={`translate(${chipX}, 60)`}>
                              <rect
                                width={96}
                                height={20}
                                rx={4}
                                fill="var(--warn-bg)"
                                stroke="var(--warn-border)"
                                strokeWidth={1}
                              />
                              <text
                                x={48}
                                y={13}
                                textAnchor="middle"
                                fontSize={9.5}
                                fontFamily="var(--font-mono)"
                                fill="var(--warn-text)"
                              >
                                {chipText}
                              </text>
                            </g>
                          );
                        })
                      )}
                    </g>
                  );
                })}
              </svg>
            )}
          </div>

          <div className="graph-legend">
            <span className="legend-item">
              <span className="legend-swatch" style={{ backgroundColor: 'var(--neutral-stroke)' }} />
              Clean flow
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ backgroundColor: 'var(--warn-stroke)' }} />
              Taint propagation
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ backgroundColor: 'var(--fail-stroke)' }} />
              Blocked attack / Rug-Pull
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ backgroundColor: 'var(--pass-stroke)' }} />
              Ed25519 Human Co-Signed
            </span>
          </div>
        </section>

        {/* Cryptographic Node Inspector */}
        <aside className="panel" aria-label="Selected Event Cryptographic Inspector">
          <div className="panel-header">
            <div className="panel-title-group">
              <h2 className="panel-title">
                {selectedEntry ? `Event #${selectedEntry.seq} Inspector` : 'Node Inspector'}
              </h2>
              <p className="panel-subtitle">
                {selectedEntry ? formatTimestamp(selectedEntry.timestamp) : 'Select a node'}
              </p>
            </div>
            {selectedEntry && <StatusBadge verdict={selectedEntry.verdict} />}
          </div>

          <div className="panel-body">
            {!selectedEntry ? (
              <div className="empty-state">Click any graph node or timeline entry to inspect.</div>
            ) : (
              <div className="inspector-stack">
                <div className="kv-grid-2">
                  <div className="kv-block">
                    <span className="kv-label">Tool</span>
                    <span className="mono">{selectedEntry.tool_name}</span>
                  </div>
                  <div className="kv-block">
                    <span className="kv-label">Role</span>
                    <span className="mono">{selectedEntry.role}</span>
                  </div>
                  <div className="kv-block">
                    <span className="kv-label">Rule ID</span>
                    <span className="mono">{selectedEntry.rule_id}</span>
                  </div>
                  <div className="kv-block">
                    <span className="kv-label">Latency / Spend</span>
                    <span className="mono tabular">
                      {formatLatencyUs(selectedEntry.latency_us)} ·{' '}
                      {formatUsd(selectedEntry.spend_usd)}
                    </span>
                  </div>
                </div>

                <div className="kv-block">
                  <span className="kv-label">Firewall Decision Rationale</span>
                  <div className="code-box" style={{ fontFamily: 'var(--font-sans)' }}>
                    {selectedEntry.reason}
                  </div>
                </div>

                <div className="kv-block">
                  <span className="kv-label">Arguments Summary</span>
                  <div className="code-box">{selectedEntry.args_summary || '(none)'}</div>
                </div>

                <div className="kv-block">
                  <span className="kv-label">Taint Before</span>
                  <div className="pill-row">
                    {selectedEntry.taint_before.length === 0 ? (
                      <span className="pill-taint-muted">CLEAN</span>
                    ) : (
                      selectedEntry.taint_before.map((label) => (
                        <TaintPill key={label} label={label} highlight={false} />
                      ))
                    )}
                  </div>
                </div>

                <div className="kv-block">
                  <span className="kv-label">
                    Taint After {newTaints.length > 0 ? `(+${newTaints.length} added)` : ''}
                  </span>
                  <div className="pill-row">
                    {selectedEntry.taint_after.length === 0 ? (
                      <span className="pill-taint-muted">CLEAN</span>
                    ) : (
                      selectedEntry.taint_after.map((label) => (
                        <TaintPill
                          key={label}
                          label={newTaints.includes(label) ? `+ ${label}` : label}
                          highlight={newTaints.includes(label)}
                        />
                      ))
                    )}
                  </div>
                </div>

                <div className="kv-block">
                  <div className="hash-row">
                    <span className="kv-label">SHA-256 prev_hash</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => handleCopy('prev', selectedEntry.prev_hash)}
                    >
                      {copiedField === 'prev' ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                      <span>{copiedField === 'prev' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <div className="code-box">{selectedEntry.prev_hash}</div>
                </div>

                <div className="kv-block">
                  <div className="hash-row">
                    <span className="kv-label">SHA-256 entry_hash</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => handleCopy('entry', selectedEntry.entry_hash)}
                    >
                      {copiedField === 'entry' ? <CheckIcon size={12} /> : <CopyIcon size={12} />}
                      <span>{copiedField === 'entry' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <div className="code-box">{selectedEntry.entry_hash}</div>
                </div>
              </div>
            )}
          </div>
        </aside>
      </div>

      {/* Synchronized Attack Timeline */}
      <section className="panel" aria-label="Attack and Execution Timeline">
        <div className="panel-header">
          <div className="panel-title-group">
            <h2 className="panel-title">Chronological Attack &amp; Execution Timeline</h2>
            <p className="panel-subtitle">
              Deterministic firewall intercept trace synced with the provenance graph above.
            </p>
          </div>
          <span className="nav-pill tabular">{bundle.entries.length} chained events</span>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Seq</th>
                <th>UTC</th>
                <th>Event</th>
                <th>Tool</th>
                <th>Verdict</th>
                <th>Rule</th>
                <th>Latency</th>
                <th>Entry Hash</th>
                <th>Rationale</th>
              </tr>
            </thead>
            <tbody>
              {bundle.entries.map((entry) => {
                const isSelected = entry.seq === resolvedSeq;
                return (
                  <tr
                    key={entry.seq}
                    className={`row-clickable ${isSelected ? 'row-selected' : ''}`}
                    onClick={() => setSelectedSeq(entry.seq)}
                  >
                    <td className="mono tabular">#{entry.seq}</td>
                    <td className="mono tabular">{formatTimeShort(entry.timestamp)}</td>
                    <td>{formatKindLabel(entry.kind)}</td>
                    <td className="mono">{entry.tool_name}</td>
                    <td>
                      <StatusBadge verdict={entry.verdict} />
                    </td>
                    <td className="mono">{entry.rule_id}</td>
                    <td className="mono tabular">{formatLatencyUs(entry.latency_us)}</td>
                    <td className="mono">{shortHash(entry.entry_hash, 8, 4)}</td>
                    <td>{entry.reason}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
