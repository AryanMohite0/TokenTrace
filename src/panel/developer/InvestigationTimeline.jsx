import React, { useState } from "react";
import { ChevronDown, ChevronUp, GitCompare, ListFilter, RefreshCw } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";
import { StatusIndicator } from "../components/StatusIndicator.jsx";
import { EmptyState, ErrorState, LoadingState } from "../components/FeedbackStates.jsx";
import { formatTimestamp, getCorrelationOutcomeMeta } from "../services/dataAdapter.js";
import { InvestigationDetails } from "./InvestigationDetails.jsx";

const PAGE_SIZE = 8;

export function InvestigationTimeline({ connected, timelineHook }) {
  const [expandedId, setExpandedId] = useState(null);
  const [page, setPage] = useState(0);

  const {
    timeline,
    outcomeFilter,
    setOutcomeFilter,
    loading,
    error,
    loadTimeline,
    runCorrelation
  } = timelineHook;

  if (!connected) {
    return (
      <GlassCard className="tt-stack">
        <div className="tt-eyebrow">Cross-layer correlation</div>
        <h2 className="tt-h2">Companion pairing required</h2>
        <p className="tt-muted-copy">
          Pair the companion to evaluate deterministic correlation and view browser and Zeek evidence with explicit capture-scope provenance.
        </p>
      </GlassCard>
    );
  }

  const allItems = Array.isArray(timeline?.items) ? timeline.items : [];
  const total = Number(timeline?.total) || allItems.length;
  const maxPage = Math.max(0, Math.ceil(allItems.length / PAGE_SIZE) - 1);
  const safePage = Math.min(page, maxPage);
  const pageItems = allItems.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE);

  return (
    <GlassCard className="tt-stack">
      <div className="tt-section-head">
        <div>
          <div className="tt-eyebrow">Deterministic provenance</div>
          <h2 className="tt-h2">Investigation timeline ({total})</h2>
        </div>
        <ListFilter size={16} aria-hidden="true" />
      </div>

      <p className="tt-muted-copy">
        Deterministic matching retains exact capture-scope provenance and never infers links solely from hostnames or timestamps.
      </p>

      <div className="tt-stack-sm">
        <label htmlFor="timeline-outcome-select" className="tt-eyebrow">Filter by outcome</label>
        <select
          id="timeline-outcome-select"
          className="tt-select"
          value={outcomeFilter}
          onChange={e => {
            const next = e.target.value;
            setOutcomeFilter(next);
            setPage(0);
            void loadTimeline({ outcome: next });
          }}
        >
          <option value="">All outcomes</option>
          <option value="correlated">Correlated</option>
          <option value="ambiguous">Ambiguous</option>
          <option value="outside_capture_scope">Outside capture scope</option>
          <option value="insufficient_evidence">Insufficient evidence</option>
          <option value="uncorrelated">Uncorrelated</option>
          <option value="network_telemetry_unavailable">Telemetry unavailable</option>
        </select>
      </div>

      <div className="tt-actions">
        <button
          type="button"
          className="tt-btn tt-btn-primary tt-btn-sm"
          disabled={loading}
          onClick={() => {
            setPage(0);
            void runCorrelation();
          }}
        >
          <GitCompare size={13} aria-hidden="true" />
          <span>Run correlation</span>
        </button>
        <button
          type="button"
          className="tt-btn tt-btn-secondary tt-btn-sm"
          disabled={loading}
          onClick={() => {
            setPage(0);
            void loadTimeline();
          }}
        >
          <RefreshCw size={13} aria-hidden="true" />
          <span>Load timeline</span>
        </button>
      </div>

      {loading ? <LoadingState label="Evaluating or loading evidence timeline..." /> : null}
      {error ? <ErrorState title="Timeline request failed" message={error} onRetry={() => { void loadTimeline(); }} /> : null}

      {!timeline ? (
        <EmptyState
          title="Timeline not loaded yet"
          description="Click Run correlation or Load timeline to inspect persisted browser exposures and independent Zeek observations."
          icon={GitCompare}
        />
      ) : pageItems.length === 0 ? (
        <EmptyState
          title="No matching timeline items"
          description="Try clearing the outcome filter or run new observations."
          icon={ListFilter}
        />
      ) : (
        <>
          <div className="tt-list-scroll">
            {pageItems.map((item, idx) => {
              const key = item.event_id || `${item.entry_type}-${idx}`;
              const isOpen = expandedId === key;
              const isBrowser = item.entry_type === "browser_exposure";
              const title = isBrowser
                ? `${item.request_method || "REQ"} ${item.destination_origin || ""}`.trim()
                : `${item.network_event_type || "network"} ${item.hostname || item.destination_ip || ""}`.trim();

              const badge = isBrowser
                ? item.correlation?.evidence_status === "source_expired"
                  ? { label: "Evidence expired", tone: "danger" }
                  : getCorrelationOutcomeMeta(item.correlation?.outcome)
                : { label: item.correlation_status || "unlinked", tone: "neutral" };

              return (
                <div key={key} className="glass-subcard tt-stack-sm">
                  <div className="tt-section-head">
                    <div className="tt-wrap-anywhere">
                      <strong className="tt-body tt-wrap-anywhere" style={{ fontWeight: 700 }}>{title}</strong>
                      <div className="tt-muted-copy">{formatTimestamp(item.occurred_at)}</div>
                    </div>
                    <StatusIndicator label={badge.label} tone={badge.tone} />
                  </div>
                  <div>
                    <button
                      type="button"
                      className="tt-btn-ghost"
                      aria-expanded={isOpen}
                      onClick={() => setExpandedId(isOpen ? null : key)}
                    >
                      {isOpen ? <ChevronUp size={13} aria-hidden="true" /> : <ChevronDown size={13} aria-hidden="true" />}
                      <span>{isOpen ? "Hide provenance" : "View provenance"}</span>
                    </button>
                  </div>
                  {isOpen ? <InvestigationDetails item={item} /> : null}
                </div>
              );
            })}
          </div>

          {allItems.length > PAGE_SIZE ? (
            <div className="tt-section-head" style={{ alignItems: "center" }}>
              <span className="tt-muted-copy">
                Page {safePage + 1} of {maxPage + 1}
              </span>
              <div className="tt-actions">
                <button
                  type="button"
                  className="tt-btn tt-btn-secondary tt-btn-sm"
                  disabled={safePage === 0}
                  onClick={() => setPage(p => Math.max(0, p - 1))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="tt-btn tt-btn-secondary tt-btn-sm"
                  disabled={safePage >= maxPage}
                  onClick={() => setPage(p => Math.min(maxPage, p + 1))}
                >
                  Next
                </button>
              </div>
            </div>
          ) : null}
        </>
      )}
    </GlassCard>
  );
}

