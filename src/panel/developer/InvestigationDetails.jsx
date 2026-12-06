import React from "react";
import { getCorrelationOutcomeMeta, formatTimestamp } from "../services/dataAdapter.js";

export function InvestigationDetails({ item }) {
  if (item.entry_type === "browser_exposure") {
    const corr = item.correlation || {};
    const outcomeMeta = getCorrelationOutcomeMeta(corr.outcome);
    const runIds = Array.isArray(corr.candidate_run_ids) ? corr.candidate_run_ids : [];
    const uids = Array.isArray(corr.candidate_zeek_uids) ? corr.candidate_zeek_uids : [];
    const signals = Array.isArray(corr.matched_signals) ? corr.matched_signals : [];
    const isExpired = corr.evidence_status === "source_expired";

    return (
      <div className="tt-stack-sm tt-fade-in" style={{ marginTop: "8px" }}>
        <div className="tt-kv-grid">
          <span className="tt-kv-label">Outcome</span>
          <span>{outcomeMeta.label}{isExpired ? " (source expired)" : ""}</span>
          <span className="tt-kv-label">Event ID</span>
          <span className="tt-mono">{item.event_id}</span>
          <span className="tt-kv-label">Website</span>
          <span className="tt-mono">{item.source_origin || "Unavailable"}</span>
          <span className="tt-kv-label">Capture scope</span>
          <span className="tt-mono">{corr.capture_scope || "unknown_capture_scope"}</span>
          <span className="tt-kv-label">Signals</span>
          <span>{signals.length > 0 ? signals.join(", ") : "None"}</span>
          <span className="tt-kv-label">Zeek runs</span>
          <span className="tt-mono">{runIds.length > 0 ? runIds.join(", ") : "None"}</span>
          <span className="tt-kv-label">Candidates</span>
          <span>
            {Number(corr.candidate_count) || 0}
            {corr.candidates_truncated ? " (truncated to limit)" : ""}
            {uids.length > 0 ? ` · ${uids.join(", ")}` : ""}
          </span>
        </div>
        {corr.explanation ? <p className="tt-muted-copy">{corr.explanation}</p> : null}
      </div>
    );
  }

  return (
    <div className="tt-stack-sm tt-fade-in" style={{ marginTop: "8px" }}>
      <div className="tt-kv-grid">
        <span className="tt-kv-label">Record ID</span>
        <span className="tt-mono">{item.event_id || "Unavailable"}</span>
        <span className="tt-kv-label">Zeek UID</span>
        <span className="tt-mono">{item.zeek_uid || "none"}</span>
        <span className="tt-kv-label">Port / Proto</span>
        <span>{item.destination_port ?? "n/a"} · {item.protocol || "unknown"}</span>
        <span className="tt-kv-label">Capture scope</span>
        <span className="tt-mono">{item.capture_scope || "unknown"}</span>
        <span className="tt-kv-label">Observed at</span>
        <span>{formatTimestamp(item.occurred_at)}</span>
      </div>
      <p className="tt-muted-copy">
        Independent Zeek network record. Unlinked records never imply correlation with browser exposures.
      </p>
    </div>
  );
}

