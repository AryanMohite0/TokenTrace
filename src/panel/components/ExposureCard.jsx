import React, { useState } from "react";
import { Check, ChevronDown, ChevronUp, ExternalLink, ShieldCheck } from "lucide-react";
import {
  NEXT_STEP_GUIDANCE,
  formatCandidateLabel,
  formatMatchType,
  formatTimestamp,
  getFindingExplanation,
  isDestinationTrusted
} from "../services/dataAdapter.js";
import { GlassCard } from "./GlassCard.jsx";
import { SeverityBadge } from "./SeverityBadge.jsx";
import { ConfirmDialog } from "./FeedbackStates.jsx";

export function ExposureCard({
  alert,
  trustedOrigins,
  busyAction,
  onTrustDestination
}) {
  const [expanded, setExpanded] = useState(false);
  const [confirmTrustOpen, setConfirmTrustOpen] = useState(false);

  const destination = alert.destinationOrigin || "Unknown destination";
  const trusted = isDestinationTrusted(trustedOrigins, alert.sourceOrigin, alert.destinationOrigin);
  const explanation = getFindingExplanation(alert.candidateKind);
  const canTrust = Boolean(alert.sourceOrigin && alert.destinationOrigin);

  return (
    <GlassCard as="article" className="tt-stack tt-fade-in">
      <div className="tt-section-head">
        <div className="tt-wrap-anywhere">
          <div className="tt-eyebrow">{alert.method || "REQUEST"} · {formatTimestamp(alert.timestamp)}</div>
          <h3 className="tt-h2 tt-wrap-anywhere">{destination}</h3>
        </div>
        <SeverityBadge severity={alert.severity} />
      </div>

      <p className="tt-body">
        An authentication-like value ({formatCandidateLabel(alert.candidateLabel)}) was observed in a{" "}
        <strong>{alert.method || "HTTP"}</strong> request toward this destination.
      </p>

      <div className="tt-actions">
        <button
          type="button"
          className="tt-btn-ghost"
          aria-expanded={expanded}
          onClick={() => setExpanded(prev => !prev)}
        >
          {expanded ? <ChevronUp size={14} aria-hidden="true" /> : <ChevronDown size={14} aria-hidden="true" />}
          <span>{expanded ? "Hide exposure details" : "Inspect details"}</span>
        </button>

        {trusted ? (
          <span className="tt-pill success">
            <Check size={12} aria-hidden="true" />
            <span>Destination trusted</span>
          </span>
        ) : null}
      </div>

      {expanded ? (
        <div className="tt-stack tt-fade-in">
          <p className="tt-muted-copy">{explanation.confidenceNote}</p>

          <div className="tt-kv-grid">
            <span className="tt-kv-label">Website</span>
            <span className="tt-mono">{alert.sourceOrigin || "Unavailable"}</span>
            <span className="tt-kv-label">Destination</span>
            <span className="tt-mono">
              <ExternalLink size={11} aria-hidden="true" style={{ verticalAlign: "middle", marginRight: "4px" }} />
              {destination}
            </span>
            <span className="tt-kv-label">Storage source</span>
            <span>{alert.sourceType || "Browser storage"}</span>
            <span className="tt-kv-label">Candidate type</span>
            <span>{formatCandidateLabel(alert.candidateLabel)}</span>
            <span className="tt-kv-label">Match method</span>
            <span>{formatMatchType(alert.matchType)}</span>
            <span className="tt-kv-label">Value handling</span>
            <span>Hashed in memory only (raw value excluded)</span>
          </div>

          <div className="glass-subcard tt-stack-sm">
            <strong className="tt-h2">What this proves — and what it does not</strong>
            <p className="tt-muted-copy">
              TokenTrace observed an outbound fingerprint match in browser request metadata. It cannot prove whether the remote destination accepted, stored, or replayed the credential.
            </p>
          </div>

          <div className="glass-subcard tt-stack-sm">
            <strong className="tt-h2">Recommended next steps</strong>
            <ol className="tt-steps-list">
              {NEXT_STEP_GUIDANCE.map(step => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </div>

          {canTrust && !trusted ? (
            <div className="tt-stack-sm">
              {!confirmTrustOpen ? (
                <div className="tt-actions">
                  <button
                    type="button"
                    className="tt-btn tt-btn-secondary tt-btn-sm"
                    disabled={busyAction}
                    onClick={() => setConfirmTrustOpen(true)}
                  >
                    <ShieldCheck size={14} aria-hidden="true" />
                    <span>Mark destination trusted for this site</span>
                  </button>
                </div>
              ) : (
                <ConfirmDialog
                  open={confirmTrustOpen}
                  title="Trust destination for this site?"
                  message={`Future requests from ${alert.sourceOrigin} to ${alert.destinationOrigin} will be treated as approved destinations for this site only.`}
                  confirmLabel="Confirm trust"
                  busy={busyAction}
                  onCancel={() => setConfirmTrustOpen(false)}
                  onConfirm={async () => {
                    const ok = await onTrustDestination(alert.sourceOrigin, alert.destinationOrigin);
                    if (ok) setConfirmTrustOpen(false);
                  }}
                />
              )}
            </div>
          ) : null}
        </div>
      ) : null}
    </GlassCard>
  );
}

