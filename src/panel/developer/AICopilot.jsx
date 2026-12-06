import React from "react";
import { Eye, Send, Sparkles } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";
import { StatusIndicator } from "../components/StatusIndicator.jsx";
import { ErrorState, LoadingState } from "../components/FeedbackStates.jsx";
import { formatEvidenceAssessment } from "../services/dataAdapter.js";

export function AICopilot({ connected, timeline, aiHook, onLoadTimeline }) {
  if (!connected) {
    return (
      <GlassCard className="tt-stack">
        <div className="tt-eyebrow">Opt-in Gemini Copilot</div>
        <h2 className="tt-h2">Companion pairing required</h2>
        <p className="tt-muted-copy">
          Pair with the local companion to preview sanitized evidence locally and optionally request a Gemini explanation.
        </p>
      </GlassCard>
    );
  }

  const browserItems = (Array.isArray(timeline?.items) ? timeline.items : []).filter(
    item => item?.entry_type === "browser_exposure" && typeof item?.event_id === "string"
  );

  const aiStatus = aiHook.preview?.gemini_status || aiHook.aiStatus;
  const statusBadge = !aiStatus
    ? { label: "Status unknown", tone: "neutral" }
    : aiStatus.ready
      ? { label: `Ready (${aiStatus.model_name || "gemini"})`, tone: "success" }
      : aiStatus.disabled_reason === "gemini_disabled"
        ? { label: "Disabled (opt-in off)", tone: "neutral" }
        : aiStatus.disabled_reason === "gemini_unconfigured"
          ? { label: "Unconfigured (no API key)", tone: "warning" }
          : { label: "Unavailable", tone: "danger" };

  return (
    <GlassCard className="tt-stack">
      <div className="tt-section-head">
        <div>
          <div className="tt-eyebrow">Optional AI interpretation</div>
          <h2 className="tt-h2">Gemini Copilot</h2>
        </div>
        <StatusIndicator label={statusBadge.label} tone={statusBadge.tone} live />
      </div>

      <p className="tt-muted-copy">
        Deterministic findings remain authoritative. Only the sanitized metadata preview is ever sent after your explicit consent; raw secrets, cookies, bodies, and HMAC fingerprints never leave your machine.
      </p>

      {aiStatus && !aiStatus.ready ? (
        <div className="tt-banner warning" role="note">
          <Sparkles size={15} aria-hidden="true" style={{ flexShrink: 0, marginTop: "1px" }} />
          <span>
            {aiStatus.disabled_reason === "gemini_disabled"
              ? <>Gemini routes are currently disabled on the companion (<code className="tt-mono">TOKENTRACE_GEMINI_ENABLED</code> is off). You can still generate sanitized previews locally.</>
              : <>No <code className="tt-mono">GEMINI_API_KEY</code> or <code className="tt-mono">GOOGLE_API_KEY</code> is configured on the companion host. Sanitized preview remains available locally.</>}
          </span>
        </div>
      ) : null}

      <div className="tt-stack-sm">
        <label htmlFor="ai-incident-select" className="tt-eyebrow">Select browser exposure incident</label>
        <select
          id="ai-incident-select"
          className="tt-select"
          value={aiHook.selectedEventId}
          onChange={e => aiHook.selectIncident(e.target.value)}
        >
          {browserItems.length === 0 ? (
            <option value="">Load timeline to list browser exposures</option>
          ) : (
            <>
              <option value="">Choose a browser exposure...</option>
              {browserItems.map(item => (
                <option key={item.event_id} value={item.event_id}>
                  {item.request_method || "REQ"} {item.destination_origin || ""} ({item.correlation?.outcome || "not_evaluated"})
                </option>
              ))}
            </>
          )}
        </select>

        <div className="tt-actions">
          <button
            type="button"
            className="tt-btn tt-btn-secondary tt-btn-sm"
            disabled={aiHook.loadingPreview || !aiHook.selectedEventId}
            onClick={() => { void aiHook.requestPreview(aiHook.selectedEventId); }}
          >
            <Eye size={13} aria-hidden="true" />
            <span>Preview sanitized evidence</span>
          </button>
          {browserItems.length === 0 && onLoadTimeline ? (
            <button
              type="button"
              className="tt-btn-ghost"
              onClick={() => { void onLoadTimeline(); }}
            >
              Load timeline incidents
            </button>
          ) : null}
        </div>
      </div>

      {aiHook.loadingPreview ? <LoadingState label="Building sanitized preview locally..." /> : null}
      {aiHook.loadingAnalysis ? <LoadingState label="Waiting for validated Gemini explanation..." /> : null}
      {aiHook.error ? (
        <ErrorState
          title="Gemini Copilot notice"
          message={aiHook.error}
          onRetry={aiHook.preview ? () => { void aiHook.approveAndAnalyze(); } : undefined}
        />
      ) : null}

      {aiHook.preview ? (
        <div className="tt-confirm-box tt-fade-in" role="region" aria-label="Sanitized evidence preview">
          <strong className="tt-h2">Sanitized outbound preview</strong>
          <p className="tt-muted-copy">
            Review exact metadata before granting one-time consent to send this payload to Gemini.
          </p>
          <div className="tt-kv-grid">
            <span className="tt-kv-label">Deterministic</span>
            <span>{aiHook.preview.deterministic_outcome}</span>
            <span className="tt-kv-label">Capture scope</span>
            <span className="tt-mono">{aiHook.preview.capture_scope}</span>
            <span className="tt-kv-label">Digest</span>
            <span className="tt-mono">{String(aiHook.preview.preview_digest || "").slice(0, 16)}...</span>
            <span className="tt-kv-label">Allowed IDs</span>
            <span className="tt-mono">
              {Array.isArray(aiHook.preview.allowed_evidence_ids)
                ? aiHook.preview.allowed_evidence_ids.join(", ")
                : "none"}
            </span>
          </div>
          <div className="tt-actions">
            <button
              type="button"
              className="tt-btn tt-btn-primary tt-btn-sm"
              disabled={aiHook.loadingAnalysis || !aiStatus?.ready}
              onClick={() => { void aiHook.approveAndAnalyze(); }}
            >
              <Send size={13} aria-hidden="true" />
              <span>Approve &amp; ask Gemini</span>
            </button>
            <button
              type="button"
              className="tt-btn tt-btn-secondary tt-btn-sm"
              disabled={aiHook.loadingAnalysis}
              onClick={aiHook.cancelPreview}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : null}

      {aiHook.analysis ? (
        <div className="glass-subcard tt-stack-sm tt-fade-in" role="region" aria-label="AI explanation result">
          <div className="tt-section-head" style={{ alignItems: "center" }}>
            <div className="tt-eyebrow">AI explanation (subordinate to deterministic verdict)</div>
            <StatusIndicator
              label={formatEvidenceAssessment(aiHook.analysis.interpretation?.evidence_assessment).label}
              tone={formatEvidenceAssessment(aiHook.analysis.interpretation?.evidence_assessment).tone}
            />
          </div>
          <p className="tt-body tt-wrap-anywhere">{aiHook.analysis.interpretation?.summary}</p>

          {Array.isArray(aiHook.analysis.interpretation?.uncertainty_notes) && aiHook.analysis.interpretation.uncertainty_notes.length > 0 ? (
            <div className="tt-stack-sm">
              <strong className="tt-eyebrow">Limitations &amp; uncertainty</strong>
              <ul className="tt-steps-list">
                {aiHook.analysis.interpretation.uncertainty_notes.map(note => (
                  <li key={note}>{note}</li>
                ))}
              </ul>
            </div>
          ) : null}

          {Array.isArray(aiHook.analysis.interpretation?.recommended_next_steps) && aiHook.analysis.interpretation.recommended_next_steps.length > 0 ? (
            <div className="tt-stack-sm">
              <strong className="tt-eyebrow">Suggested follow-ups</strong>
              <ul className="tt-steps-list">
                {aiHook.analysis.interpretation.recommended_next_steps.map(step => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="tt-stack-sm">
            <span className="tt-eyebrow">Verified evidence references</span>
            <span className="tt-mono">
              {(aiHook.analysis.interpretation?.cited_evidence_ids || []).join(", ") || "none"}
            </span>
          </div>
        </div>
      ) : null}

      {Array.isArray(aiHook.savedAnalyses) && aiHook.savedAnalyses.length > 0 ? (
        <div className="tt-stack-sm" role="region" aria-label="Saved AI analyses">
          <div className="tt-section-head">
            <span className="tt-eyebrow">Saved AI analyses ({aiHook.savedAnalyses.length})</span>
          </div>
          <div className="tt-list">
            {aiHook.savedAnalyses.slice(0, 5).map(saved => (
              <button
                key={saved.analysis_id}
                type="button"
                className="tt-btn tt-btn-secondary tt-btn-sm"
                onClick={() => aiHook.selectIncident(saved.browser_event_id)}
              >
                <Sparkles size={13} aria-hidden="true" />
                <span className="tt-truncate">
                  {saved.model_name || "gemini"} · {String(saved.browser_event_id || "").slice(0, 8)} · {saved.deterministic_outcome || "evaluated"}
                </span>
              </button>
            ))}
          </div>
        </div>
      ) : null}
    </GlassCard>
  );
}

