import React, { useState } from "react";
import { FlaskConical, Play, PlusCircle, RefreshCw, Trash2 } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";
import { StatusIndicator } from "../components/StatusIndicator.jsx";
import { ConfirmDialog, ErrorState, LoadingState } from "../components/FeedbackStates.jsx";

export function ReplayLab({ connected, labHook, timelineLab }) {
  const [scenario, setScenario] = useState("http_get_post_dns");
  const [confirmCleanup, setConfirmCleanup] = useState(false);

  const activeLab = labHook.labStatus || timelineLab || null;
  const sessionId = activeLab?.lab_session?.lab_session_id || "Not started";
  const ev = activeLab?.evidence_availability || null;

  if (!connected) {
    return (
      <GlassCard className="tt-stack">
        <div className="tt-eyebrow">Exposure Replay Lab</div>
        <h2 className="tt-h2">Companion pairing required</h2>
        <p className="tt-muted-copy">
          Pair the companion to launch controlled Docker/Zeek Track B replays and inspect Track A vs. Track B evidence counts.
        </p>
      </GlassCard>
    );
  }

  return (
    <GlassCard className="tt-stack">
      <div className="tt-section-head">
        <div>
          <div className="tt-eyebrow">Controlled test tracks</div>
          <h2 className="tt-h2">Exposure Replay Lab</h2>
        </div>
        <FlaskConical size={16} aria-hidden="true" />
      </div>

      <p className="tt-muted-copy">
        Track A (Windows Chrome loopback on 127.0.0.1:4173) and Track B (Docker eth0 Zeek replay) are independently executed and recorded. Session grouping never implies correlation.
      </p>

      {labHook.busy ? <LoadingState label="Running lab operation..." /> : null}
      {labHook.error ? <ErrorState title="Replay Lab error" message={labHook.error} onRetry={() => { void labHook.refreshLabStatus(); }} /> : null}

      <div className="glass-subcard tt-stack-sm">
        <div className="tt-section-head" style={{ alignItems: "center" }}>
          <span className="tt-kv-label">Session ID</span>
          <StatusIndicator
            label={ev?.cross_source_correlation_verified ? "Verified" : "Independent tracks"}
            tone="info"
          />
        </div>
        <div className="tt-mono">{sessionId}</div>
        {ev ? (
          <div className="tt-kv-grid">
            <span className="tt-kv-label">Track A (Browser)</span>
            <span>{Number(ev.browser_observations_count) || 0} observation(s)</span>
            <span className="tt-kv-label">Track B (Zeek)</span>
            <span>{Number(ev.network_observations_count) || 0} observation(s)</span>
            <span className="tt-kv-label">Correlated</span>
            <span>{Number(ev.correlation_counts_by_outcome?.correlated) || 0}</span>
            <span className="tt-kv-label">Capture scopes</span>
            <span className="tt-mono">
              {Array.isArray(ev.capture_scopes_present) && ev.capture_scopes_present.length > 0
                ? ev.capture_scopes_present.join(", ")
                : "none"}
            </span>
          </div>
        ) : (
          <p className="tt-muted-copy">Refresh lab status or start a session to inspect counts.</p>
        )}
      </div>

      <div className="glass-subcard tt-stack-sm">
        <strong className="tt-h2">Track A — Browser loopback test page</strong>
        <p className="tt-muted-copy">
          Start the local demo server (<code className="tt-mono">npm run demo</code>) and open <span className="tt-mono">127.0.0.1:4173</span> in Chrome while monitoring is active to exercise Query, JSON, Form, Base64, URL path, and CORS exposures safely with synthetic tokens.
        </p>
      </div>

      <div className="glass-subcard tt-stack-sm">
        <label htmlFor="lab-scenario-select" className="tt-eyebrow">Track B — Docker Zeek scenario</label>
        <select
          id="lab-scenario-select"
          className="tt-select"
          value={scenario}
          onChange={e => setScenario(e.target.value)}
        >
          <option value="http_get_post_dns">HTTP GET/POST + DNS (example.com)</option>
          <option value="http_get">HTTP GET only</option>
          <option value="http_post">HTTP POST only</option>
        </select>
        <div className="tt-actions">
          <button
            type="button"
            className="tt-btn tt-btn-primary tt-btn-sm"
            disabled={labHook.busy}
            onClick={() => { void labHook.runDockerReplay({ scenario }); }}
          >
            <Play size={13} aria-hidden="true" />
            <span>Run Docker replay</span>
          </button>
          <button
            type="button"
            className="tt-btn tt-btn-secondary tt-btn-sm"
            disabled={labHook.busy}
            onClick={() => { void labHook.startSession(); }}
          >
            <PlusCircle size={13} aria-hidden="true" />
            <span>New session</span>
          </button>
          <button
            type="button"
            className="tt-btn-ghost"
            disabled={labHook.busy}
            onClick={() => { void labHook.refreshLabStatus(); }}
          >
            <RefreshCw size={12} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      <div className="tt-actions">
        <button
          type="button"
          className="tt-btn tt-btn-secondary tt-btn-sm"
          disabled={labHook.busy}
          onClick={() => setConfirmCleanup(true)}
        >
          <Trash2 size={13} aria-hidden="true" />
          <span>Cleanup lab containers</span>
        </button>
      </div>

      <ConfirmDialog
        open={confirmCleanup}
        title="Stop and remove managed lab containers?"
        message="Removes TokenTrace-managed Zeek replay containers and temporary unparsed logs while keeping ingested SQLite evidence intact."
        confirmLabel="Confirm cleanup"
        confirmTone="danger"
        busy={labHook.busy}
        onCancel={() => setConfirmCleanup(false)}
        onConfirm={async () => {
          const ok = await labHook.cleanupLab();
          if (ok) setConfirmCleanup(false);
        }}
      />
    </GlassCard>
  );
}

