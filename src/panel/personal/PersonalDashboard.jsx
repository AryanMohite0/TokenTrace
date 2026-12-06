import React, { useState } from "react";
import { Globe, Lock, Play, RefreshCw, ShieldAlert, Square, Trash2 } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";
import { StatusIndicator } from "../components/StatusIndicator.jsx";
import { ExposureCard } from "../components/ExposureCard.jsx";
import { ConfirmDialog, EmptyState, LoadingState } from "../components/FeedbackStates.jsx";
import { PrivacyCenter } from "./PrivacyCenter.jsx";

export function PersonalDashboard({ dashboard }) {
  const [subtab, setSubtab] = useState("overview");
  const [clearDialogOpen, setClearDialogOpen] = useState(false);

  const {
    loading,
    busyAction,
    activeTab,
    activeOrigin,
    isPermissionPendingTab,
    monitored,
    candidateCount,
    alerts,
    siteAlerts,
    trustedOrigins,
    transientNotice,
    feedback,
    enableMonitoring,
    stopMonitoring,
    rescanTab,
    clearAlerts,
    trustDestination,
    revokeTrustDestination
  } = dashboard;

  const siteTitle = !activeTab?.id
    ? "No active browser tab"
    : activeOrigin
      ? activeOrigin
      : isPermissionPendingTab
        ? "Website access required"
        : "Unsupported browser page";

  const statusTone = monitored ? "success" : activeOrigin ? "neutral" : "warning";
  const statusLabel = monitored ? "Monitoring active" : activeOrigin ? "Idle on this tab" : "Not monitorable";

  const siteDescription = !activeTab?.id
    ? "Select a normal HTTP or HTTPS webpage to inspect local storage and supported outbound request metadata."
    : !activeOrigin
      ? isPermissionPendingTab
        ? "Click Enable monitoring to grant optional HTTP/HTTPS access for inspecting this website."
        : "Browser-internal pages (chrome://, chrome-extension://, about:blank) cannot be monitored."
      : monitored
        ? "Active on this tab. Credential candidates are hashed in session memory; raw secrets never leave your browser."
        : transientNotice?.text || "Monitoring is off for this tab. Enable monitoring to check supported outbound requests.";

  return (
    <div id="workspace-panel-personal" role="tabpanel" aria-labelledby="mode-tab-personal" className="tt-stack">
      <div className="tt-subtabs" role="tablist" aria-label="Personal security views">
        <button
          type="button"
          role="tab"
          aria-selected={subtab === "overview"}
          className={`tt-subtab-btn ${subtab === "overview" ? "active" : ""}`}
          onClick={() => setSubtab("overview")}
        >
          <Globe size={13} aria-hidden="true" />
          <span>Site overview</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subtab === "privacy"}
          className={`tt-subtab-btn ${subtab === "privacy" ? "active" : ""}`}
          onClick={() => setSubtab("privacy")}
        >
          <Lock size={13} aria-hidden="true" />
          <span>Privacy &amp; trust</span>
        </button>
      </div>

      {loading ? <LoadingState label="Checking active browser tab..." /> : null}

      {feedback ? (
        <div className={`tt-banner ${feedback.tone || "info"}`} role="status" aria-live="polite">
          <span>{feedback.text}</span>
        </div>
      ) : null}

      {subtab === "privacy" ? (
        <PrivacyCenter
          alertsCount={alerts.length}
          trustedOrigins={trustedOrigins}
          busyAction={busyAction}
          onRevokeTrust={revokeTrustDestination}
          onClearAlerts={clearAlerts}
        />
      ) : (
        <>
          <GlassCard strong className="tt-stack">
            <div className="tt-stack-sm">
              <div className="tt-section-head" style={{ alignItems: "center" }}>
                <div className="tt-eyebrow">Active website</div>
                <StatusIndicator label={statusLabel} tone={statusTone} live />
              </div>
              <h1 className="tt-h1 tt-wrap-anywhere">{siteTitle}</h1>
            </div>

            <p className="tt-body">{siteDescription}</p>

            <div className="tt-actions">
              <button
                type="button"
                className="tt-btn tt-btn-primary"
                disabled={busyAction || !activeOrigin || monitored}
                onClick={() => { void enableMonitoring(); }}
              >
                <Play size={14} aria-hidden="true" />
                <span>{monitored ? "Monitoring active" : "Enable monitoring"}</span>
              </button>
              <button
                type="button"
                className="tt-btn tt-btn-secondary"
                disabled={busyAction || !monitored}
                onClick={() => { void stopMonitoring(); }}
              >
                <Square size={13} aria-hidden="true" />
                <span>Stop</span>
              </button>
            </div>

            <p className="tt-muted-copy">
              Optional HTTP/HTTPS permission is requested only when you start monitoring. Local matching runs strictly inside Chrome without external services.
            </p>
          </GlassCard>

          <section className="tt-metrics-grid" aria-label="Observed local counts">
            <div className="tt-metric-tile">
              <span className="tt-metric-value">{candidateCount}</span>
              <span className="tt-metric-label">Candidate items hashed (this tab)</span>
            </div>
            <div className="tt-metric-tile">
              <span className="tt-metric-value">{siteAlerts.length}</span>
              <span className="tt-metric-label">Observed findings (this site)</span>
            </div>
          </section>

          <GlassCard className="tt-stack">
            <div className="tt-section-head">
              <div>
                <div className="tt-eyebrow">Recent activity</div>
                <h2 className="tt-h2">Exposure findings</h2>
              </div>
              <button
                type="button"
                className="tt-btn-ghost"
                disabled={busyAction || alerts.length === 0}
                onClick={() => setClearDialogOpen(true)}
              >
                <Trash2 size={13} aria-hidden="true" />
                <span>Clear history ({alerts.length})</span>
              </button>
            </div>

            <ConfirmDialog
              open={clearDialogOpen}
              title="Clear all finding history?"
              message="This deletes stored finding alerts across all websites. Active monitoring sessions and trusted destinations are preserved."
              confirmLabel="Confirm clear all"
              confirmTone="danger"
              busy={busyAction}
              onCancel={() => setClearDialogOpen(false)}
              onConfirm={async () => {
                const ok = await clearAlerts();
                if (ok) setClearDialogOpen(false);
              }}
            />

            {siteAlerts.length === 0 ? (
              <EmptyState
                title="Your browser is currently showing no exposure findings."
                description="TokenTrace has not matched a candidate credential in the supported outbound request data inspected for this site. Absence of alerts does not prove every channel or HttpOnly cookie is safe."
                icon={ShieldAlert}
              />
            ) : (
              <div className="tt-stack">
                {siteAlerts.map(alert => (
                  <ExposureCard
                    key={alert.id || `${alert.destinationOrigin}-${alert.timestamp}`}
                    alert={alert}
                    trustedOrigins={trustedOrigins}
                    busyAction={busyAction}
                    onTrustDestination={trustDestination}
                  />
                ))}
              </div>
            )}
          </GlassCard>

          <details className="glass-card">
            <summary className="tt-h2" style={{ cursor: "pointer" }}>
              What TokenTrace can and cannot observe
            </summary>
            <p className="tt-muted-copy" style={{ marginTop: "8px" }}>
              TokenTrace compares keyed HMAC fingerprints from JavaScript-readable localStorage, sessionStorage, and non-HttpOnly document.cookie against supported top-frame HTTP(S) URLs, query parameters, URL-encoded forms, and bounded request bodies. It does not read HttpOnly cookies, Authorization headers, WebSocket frames, WebRTC channels, encrypted remote payloads, or subframe requests, and it never blocks requests or rotates account passwords automatically.
            </p>
          </details>

          <footer className="tt-footer">
            <button
              type="button"
              className="tt-btn-ghost"
              disabled={busyAction || !monitored}
              onClick={() => { void rescanTab(); }}
            >
              <RefreshCw size={13} aria-hidden="true" />
              <span>Rescan storage &amp; cookies</span>
            </button>
            <span>Personal Mode · Offline &amp; Local Only</span>
          </footer>
        </>
      )}
    </div>
  );
}

