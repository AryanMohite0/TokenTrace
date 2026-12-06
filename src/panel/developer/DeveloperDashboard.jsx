import React, { useState } from "react";
import { Activity, Cpu, FlaskConical, GitCompare, Link2, Sparkles, Terminal } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";
import { SectionErrorBoundary } from "../components/SectionErrorBoundary.jsx";
import { StatusIndicator } from "../components/StatusIndicator.jsx";
import { ConfirmDialog } from "../components/FeedbackStates.jsx";
import { useCompanion } from "../hooks/useCompanion.js";
import { useTimeline } from "../hooks/useTimeline.js";
import { useLab } from "../hooks/useLab.js";
import { useAICopilot } from "../hooks/useAICopilot.js";
import { CompanionPanel } from "./CompanionPanel.jsx";
import { SensorPanel } from "./SensorPanel.jsx";
import { InvestigationTimeline } from "./InvestigationTimeline.jsx";
import { ReplayLab } from "./ReplayLab.jsx";
import { AICopilot } from "./AICopilot.jsx";
import { DeveloperDiagnostics } from "./DeveloperDiagnostics.jsx";

export function DeveloperDashboard({ dashboard }) {
  const [subtab, setSubtab] = useState("workspace");
  const [optInConfirmOpen, setOptInConfirmOpen] = useState(false);

  const {
    busyAction,
    monitored,
    candidateCount,
    siteAlerts,
    developerMode,
    companion,
    outbox,
    feedback,
    setFeedback,
    refresh,
    setDevModePreference,
    clearOutbox
  } = dashboard;

  const devEnabled = Boolean(developerMode?.enabled);
  const connected = companion?.status === "connected";

  const companionHook = useCompanion({
    active: true,
    devEnabled,
    connected,
    onCompanionStatus: dashboard.syncCompanionStatus,
    onRefreshDashboard: refresh,
    onFeedback: setFeedback
  });

  const timelineHook = useTimeline({
    active: true,
    devEnabled,
    connected,
    onFeedback: setFeedback
  });

  const labHook = useLab({
    active: true,
    devEnabled,
    connected,
    onTimelineUpdated: timelineHook.setTimeline,
    onFeedback: setFeedback
  });

  const aiHook = useAICopilot({
    active: true,
    devEnabled,
    connected,
    onFeedback: setFeedback
  });

  if (!devEnabled) {
    return (
      <div id="workspace-panel-developer" role="tabpanel" aria-labelledby="mode-tab-developer" className="tt-stack">
        {feedback ? (
          <div className={`tt-banner ${feedback.tone || "info"}`} role="status" aria-live="polite">
            <span>{feedback.text}</span>
          </div>
        ) : null}

        <GlassCard strong className="tt-stack">
          <div className="tt-section-head">
            <div>
              <div className="tt-eyebrow">Optional investigation suite</div>
              <h1 className="tt-h1">Developer Mode</h1>
            </div>
            <StatusIndicator label="Disabled" tone="neutral" />
          </div>
          <p className="tt-body">
            Personal Mode runs cleanly without this workspace. Opting into Developer Mode lets Chrome queue sanitized exposure metadata in local IndexedDB for optional analysis with the Python companion, Docker Zeek sensor, Replay Lab, and Gemini Copilot.
          </p>
          <p className="tt-muted-copy">
            Raw credentials, cookies, request bodies, and 64-hex HMAC fingerprints always stay excluded.
          </p>

          {!optInConfirmOpen ? (
            <div className="tt-actions">
              <button
                type="button"
                className="tt-btn tt-btn-primary"
                disabled={busyAction}
                onClick={() => setOptInConfirmOpen(true)}
              >
                <Terminal size={14} aria-hidden="true" />
                <span>Enable Developer Mode</span>
              </button>
            </div>
          ) : (
            <ConfirmDialog
              open={optInConfirmOpen}
              title="Confirm Developer Mode opt-in?"
              message="Completed, sanitized exposure metadata will queue in local IndexedDB. Companion pairing and Gemini remain separate opt-in steps."
              confirmLabel="Confirm opt-in"
              busy={busyAction}
              onCancel={() => setOptInConfirmOpen(false)}
              onConfirm={async () => {
                const ok = await setDevModePreference(true);
                if (ok) setOptInConfirmOpen(false);
              }}
            />
          )}
        </GlassCard>
      </div>
    );
  }

  return (
    <div id="workspace-panel-developer" role="tabpanel" aria-labelledby="mode-tab-developer" className="tt-stack">
      {feedback ? (
        <div className={`tt-banner ${feedback.tone || "info"}`} role="status" aria-live="polite">
          <span>{feedback.text}</span>
        </div>
      ) : null}

      <GlassCard strong className="tt-stack-sm">
        <div className="tt-section-head">
          <div>
            <div className="tt-eyebrow">Developer overview</div>
            <h1 className="tt-h2">Investigation Workspace</h1>
          </div>
          <StatusIndicator
            label={
              connected
                ? "Companion connected"
                : companion?.status === "unavailable"
                  ? "Companion unavailable"
                  : companion?.status === "expired"
                    ? "Session expired"
                    : "Disconnected"
            }
            tone={
              connected
                ? "success"
                : companion?.status === "unavailable"
                  ? "danger"
                  : companion?.status === "expired"
                    ? "warning"
                    : "neutral"
            }
          />
        </div>
        <div className="tt-kv-grid">
          <span className="tt-kv-label">Browser</span>
          <span>{monitored ? `Active (${candidateCount} sources, ${siteAlerts.length} findings)` : "Tab idle"}</span>
          <span className="tt-kv-label">Zeek sensor</span>
          <span>{companionHook.sensorState ? companionHook.sensorState.sensor_state : connected ? "Checking..." : "Unavailable (unpaired)"}</span>
          <span className="tt-kv-label">Lab / AI</span>
          <span>
            {labHook.labStatus?.lab_session?.lab_session_id ? "Lab session active" : "Lab idle"} ·{" "}
            {aiHook.aiStatus?.ready ? "Gemini ready" : "Gemini gated"}
          </span>
        </div>
      </GlassCard>

      <div className="tt-subtabs" role="tablist" aria-label="Developer tools">
        <button
          type="button"
          role="tab"
          aria-selected={subtab === "workspace"}
          className={`tt-subtab-btn ${subtab === "workspace" ? "active" : ""}`}
          onClick={() => setSubtab("workspace")}
        >
          <Link2 size={12} aria-hidden="true" />
          <span>Companion &amp; Zeek</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subtab === "timeline"}
          className={`tt-subtab-btn ${subtab === "timeline" ? "active" : ""}`}
          onClick={() => setSubtab("timeline")}
        >
          <GitCompare size={12} aria-hidden="true" />
          <span>Timeline</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subtab === "lab"}
          className={`tt-subtab-btn ${subtab === "lab" ? "active" : ""}`}
          onClick={() => setSubtab("lab")}
        >
          <FlaskConical size={12} aria-hidden="true" />
          <span>Replay Lab</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subtab === "ai"}
          className={`tt-subtab-btn ${subtab === "ai" ? "active" : ""}`}
          onClick={() => setSubtab("ai")}
        >
          <Sparkles size={12} aria-hidden="true" />
          <span>AI Copilot</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={subtab === "diag"}
          className={`tt-subtab-btn ${subtab === "diag" ? "active" : ""}`}
          onClick={() => setSubtab("diag")}
        >
          <Cpu size={12} aria-hidden="true" />
          <span>Diagnostics</span>
        </button>
      </div>

      {subtab === "workspace" ? (
        <SectionErrorBoundary sectionName="Companion & Sensor">
          <div className="tt-stack">
            <CompanionPanel
              developerMode={developerMode}
              companion={companion}
              outbox={outbox}
              companionHook={companionHook}
              busyAction={busyAction}
              onDisableDevMode={setDevModePreference}
              onClearOutbox={clearOutbox}
            />
            <SensorPanel connected={connected} companionHook={companionHook} />
          </div>
        </SectionErrorBoundary>
      ) : null}

      {subtab === "timeline" ? (
        <SectionErrorBoundary sectionName="Investigation Timeline">
          <InvestigationTimeline connected={connected} timelineHook={timelineHook} />
        </SectionErrorBoundary>
      ) : null}

      {subtab === "lab" ? (
        <SectionErrorBoundary sectionName="Exposure Replay Lab">
          <ReplayLab
            connected={connected}
            labHook={labHook}
            timelineLab={timelineHook.timeline?.lab_investigation}
          />
        </SectionErrorBoundary>
      ) : null}

      {subtab === "ai" ? (
        <SectionErrorBoundary sectionName="Gemini AI Copilot">
          <AICopilot
            connected={connected}
            timeline={timelineHook.timeline}
            aiHook={aiHook}
            onLoadTimeline={() => { void timelineHook.loadTimeline(); }}
          />
        </SectionErrorBoundary>
      ) : null}

      {subtab === "diag" ? (
        <SectionErrorBoundary sectionName="Diagnostics">
          <DeveloperDiagnostics
            developerMode={developerMode}
            companion={companion}
            outbox={outbox}
            deliveryStats={companionHook.deliveryStats}
            sensorState={companionHook.sensorState}
          />
        </SectionErrorBoundary>
      ) : null}
    </div>
  );
}

export default DeveloperDashboard;
