import React, { useState } from "react";
import { Cpu, FlaskConical, GitCompare, Link2, ShieldAlert, Sparkles, Terminal } from "lucide-react";
import { AppHeader } from "@panel/components/AppHeader.jsx";
import { ExposureCard } from "@panel/components/ExposureCard.jsx";
import { EmptyState } from "@panel/components/FeedbackStates.jsx";
import { GlassCard } from "@panel/components/GlassCard.jsx";
import { SectionErrorBoundary } from "@panel/components/SectionErrorBoundary.jsx";
import { StatusIndicator } from "@panel/components/StatusIndicator.jsx";

const SAMPLE_EXPOSURE = {
  id: "demo-preview-finding-1",
  timestamp: "2026-12-06T12:00:00.000Z",
  sourceOrigin: "https://app.example.local",
  destinationOrigin: "https://telemetry.thirdparty.example",
  method: "POST",
  candidateKind: "localStorage",
  candidateLabel: "access_token",
  matchType: "json_field",
  severity: "high"
};

export function WebShowcaseApp() {
  const [mode, setMode] = useState("personal");
  const [showSampleFinding, setShowSampleFinding] = useState(true);
  const [trustedOrigins, setTrustedOrigins] = useState({});

  const alerts = showSampleFinding ? [SAMPLE_EXPOSURE] : [];

  const handleTrust = (sourceOrigin, destinationOrigin) => {
    setTrustedOrigins(prev => {
      const existing = Array.isArray(prev[sourceOrigin]) ? prev[sourceOrigin] : [];
      return {
        ...prev,
        [sourceOrigin]: [...new Set([...existing, destinationOrigin])]
      };
    });
  };

  return (
    <div style={{ maxWidth: "540px", margin: "0 auto", minHeight: "100vh" }}>
      <main className="tt-shell">
        <AppHeader
          mode={mode}
          onModeChange={setMode}
          monitoringStatus={{ label: "Web Preview", tone: "warning" }}
        />

        <div className="tt-banner warning" role="note">
          <span>
            <strong>Interactive Web Preview:</strong> Live credential scanning runs strictly inside Chrome&apos;s Manifest V3 extension (<code className="tt-mono">dist/extension</code>), paired with the local <code className="tt-mono">127.0.0.1:8765</code> FastAPI companion and SQLite/Docker Zeek node.
          </span>
        </div>

        <SectionErrorBoundary sectionName="TokenTrace Web Preview">
          {mode === "personal" ? (
            <div className="tt-stack">
              <GlassCard strong className="tt-stack">
                <div className="tt-section-head">
                  <div>
                    <div className="tt-eyebrow">Local browser security</div>
                    <h1 className="tt-h1">Personal Mode</h1>
                  </div>
                  <StatusIndicator label="Preview data" tone="neutral" />
                </div>
                <p className="tt-body">
                  TokenTrace monitors <code className="tt-mono">localStorage</code>, <code className="tt-mono">sessionStorage</code>, and JS-readable cookies on explicitly monitored HTTP(S) tabs via ephemeral HMAC-SHA-256 fingerprints — never sending raw credentials off your device.
                </p>
                <div className="tt-actions">
                  <button
                    type="button"
                    className="tt-btn tt-btn-primary tt-btn-sm"
                    onClick={() => setShowSampleFinding(prev => !prev)}
                  >
                    <ShieldAlert size={14} aria-hidden="true" />
                    <span>{showSampleFinding ? "Hide simulated exposure" : "Show simulated exposure"}</span>
                  </button>
                  {Object.keys(trustedOrigins).length > 0 ? (
                    <button
                      type="button"
                      className="tt-btn tt-btn-secondary tt-btn-sm"
                      onClick={() => setTrustedOrigins({})}
                    >
                      <span>Reset simulated trust</span>
                    </button>
                  ) : null}
                </div>
              </GlassCard>

              {alerts.length > 0 ? (
                alerts.map(alert => (
                  <ExposureCard
                    key={alert.id}
                    alert={alert}
                    trustedOrigins={trustedOrigins}
                    busyAction={false}
                    onTrustDestination={handleTrust}
                  />
                ))
              ) : (
                <GlassCard>
                  <EmptyState
                    title="No simulated findings displayed"
                    message="Your browser is clean in this preview. Install the unpacked MV3 Chrome extension from GitHub to monitor live tabs."
                  />
                </GlassCard>
              )}
            </div>
          ) : (
            <div className="tt-stack">
              <GlassCard strong className="tt-stack">
                <div className="tt-section-head">
                  <div>
                    <div className="tt-eyebrow">Opt-in investigation workbench</div>
                    <h1 className="tt-h1">Developer Mode Architecture</h1>
                  </div>
                  <StatusIndicator label="Local-only backend" tone="info" />
                </div>
                <p className="tt-body">
                  Developer Mode bridges Chrome MV3&apos;s IndexedDB outbox to a local loopback FastAPI + SQLite companion on <code className="tt-mono">127.0.0.1:8765</code>, protected by <code className="tt-mono">Host</code>, <code className="tt-mono">Origin</code>, and ephemeral session bearer auth.
                </p>

                <div className="tt-kv-grid">
                  <span className="tt-kv-label">Companion API</span>
                  <span className="tt-inline"><Link2 size={13} aria-hidden="true" /> FastAPI + Alembic (<code className="tt-mono">0005</code>) on <code className="tt-mono">127.0.0.1:8765</code></span>

                  <span className="tt-kv-label">Network Node</span>
                  <span className="tt-inline"><Cpu size={13} aria-hidden="true" /> Pinned Docker Zeek <code className="tt-mono">9.0.2</code> (<code className="tt-mono">docker_visible_traffic</code>)</span>

                  <span className="tt-kv-label">Correlation</span>
                  <span className="tt-inline"><GitCompare size={13} aria-hidden="true" /> Conservative verdicts preserving <code className="tt-mono">outside_capture_scope</code></span>

                  <span className="tt-kv-label">Replay Lab</span>
                  <span className="tt-inline"><FlaskConical size={13} aria-hidden="true" /> Controlled Track A browser + Track B Docker container replays</span>

                  <span className="tt-kv-label">AI Copilot</span>
                  <span className="tt-inline"><Sparkles size={13} aria-hidden="true" /> Opt-in Gemini preview with explicit per-incident consent</span>
                </div>
              </GlassCard>
            </div>
          )}

          <GlassCard className="tt-stack">
            <div className="tt-section-head">
              <div>
                <div className="tt-eyebrow">Run full TokenTrace locally</div>
                <h2 className="tt-h2">Chrome Extension + Companion Setup</h2>
              </div>
              <Terminal size={16} aria-hidden="true" />
            </div>
            <p className="tt-muted-copy">
              Clone the repository, build <code className="tt-mono">dist/extension</code>, load it unpacked in <code className="tt-mono">chrome://extensions</code>, and start the local Python companion for full tab inspection and Zeek capture.
            </p>
            <div className="tt-actions">
              <a
                className="tt-btn tt-btn-primary tt-btn-sm"
                href="https://github.com/AryanMohite0/TokenTrace"
                target="_blank"
                rel="noopener noreferrer"
              >
                View Source &amp; Setup Docs on GitHub
              </a>
            </div>
          </GlassCard>
        </SectionErrorBoundary>
      </main>
    </div>
  );
}

