import React from "react";
import { Activity, Play, RefreshCw, Square } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";
import { StatusIndicator } from "../components/StatusIndicator.jsx";
import { ErrorState, LoadingState } from "../components/FeedbackStates.jsx";
import { formatTimestamp } from "../services/dataAdapter.js";

const SENSOR_BADGES = {
  running: { label: "Running (eth0)", tone: "success" },
  starting: { label: "Starting", tone: "info" },
  stopped: { label: "Stopped", tone: "neutral" },
  stopped_with_observations: { label: "Stopped (logs retained)", tone: "info" },
  degraded: { label: "Degraded", tone: "warning" },
  unavailable: { label: "Docker/Zeek unavailable", tone: "danger" }
};

export function SensorPanel({ connected, companionHook }) {
  const { sensorState, sensorBusy, sensorError, refreshSensor, startSensor, stopSensor } = companionHook;

  if (!connected) {
    return (
      <GlassCard className="tt-stack">
        <div className="tt-eyebrow">Docker Desktop Zeek sensor</div>
        <h2 className="tt-h2">Companion pairing required</h2>
        <p className="tt-muted-copy">
          Pair with the local Python companion to inspect Docker Desktop availability, start/stop pinned Zeek 9.0.2 captures, and check capture-scope telemetry.
        </p>
      </GlassCard>
    );
  }

  const stateKey = String(sensorState?.sensor_state || "stopped");
  const badge = SENSOR_BADGES[stateKey] || { label: stateKey, tone: "neutral" };
  const isRunning = stateKey === "running" || stateKey === "starting";
  const canStart = Boolean(sensorState?.docker_ready && sensorState?.zeek_ready) && !isRunning;

  return (
    <GlassCard className="tt-stack">
      <div className="tt-section-head">
        <div>
          <div className="tt-eyebrow">Docker Desktop network sensor</div>
          <h2 className="tt-h2">Zeek 9.0.2 telemetry</h2>
        </div>
        <StatusIndicator label={badge.label} tone={badge.tone} live />
      </div>

      {sensorBusy && !sensorState ? <LoadingState label="Inspecting Docker & Zeek sensor..." /> : null}
      {sensorError ? <ErrorState title="Sensor status error" message={sensorError} onRetry={() => { void refreshSensor(); }} /> : null}

      <div className="tt-banner info" role="note">
        <Activity size={15} aria-hidden="true" style={{ flexShrink: 0, marginTop: "1px" }} />
        <span>
          Captures Docker-routed <span className="tt-mono">eth0</span> traffic only. Ordinary Windows-host Chrome traffic stays outside capture scope and is never auto-correlated.
        </span>
      </div>

      {sensorState ? (
        <div className="tt-kv-grid">
          <span className="tt-kv-label">Docker</span>
          <span>{sensorState.docker_ready ? `Ready (${sensorState.docker_version || "ok"})` : "Unavailable"}</span>
          <span className="tt-kv-label">Zeek image</span>
          <span>{sensorState.zeek_ready ? `Ready (${sensorState.zeek_version || "9.0.2"})` : "Unavailable"}</span>
          <span className="tt-kv-label">Capture scope</span>
          <span className="tt-mono">{sensorState.capture_scope || "docker_visible_traffic"}</span>
          <span className="tt-kv-label">Observations</span>
          <span>
            {Number(sensorState.total_observations) || 0} saved · {Number(sensorState.latest_run?.skipped_count) || 0} skipped
          </span>
          <span className="tt-kv-label">Last parse</span>
          <span>
            {sensorState.latest_run?.last_parsed_at ? formatTimestamp(sensorState.latest_run.last_parsed_at) : "Never"}
          </span>
        </div>
      ) : null}

      <div className="tt-actions">
        {!isRunning ? (
          <button
            type="button"
            className="tt-btn tt-btn-primary tt-btn-sm"
            disabled={sensorBusy || !canStart}
            onClick={() => { void startSensor(); }}
          >
            <Play size={13} aria-hidden="true" />
            <span>Start capture</span>
          </button>
        ) : (
          <button
            type="button"
            className="tt-btn tt-btn-danger tt-btn-sm"
            disabled={sensorBusy}
            onClick={() => { void stopSensor(); }}
          >
            <Square size={13} aria-hidden="true" />
            <span>Stop capture</span>
          </button>
        )}
        <button
          type="button"
          className="tt-btn tt-btn-secondary tt-btn-sm"
          disabled={sensorBusy}
          onClick={() => { void refreshSensor(); }}
        >
          <RefreshCw size={13} aria-hidden="true" />
          <span>Refresh status</span>
        </button>
      </div>
    </GlassCard>
  );
}

