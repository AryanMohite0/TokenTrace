import React from "react";
import { Cpu } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";

export function DeveloperDiagnostics({ developerMode, companion, outbox, deliveryStats, sensorState }) {
  return (
    <GlassCard className="tt-stack">
      <div className="tt-section-head">
        <div>
          <div className="tt-eyebrow">Local telemetry diagnostics</div>
          <h2 className="tt-h2">Sanitized runtime summary</h2>
        </div>
        <Cpu size={16} aria-hidden="true" />
      </div>

      <p className="tt-muted-copy">
        Diagnostics omit bearer tokens, pairing codes, HMAC fingerprints, and Gemini API keys.
      </p>

      <div className="tt-kv-grid">
        <span className="tt-kv-label">Dev opted in</span>
        <span>{developerMode?.enabled ? "Yes" : "No"}</span>
        <span className="tt-kv-label">Companion</span>
        <span>{companion?.status || "disconnected"}</span>
        <span className="tt-kv-label">Outbox</span>
        <span>{Number(outbox?.queuedCount) || 0} queued / {Number(outbox?.maxQueuedEvents) || 500} max</span>
        <span className="tt-kv-label">Sync attempts</span>
        <span>{Number(deliveryStats?.attempts) || 0} ({Number(deliveryStats?.uploadedCount) || 0} acked)</span>
        <span className="tt-kv-label">Zeek ready</span>
        <span>{sensorState ? `${sensorState.docker_ready ? "Docker ok" : "No Docker"} · ${sensorState.zeek_ready ? "Zeek ok" : "No Zeek"}` : "Not queried"}</span>
      </div>
    </GlassCard>
  );
}

