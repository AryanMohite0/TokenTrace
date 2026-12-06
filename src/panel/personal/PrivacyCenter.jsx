import React, { useState } from "react";
import { CheckCircle2, Lock, ShieldOff, Trash2 } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";
import { ConfirmDialog, EmptyState } from "../components/FeedbackStates.jsx";

export function PrivacyCenter({
  alertsCount,
  trustedOrigins,
  busyAction,
  onRevokeTrust,
  onClearAlerts
}) {
  const [confirmClear, setConfirmClear] = useState(false);

  const trustPairs = [];
  if (trustedOrigins && typeof trustedOrigins === "object") {
    for (const [sourceOrigin, destinations] of Object.entries(trustedOrigins)) {
      if (!Array.isArray(destinations)) continue;
      for (const destinationOrigin of destinations) {
        trustPairs.push({ sourceOrigin, destinationOrigin });
      }
    }
  }

  return (
    <div className="tt-stack">
      <GlassCard strong className="tt-stack">
        <div className="tt-section-head">
          <div>
            <div className="tt-eyebrow">Privacy guarantees</div>
            <h2 className="tt-h2">Local-only browser handling</h2>
          </div>
          <Lock size={17} aria-hidden="true" />
        </div>
        <p className="tt-body">
          Personal Mode runs entirely inside Chrome without calling Python, Docker, Zeek, or external AI services. Candidate tokens stay hashed with an ephemeral session key and are cleared when monitoring stops or Chrome restarts.
        </p>
        <div className="glass-subcard tt-stack-sm">
          <strong className="tt-h2">Explicit product boundaries</strong>
          <ul className="tt-steps-list">
            <li>Never reads HttpOnly cookies or raw Authorization headers.</li>
            <li>Never blocks outbound traffic or alters website requests.</li>
            <li>Never revokes credentials automatically; rotate exposed tokens on the service itself.</li>
          </ul>
        </div>
      </GlassCard>

      <GlassCard className="tt-stack">
        <div className="tt-section-head">
          <div>
            <div className="tt-eyebrow">Approved destinations</div>
            <h2 className="tt-h2">Trusted destinations ({trustPairs.length})</h2>
          </div>
        </div>
        <p className="tt-muted-copy">
          Destinations marked trusted suppress new finding alerts only for the exact matching website origin.
        </p>

        {trustPairs.length === 0 ? (
          <EmptyState
            title="No trusted external destinations saved"
            description="When you approve a destination from a finding card, it appears here so you can review or revoke it anytime."
            icon={CheckCircle2}
          />
        ) : (
          <div className="tt-stack-sm">
            {trustPairs.map(({ sourceOrigin, destinationOrigin }) => (
              <div
                key={`${sourceOrigin}->${destinationOrigin}`}
                className="glass-subcard tt-section-head"
                style={{ alignItems: "center" }}
              >
                <div className="tt-wrap-anywhere">
                  <div className="tt-eyebrow">Website</div>
                  <div className="tt-mono">{sourceOrigin}</div>
                  <div className="tt-eyebrow" style={{ marginTop: "4px" }}>Trusted destination</div>
                  <div className="tt-mono">{destinationOrigin}</div>
                </div>
                <button
                  type="button"
                  className="tt-btn tt-btn-secondary tt-btn-sm"
                  disabled={busyAction}
                  aria-label={`Revoke trust for ${destinationOrigin} on ${sourceOrigin}`}
                  onClick={() => { void onRevokeTrust(sourceOrigin, destinationOrigin); }}
                >
                  <ShieldOff size={13} aria-hidden="true" />
                  <span>Revoke</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </GlassCard>

      <GlassCard className="tt-stack">
        <div className="tt-section-head">
          <div>
            <div className="tt-eyebrow">Local storage</div>
            <h2 className="tt-h2">Finding history ({alertsCount})</h2>
          </div>
          <button
            type="button"
            className="tt-btn tt-btn-secondary tt-btn-sm"
            disabled={busyAction || alertsCount === 0}
            onClick={() => setConfirmClear(true)}
          >
            <Trash2 size={13} aria-hidden="true" />
            <span>Clear history</span>
          </button>
        </div>

        <ConfirmDialog
          open={confirmClear}
          title="Delete all local findings?"
          message={`Permanently remove ${alertsCount} finding card(s) from chrome.storage.local? Trusted destinations stay intact.`}
          confirmLabel="Delete findings"
          confirmTone="danger"
          busy={busyAction}
          onCancel={() => setConfirmClear(false)}
          onConfirm={async () => {
            const ok = await onClearAlerts();
            if (ok) setConfirmClear(false);
          }}
        />
      </GlassCard>
    </div>
  );
}

