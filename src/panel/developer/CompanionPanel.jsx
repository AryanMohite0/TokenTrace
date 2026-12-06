import React, { useState } from "react";
import { Cloud, CloudOff, KeyRound, RefreshCw, Trash2, UploadCloud } from "lucide-react";
import { GlassCard } from "../components/GlassCard.jsx";
import { StatusIndicator } from "../components/StatusIndicator.jsx";
import { ConfirmDialog } from "../components/FeedbackStates.jsx";
import { formatDeveloperOutboxSummary } from "../services/dataAdapter.js";

export function CompanionPanel({
  developerMode,
  companion,
  outbox,
  companionHook,
  busyAction,
  onDisableDevMode,
  onClearOutbox
}) {
  const [pairingCode, setPairingCode] = useState("");
  const [confirmClearOutbox, setConfirmClearOutbox] = useState(false);
  const [confirmDisableOpen, setConfirmDisableOpen] = useState(false);

  const summary = formatDeveloperOutboxSummary(developerMode, outbox, companion);
  const isConnected = summary.companionStatus === "connected";
  const isUnavailable = summary.companionStatus === "unavailable";
  const compTone = isConnected
    ? "success"
    : isUnavailable
      ? "danger"
      : summary.companionStatus === "expired"
        ? "warning"
        : "neutral";

  const outboxTone = summary.pillClass === "error"
    ? "danger"
    : summary.pillClass === "warn"
      ? "warning"
      : summary.pillClass === "active"
        ? "success"
        : "neutral";

  return (
    <div className="tt-stack">
      <GlassCard strong className="tt-stack">
        <div className="tt-section-head">
          <div className="tt-wrap-anywhere">
            <div className="tt-eyebrow">Loopback companion (127.0.0.1)</div>
            <h2 className="tt-h2">{summary.statusText}</h2>
          </div>
          <StatusIndicator label={summary.companionText} tone={compTone} live />
        </div>

        <p className="tt-muted-copy">{summary.detailText}</p>

        <div className="tt-actions">
          {!isConnected ? (
            <>
              {isUnavailable ? (
                <button
                  type="button"
                  className="tt-btn tt-btn-primary tt-btn-sm"
                  disabled={busyAction || companionHook.pairingBusy}
                  onClick={() => { void companionHook.checkConnection(); }}
                >
                  <RefreshCw size={13} aria-hidden="true" />
                  <span>{companionHook.pairingBusy ? "Checking..." : "Retry companion"}</span>
                </button>
              ) : null}
              <button
                type="button"
                className={isUnavailable ? "tt-btn tt-btn-secondary tt-btn-sm" : "tt-btn tt-btn-primary tt-btn-sm"}
                disabled={busyAction || companionHook.pairingBusy}
                onClick={() => { void companionHook.openPairPrompt(); }}
              >
                <KeyRound size={13} aria-hidden="true" />
                <span>{companionHook.pairingBusy ? "Checking..." : isUnavailable ? "Re-pair companion" : "Pair companion"}</span>
              </button>
              {isUnavailable ? (
                <button
                  type="button"
                  className="tt-btn tt-btn-secondary tt-btn-sm"
                  disabled={busyAction || companionHook.pairingBusy}
                  onClick={() => { void companionHook.disconnectCompanion(); }}
                >
                  <CloudOff size={13} aria-hidden="true" />
                  <span>Disconnect</span>
                </button>
              ) : null}
            </>
          ) : (
            <>
              {summary.queuedCount > 0 ? (
                <button
                  type="button"
                  className="tt-btn tt-btn-primary tt-btn-sm"
                  disabled={busyAction || companionHook.syncBusy}
                  onClick={() => { void companionHook.syncOutboxNow(); }}
                >
                  <UploadCloud size={13} aria-hidden="true" />
                  <span>{companionHook.syncBusy ? "Syncing..." : `Sync queued (${summary.queuedCount})`}</span>
                </button>
              ) : null}
              <button
                type="button"
                className="tt-btn tt-btn-secondary tt-btn-sm"
                disabled={busyAction || companionHook.pairingBusy}
                onClick={() => { void companionHook.disconnectCompanion(); }}
              >
                <CloudOff size={13} aria-hidden="true" />
                <span>Disconnect</span>
              </button>
            </>
          )}
        </div>

        {companionHook.showPairForm && !isConnected ? (
          <div className="tt-confirm-box tt-fade-in">
            <strong className="tt-h2">Pair local companion</strong>
            <p className="tt-muted-copy">
              Enter the single-use pairing code printed by <code className="tt-mono">tokentrace companion start</code>. Session tokens are stored only in browser session memory.
            </p>
            <input
              type="password"
              className="tt-input"
              maxLength={20}
              autoComplete="off"
              placeholder="XXXX-XXXX"
              aria-label="One-time pairing code"
              value={pairingCode}
              onChange={e => setPairingCode(e.target.value)}
            />
            <div className="tt-actions">
              <button
                type="button"
                className="tt-btn tt-btn-primary tt-btn-sm"
                disabled={companionHook.pairingBusy || !pairingCode.trim()}
                onClick={async () => {
                  const ok = await companionHook.pairWithCode(pairingCode);
                  if (ok) setPairingCode("");
                }}
              >
                <Cloud size={13} aria-hidden="true" />
                <span>{companionHook.pairingBusy ? "Connecting..." : "Connect"}</span>
              </button>
              <button
                type="button"
                className="tt-btn tt-btn-secondary tt-btn-sm"
                disabled={companionHook.pairingBusy}
                onClick={() => {
                  setPairingCode("");
                  companionHook.setShowPairForm(false);
                }}
              >
                <span>Cancel</span>
              </button>
            </div>
          </div>
        ) : null}
      </GlassCard>

      <GlassCard className="tt-stack">
        <div className="tt-section-head">
          <div>
            <div className="tt-eyebrow">Sanitized event queue</div>
            <h2 className="tt-h2">IndexedDB outbox</h2>
          </div>
          <StatusIndicator label={summary.pillText} tone={outboxTone} live />
        </div>

        {summary.overflowWarning ? (
          <div className="tt-banner warning" role="status">
            <span>{summary.overflowWarning}</span>
          </div>
        ) : null}

        <div className="tt-kv-grid">
          <span className="tt-kv-label">Queued</span>
          <span>{summary.queuedCount} event(s)</span>
          <span className="tt-kv-label">Expired</span>
          <span>{summary.expiredCount}</span>
          <span className="tt-kv-label">Overflow</span>
          <span>{summary.overflowCount}</span>
        </div>

        <div className="tt-actions">
          {summary.queuedCount > 0 ? (
            <button
              type="button"
              className="tt-btn tt-btn-secondary tt-btn-sm"
              disabled={busyAction}
              onClick={() => setConfirmClearOutbox(true)}
            >
              <Trash2 size={13} aria-hidden="true" />
              <span>Delete queued events</span>
            </button>
          ) : null}
          <button
            type="button"
            className="tt-btn-ghost"
            disabled={busyAction}
            onClick={() => {
              if (summary.queuedCount > 0) {
                setConfirmDisableOpen(true);
              } else {
                void onDisableDevMode(false, { clearQueued: false });
              }
            }}
          >
            <RefreshCw size={12} aria-hidden="true" />
            <span>Disable Developer Mode</span>
          </button>
        </div>

        <ConfirmDialog
          open={confirmClearOutbox}
          title="Delete queued Developer Mode events?"
          message={`Delete ${summary.queuedCount} queued event(s) from IndexedDB? Personal Mode exposure alerts remain intact.`}
          confirmLabel="Delete queued"
          confirmTone="danger"
          busy={busyAction}
          onCancel={() => setConfirmClearOutbox(false)}
          onConfirm={async () => {
            const ok = await onClearOutbox();
            if (ok) setConfirmClearOutbox(false);
          }}
        />

        {confirmDisableOpen ? (
          <div className="tt-confirm-box" role="alertdialog" aria-label="Disable Developer Mode options">
            <strong className="tt-h2">Keep or delete {summary.queuedCount} queued event(s)?</strong>
            <p className="tt-muted-copy">
              New findings will stop queuing once disabled. Personal Mode alerts stay untouched either way.
            </p>
            <div className="tt-actions">
              <button
                type="button"
                className="tt-btn tt-btn-danger tt-btn-sm"
                disabled={busyAction}
                onClick={async () => {
                  const ok = await onDisableDevMode(false, { clearQueued: true });
                  if (ok) setConfirmDisableOpen(false);
                }}
              >
                Disable &amp; delete queue
              </button>
              <button
                type="button"
                className="tt-btn tt-btn-secondary tt-btn-sm"
                disabled={busyAction}
                onClick={async () => {
                  const ok = await onDisableDevMode(false, { clearQueued: false });
                  if (ok) setConfirmDisableOpen(false);
                }}
              >
                Disable &amp; keep queue
              </button>
              <button
                type="button"
                className="tt-btn-ghost"
                disabled={busyAction}
                onClick={() => setConfirmDisableOpen(false)}
              >
                Cancel
              </button>
            </div>
          </div>
        ) : null}
      </GlassCard>
    </div>
  );
}

