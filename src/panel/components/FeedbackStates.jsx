import React from "react";
import { CheckCircle2, Loader2, AlertCircle } from "lucide-react";

export function EmptyState({ title, description, icon: Icon = CheckCircle2, action = null }) {
  return (
    <div className="tt-empty glass-subcard" role="status">
      <div className="tt-empty-icon" aria-hidden="true">
        <Icon size={20} strokeWidth={2} />
      </div>
      <strong className="tt-h2">{title}</strong>
      <p className="tt-muted-copy">{description}</p>
      {action}
    </div>
  );
}

export function LoadingState({ label = "Loading..." }) {
  return (
    <div className="tt-banner info" role="status" aria-live="polite">
      <Loader2 size={15} className="tt-spin" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorState({ title = "Action could not complete", message, onRetry = null }) {
  return (
    <div className="tt-banner danger" role="alert">
      <AlertCircle size={15} aria-hidden="true" style={{ flexShrink: 0, marginTop: "1px" }} />
      <div className="tt-stack-sm" style={{ flex: 1 }}>
        <strong>{title}</strong>
        {message ? <p>{message}</p> : null}
        {onRetry ? (
          <div className="tt-actions">
            <button type="button" className="tt-btn tt-btn-secondary tt-btn-sm" onClick={onRetry}>
              Retry
            </button>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  confirmTone = "primary",
  busy = false,
  onConfirm,
  onCancel
}) {
  if (!open) return null;
  const confirmClass = confirmTone === "danger" ? "tt-btn tt-btn-danger tt-btn-sm" : "tt-btn tt-btn-primary tt-btn-sm";
  return (
    <div
      className="tt-confirm-box tt-fade-in"
      role="alertdialog"
      aria-modal="false"
      aria-label={title}
    >
      <strong className="tt-h2">{title}</strong>
      <p className="tt-muted-copy">{message}</p>
      <div className="tt-actions">
        <button type="button" className={confirmClass} disabled={busy} onClick={onConfirm}>
          {confirmLabel}
        </button>
        <button type="button" className="tt-btn tt-btn-secondary tt-btn-sm" disabled={busy} onClick={onCancel}>
          {cancelLabel}
        </button>
      </div>
    </div>
  );
}

