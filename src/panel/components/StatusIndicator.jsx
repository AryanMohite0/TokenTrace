import React from "react";
import { AlertCircle, AlertTriangle, CheckCircle2, CircleDot, Info } from "lucide-react";

const TONE_ICONS = {
  success: CheckCircle2,
  warning: AlertTriangle,
  danger: AlertCircle,
  info: Info,
  neutral: CircleDot
};

export function StatusIndicator({ label, tone = "neutral", live = false }) {
  const Icon = TONE_ICONS[tone] || CircleDot;
  return (
    <span
      className={`tt-pill ${tone}`}
      role={live ? "status" : undefined}
      aria-live={live ? "polite" : undefined}
    >
      <Icon size={12} strokeWidth={2.2} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

