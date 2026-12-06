import React from "react";
import { AlertOctagon, AlertTriangle, Info, ShieldQuestion } from "lucide-react";
import { normalizeSeverity } from "../services/dataAdapter.js";

export function SeverityBadge({ severity }) {
  const { level, badge } = normalizeSeverity(severity);
  const config = {
    high: { tone: "danger", Icon: AlertOctagon },
    medium: { tone: "warning", Icon: AlertTriangle },
    low: { tone: "info", Icon: Info },
    unknown: { tone: "neutral", Icon: ShieldQuestion }
  }[level] || { tone: "neutral", Icon: ShieldQuestion };

  const Icon = config.Icon;
  return (
    <span className={`tt-pill ${config.tone}`}>
      <Icon size={12} strokeWidth={2.2} aria-hidden="true" />
      <span>{badge}</span>
    </span>
  );
}

