import React from "react";
import { ShieldCheck } from "lucide-react";
import { GlassCard } from "./GlassCard.jsx";
import { ModeSwitcher } from "./ModeSwitcher.jsx";
import { StatusIndicator } from "./StatusIndicator.jsx";

export function AppHeader({ mode, onModeChange, monitoringStatus }) {
  return (
    <GlassCard strong as="header" className="tt-header">
      <div className="tt-header-top">
        <div className="tt-brand">
          <div className="tt-brand-badge" aria-hidden="true">
            <ShieldCheck size={18} strokeWidth={2.2} />
          </div>
          <div className="tt-wrap-anywhere">
            <div className="tt-brand-title">TokenTrace</div>
            <div className="tt-brand-sub">
              {mode === "developer" ? "Developer Intelligence" : "Local Browser Security"}
            </div>
          </div>
        </div>
        <StatusIndicator
          label={monitoringStatus.label}
          tone={monitoringStatus.tone}
          live
        />
      </div>
      <ModeSwitcher mode={mode} onChange={onModeChange} />
    </GlassCard>
  );
}

