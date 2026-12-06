import React from "react";
import { Shield, Terminal } from "lucide-react";

export function ModeSwitcher({ mode, onChange }) {
  return (
    <div className="tt-mode-switch" role="tablist" aria-label="Workspace mode">
      <button
        type="button"
        role="tab"
        id="mode-tab-personal"
        aria-selected={mode === "personal"}
        aria-controls="workspace-panel-personal"
        className="tt-mode-btn"
        onClick={() => onChange("personal")}
      >
        <Shield size={14} strokeWidth={2.1} aria-hidden="true" />
        <span>Personal</span>
      </button>
      <button
        type="button"
        role="tab"
        id="mode-tab-developer"
        aria-selected={mode === "developer"}
        aria-controls="workspace-panel-developer"
        className="tt-mode-btn"
        onClick={() => onChange("developer")}
      >
        <Terminal size={14} strokeWidth={2.1} aria-hidden="true" />
        <span>Developer</span>
      </button>
    </div>
  );
}

