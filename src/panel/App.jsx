import React, { Suspense, useMemo, useState } from "react";
import { AppHeader } from "./components/AppHeader.jsx";
import { ErrorState, LoadingState } from "./components/FeedbackStates.jsx";
import { GlassCard } from "./components/GlassCard.jsx";
import { SectionErrorBoundary } from "./components/SectionErrorBoundary.jsx";
import { useDashboardData } from "./hooks/useDashboardData.js";
import { PersonalDashboard } from "./personal/PersonalDashboard.jsx";
import { getRuntimeContextStatus } from "./services/extensionBridge.js";

const DeveloperDashboard = React.lazy(() => import("./developer/DeveloperDashboard.jsx"));

export function App({ initialMode = "personal", runtimeContext = null }) {
  const [mode, setMode] = useState(initialMode);
  const dashboard = useDashboardData();
  const contextStatus = runtimeContext || getRuntimeContextStatus();

  const headerStatus = useMemo(() => {
    if (contextStatus.isProductionMissingRuntime) return { label: "Runtime missing", tone: "danger" };
    if (contextStatus.isDevPreview) return { label: "Dev Preview", tone: "warning" };
    if (dashboard.monitored) return { label: "Monitoring", tone: "success" };
    if (dashboard.activeOrigin) return { label: "Idle", tone: "neutral" };
    return { label: "Standby", tone: "warning" };
  }, [contextStatus.isDevPreview, contextStatus.isProductionMissingRuntime, dashboard.monitored, dashboard.activeOrigin]);

  if (contextStatus.isProductionMissingRuntime) {
    return (
      <main className="tt-shell">
        <AppHeader
          mode={mode}
          onModeChange={setMode}
          monitoringStatus={headerStatus}
        />
        <GlassCard strong className="tt-stack">
          <ErrorState
            title="Chrome extension runtime required"
            message="This production TokenTrace bundle must run inside the Chrome Extension side panel. Load dist/extension as an unpacked Chrome extension in chrome://extensions instead of opening panel.html directly."
          />
        </GlassCard>
      </main>
    );
  }

  return (
    <main className="tt-shell">
      <AppHeader
        mode={mode}
        onModeChange={setMode}
        monitoringStatus={headerStatus}
      />

      {contextStatus.isDevPreview ? (
        <div className="tt-banner warning" role="note" aria-label="Development UI preview notice">
          <span>
            <strong>Vite Development Preview:</strong> Chrome extension runtime messaging is inactive outside the extension side panel. Load <code className="tt-mono">dist/extension</code> in Chrome for real monitoring and companion connectivity.
          </span>
        </div>
      ) : null}

      {mode === "personal" ? (
        <SectionErrorBoundary sectionName="Personal Mode">
          <PersonalDashboard dashboard={dashboard} />
        </SectionErrorBoundary>
      ) : (
        <SectionErrorBoundary sectionName="Developer Mode">
          <Suspense fallback={<LoadingState label="Loading Developer workspace..." />}>
            <DeveloperDashboard dashboard={dashboard} />
          </Suspense>
        </SectionErrorBoundary>
      )}
    </main>
  );
}

export default App;
