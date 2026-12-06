import React from "react";
import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { App } from "../../src/panel/App.jsx";
import { SectionErrorBoundary } from "../../src/panel/components/SectionErrorBoundary.jsx";
import {
  getAIStatus,
  getCompanionStatus,
  getExtensionStatus,
  getLabStatus,
  getTimeline,
  listAIAnalyses,
  previewAIAnalysis,
  runAIAnalysis,
  runDockerReplay,
  sendRuntimeMessage,
  startLabSession,
  startPairing,
  subscribeExtensionEvents,
  cleanupLab
} from "../../src/panel/services/extensionBridge.js";

function createChromeMock({
  activeTab = { id: 1, url: "https://app.example/dashboard" },
  hostPermission = true,
  loopbackPermission = true,
  monitored = false,
  candidateCount = 0,
  alerts = [],
  trustedOrigins = {},
  developerMode = { enabled: false, optedInAt: null },
  companion = { connected: false, status: "disconnected", expiresAt: null },
  outbox = { available: true, queuedCount: 0, overflowCount: 0, expiredCount: 0, isFull: false, maxQueuedEvents: 500 },
  sensorState = {
    docker_ready: true,
    zeek_ready: true,
    docker_version: "29.9.2",
    zeek_version: "9.0.2",
    sensor_state: "stopped",
    capture_scope: "docker_visible_traffic",
    total_observations: 2,
    latest_run: { skipped_count: 0, last_parsed_at: "2026-12-06T12:00:00Z" }
  },
  timelineData = {
    total: 2,
    items: [
      {
        entry_type: "browser_exposure",
        event_id: "11111111-1111-4111-8111-111111111111",
        occurred_at: "2026-12-06T12:00:01Z",
        source_origin: "https://app.example",
        destination_origin: "https://collector.example",
        request_method: "POST",
        correlation: {
          outcome: "outside_capture_scope",
          capture_scope: "docker_visible_traffic",
          evidence_status: "active",
          candidates_truncated: false,
          matched_signals: [],
          candidate_count: 0,
          candidate_run_ids: [],
          candidate_zeek_uids: [],
          explanation: "Windows Chrome traffic does not pass through Docker eth0 capture."
        }
      },
      {
        entry_type: "network_observation",
        event_id: "22222222-2222-4222-8222-222222222222",
        network_event_type: "network.http.observed",
        hostname: "example.com",
        zeek_uid: "Czeek123",
        destination_port: 80,
        protocol: "tcp",
        capture_scope: "docker_visible_traffic",
        correlation_status: "unlinked",
        occurred_at: "2026-12-06T12:00:02Z"
      }
    ],
    lab_investigation: {
      lab_session: { lab_session_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" },
      evidence_availability: {
        browser_observations_count: 1,
        network_observations_count: 2,
        capture_scopes_present: ["docker_visible_traffic"],
        correlation_counts_by_outcome: { correlated: 0 },
        cross_source_correlation_verified: false
      }
    }
  },
  aiStatus = { enabled: true, api_key_configured: true, ready: true, model_name: "gemini-3.5-flash-lite" },
  customHandlers = null
} = {}) {
  const sentMessages = [];
  const state = {
    activeTab,
    hostPermission,
    loopbackPermission,
    monitored,
    candidateCount,
    alerts: [...alerts],
    trustedOrigins: structuredClone(trustedOrigins),
    developerMode: { ...developerMode },
    companion: { ...companion },
    outbox: { ...outbox },
    sensorState: structuredClone(sensorState),
    timelineData: structuredClone(timelineData),
    aiStatus: { ...aiStatus }
  };

  const listeners = {
    storage: new Set(),
    tabActivated: new Set(),
    tabUpdated: new Set(),
    windowFocused: new Set()
  };

  const chromeMock = {
    tabs: {
      query: async () => (state.activeTab ? [{ ...state.activeTab }] : []),
      onActivated: {
        addListener: fn => listeners.tabActivated.add(fn),
        removeListener: fn => listeners.tabActivated.delete(fn)
      },
      onUpdated: {
        addListener: fn => listeners.tabUpdated.add(fn),
        removeListener: fn => listeners.tabUpdated.delete(fn)
      }
    },
    windows: {
      onFocusChanged: {
        addListener: fn => listeners.windowFocused.add(fn),
        removeListener: fn => listeners.windowFocused.delete(fn)
      }
    },
    permissions: {
      contains: async ({ origins }) => origins.includes("http://127.0.0.1/*") ? state.loopbackPermission : state.hostPermission,
      request: async ({ origins }) => origins.includes("http://127.0.0.1/*") ? state.loopbackPermission : state.hostPermission
    },
    storage: {
      local: {
        get: async key => key === "tt_trusted_origins" ? { tt_trusted_origins: structuredClone(state.trustedOrigins) } : {}
      },
      onChanged: {
        addListener: fn => listeners.storage.add(fn),
        removeListener: fn => listeners.storage.delete(fn)
      }
    },
    runtime: {
      sendMessage: async msg => {
        sentMessages.push(msg);
        if (customHandlers) {
          const handled = await customHandlers(msg, state);
          if (handled !== undefined) return handled;
        }
        switch (msg.type) {
          case "TT_GET_STATE":
            return {
              ok: true,
              monitored: state.monitored,
              origin: state.monitored ? state.activeTab?.url : null,
              candidateCount: state.candidateCount,
              alerts: state.alerts,
              developerMode: state.developerMode,
              companion: state.companion,
              outbox: state.outbox
            };
          case "TT_GET_DEVELOPER_STATE":
            return {
              ok: true,
              developerMode: state.developerMode,
              companion: state.companion,
              outbox: state.outbox,
              delivery: { attempts: 1, uploadedCount: 1 }
            };
          case "TT_START_MONITORING":
            state.monitored = true;
            return { ok: true, origin: msg.origin };
          case "TT_STOP_MONITORING":
            state.monitored = false;
            return { ok: true };
          case "TT_RESCAN":
            return { ok: true };
          case "TT_CLEAR_ALERTS":
            state.alerts = [];
            return { ok: true };
          case "TT_TRUST_DESTINATION": {
            const list = state.trustedOrigins[msg.sourceOrigin] || [];
            state.trustedOrigins[msg.sourceOrigin] = [...new Set([...list, msg.destinationOrigin])];
            return { ok: true };
          }
          case "TT_REVOKE_TRUST_DESTINATION": {
            const next = (state.trustedOrigins[msg.sourceOrigin] || []).filter(d => d !== msg.destinationOrigin);
            if (next.length > 0) state.trustedOrigins[msg.sourceOrigin] = next;
            else delete state.trustedOrigins[msg.sourceOrigin];
            return { ok: true, trustedOrigins: state.trustedOrigins };
          }
          case "TT_SET_DEVELOPER_MODE":
            state.developerMode = { enabled: msg.enabled, optedInAt: msg.enabled ? "2026-12-06T12:00:00Z" : null };
            if (!msg.enabled && msg.clearQueued) state.outbox.queuedCount = 0;
            return { ok: true, developerMode: state.developerMode, outbox: state.outbox };
          case "TT_CLEAR_OUTBOX":
            state.outbox.queuedCount = 0;
            return { ok: true, outbox: state.outbox };
          case "TT_PAIR_COMPANION":
            state.companion = { connected: true, status: "connected", expiresAt: "2099-12-06T20:00:00Z" };
            return { ok: true, companion: state.companion, outbox: state.outbox, flush: { acceptedCount: 1 } };
          case "TT_DISCONNECT_COMPANION":
            state.companion = { connected: false, status: "disconnected", expiresAt: null };
            return { ok: true, companion: state.companion, outbox: state.outbox };
          case "TT_GET_NETWORK_SENSOR_STATUS":
            return { ok: true, sensor: state.sensorState };
          case "TT_START_NETWORK_SENSOR":
            state.sensorState.sensor_state = "running";
            return { ok: true, sensor: state.sensorState };
          case "TT_STOP_NETWORK_SENSOR":
            state.sensorState.sensor_state = "stopped_with_observations";
            return { ok: true, sensor: state.sensorState };
          case "TT_RUN_CORRELATION":
            return { ok: true, result: { evaluated_count: 1 }, timeline: state.timelineData };
          case "TT_GET_TIMELINE":
            return { ok: true, timeline: state.timelineData };
          case "TT_GET_LAB_STATUS":
          case "TT_START_LAB_SESSION":
          case "TT_RUN_DOCKER_REPLAY":
          case "TT_CLEANUP_LAB":
            return { ok: true, lab: state.timelineData.lab_investigation, timeline: state.timelineData };
          case "TT_GET_AI_STATUS":
            return { ok: true, aiStatus: state.aiStatus };
          case "TT_GET_AI_ANALYSES":
            return {
              ok: true,
              analyses: state.savedAnalyses || [],
              total: Array.isArray(state.savedAnalyses) ? state.savedAnalyses.length : 0
            };
          case "TT_PREVIEW_AI_ANALYSIS":
            return {
              ok: true,
              preview: {
                browser_event_id: msg.browserEventId,
                deterministic_outcome: "outside_capture_scope",
                capture_scope: "docker_visible_traffic",
                preview_digest: "b".repeat(64),
                allowed_evidence_ids: [msg.browserEventId],
                gemini_status: state.aiStatus
              }
            };
          case "TT_RUN_AI_ANALYSIS":
            return {
              ok: true,
              analysis: {
                analysis_id: "33333333-3333-4333-8333-333333333333",
                browser_event_id: msg.browserEventId,
                model_name: "gemini-3.5-flash-lite",
                interpretation: {
                  summary: "Browser exposure remained outside Docker capture scope.",
                  evidence_assessment: "outside_docker_capture_scope",
                  uncertainty_notes: ["Windows Chrome loopback traffic does not cross Docker eth0."],
                  recommended_next_steps: ["Rotate test credential if unexpected."],
                  cited_evidence_ids: [msg.browserEventId]
                }
              }
            };
          default:
            return { ok: true };
        }
      }
    }
  };

  globalThis.chrome = chromeMock;
  return { sentMessages, state, listeners };
}

describe("TokenTrace Phase 7 React UI & Integration Suite", () => {
  it("renders Personal Mode honestly with zero fake metrics, empty state, and zero companion/AI calls", async () => {
    const { sentMessages } = createChromeMock();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("https://app.example")).toBeInTheDocument();
    });
    expect(screen.getByText("Your browser is currently showing no exposure findings.")).toBeInTheDocument();
    expect(screen.queryByText(/security score|attacks prevented|threats blocked/i)).not.toBeInTheDocument();

    const messageTypes = sentMessages.map(m => m.type);
    expect(messageTypes).not.toContain("TT_GET_TIMELINE");
    expect(messageTypes).not.toContain("TT_GET_AI_STATUS");
    expect(messageTypes).not.toContain("TT_GET_NETWORK_SENSOR_STATUS");

    // Unsupported browser page messaging
    createChromeMock({ activeTab: { id: 2, url: "chrome://extensions" } });
    const { unmount } = render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Unsupported browser page")).toBeInTheDocument();
    });
    unmount();
  });

  it("supports exposure detail inspection, two-step trust, Privacy Center trust revocation, and zero secret rendering", async () => {
    const { sentMessages } = createChromeMock({
      monitored: true,
      candidateCount: 1,
      alerts: [
        {
          id: "alert-1",
          severity: "high",
          sourceOrigin: "https://app.example",
          destinationOrigin: "https://collector.example",
          sourceType: "localStorage",
          candidateLabel: "access_token",
          candidateKind: "auth_named",
          method: "POST",
          matchType: "exact_hmac_fingerprint",
          timestamp: "2026-12-06T12:00:00Z"
        }
      ]
    });

    const { container } = render(<App />);
    await waitFor(() => {
      expect(screen.getByText("https://collector.example")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Inspect details/i }));
    expect(screen.getByText(/Hashed in memory only/i)).toBeInTheDocument();
    expect(screen.getByText(/What this proves/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Mark destination trusted/i }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm trust/i }));

    await waitFor(() => {
      expect(sentMessages.some(m => m.type === "TT_TRUST_DESTINATION")).toBe(true);
    });

    // Open Privacy & trust center and revoke saved trust
    fireEvent.click(screen.getByRole("tab", { name: /Privacy & trust/i }));
    await waitFor(() => {
      expect(screen.getByText("Trusted destinations (1)")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Revoke trust/i }));
    await waitFor(() => {
      expect(sentMessages.some(m => m.type === "TT_REVOKE_TRUST_DESTINATION")).toBe(true);
    });

    // Zero raw secrets or 64-hex hashes in DOM
    expect(container.textContent).not.toMatch(/[0-9a-f]{64}/i);
  });

  it("drives full Developer Mode flows: opt-in, companion pairing, Zeek sensor, timeline, Replay Lab, and AI Copilot", async () => {
    const pairingCode = "PAIR-TEST-7788";
    const { sentMessages, state } = createChromeMock({
      developerMode: { enabled: false, optedInAt: null },
      outbox: { available: true, queuedCount: 2, overflowCount: 0, expiredCount: 0, isFull: false, maxQueuedEvents: 500 }
    });

    const { container } = render(<App />);
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: /Developer/i })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: /Developer/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Enable Developer Mode/i })).toBeInTheDocument();
    });

    // Opt in
    fireEvent.click(screen.getByRole("button", { name: /Enable Developer Mode/i }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm opt-in/i }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Pair companion/i })).toBeInTheDocument();
    });

    // Pair companion with one-time code and ensure code/token never remain visible
    fireEvent.click(screen.getByRole("button", { name: /Pair companion/i }));
    const input = await screen.findByLabelText(/One-time pairing code/i);
    fireEvent.change(input, { target: { value: pairingCode } });
    fireEvent.click(screen.getByRole("button", { name: /^Connect$/i }));

    await waitFor(() => {
      expect(state.companion.connected).toBe(true);
    });
    expect(container.textContent).not.toContain(pairingCode);

    // Wait for Zeek sensor status hydration before starting capture
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Start capture/i })).not.toBeDisabled();
    });
    fireEvent.click(screen.getByRole("button", { name: /Start capture/i }));
    await waitFor(() => {
      expect(sentMessages.some(m => m.type === "TT_START_NETWORK_SENSOR")).toBe(true);
    });

    // Timeline tab: run correlation & expand provenance
    fireEvent.click(screen.getByRole("tab", { name: /Timeline/i }));
    fireEvent.click(await screen.findByRole("button", { name: /Run correlation/i }));
    await waitFor(() => {
      expect(screen.getByText(/Investigation timeline \(2\)/i)).toBeInTheDocument();
    });
    const expandButtons = screen.getAllByRole("button", { name: /View provenance/i });
    fireEvent.click(expandButtons[0]);
    expect(screen.getByText(/docker_visible_traffic/i)).toBeInTheDocument();

    // Replay Lab tab: start session, Docker replay, and confirmation-gated cleanup
    fireEvent.click(screen.getByRole("tab", { name: /Replay Lab/i }));
    fireEvent.click(await screen.findByRole("button", { name: /Run Docker replay/i }));
    await waitFor(() => {
      expect(sentMessages.some(m => m.type === "TT_RUN_DOCKER_REPLAY")).toBe(true);
    });
    fireEvent.click(screen.getByRole("button", { name: /Cleanup lab containers/i }));
    fireEvent.click(screen.getByRole("button", { name: /Confirm cleanup/i }));
    await waitFor(() => {
      expect(sentMessages.some(m => m.type === "TT_CLEANUP_LAB")).toBe(true);
    });

    // AI Copilot tab: select incident, preview sanitized evidence, consent, and render validated output
    fireEvent.click(screen.getByRole("tab", { name: /AI Copilot/i }));
    const incidentSelect = await screen.findByLabelText(/Select browser exposure incident/i);
    fireEvent.change(incidentSelect, { target: { value: "11111111-1111-4111-8111-111111111111" } });
    fireEvent.click(screen.getByRole("button", { name: /Preview sanitized evidence/i }));

    await waitFor(() => {
      expect(screen.getByRole("region", { name: /Sanitized evidence preview/i })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Approve & ask Gemini/i }));
    await waitFor(() => {
      expect(screen.getByText("Browser exposure remained outside Docker capture scope.")).toBeInTheDocument();
    });
  });

  it("handles sensor errors, unconfigured Gemini, error boundaries, and Chrome bridge listener cleanup", async () => {
    createChromeMock({
      developerMode: { enabled: true, optedInAt: "2026-12-06T12:00:00Z" },
      companion: { connected: true, status: "connected", expiresAt: "2099-12-06T20:00:00Z" },
      aiStatus: { enabled: true, api_key_configured: false, ready: false, disabled_reason: "gemini_unconfigured" },
      customHandlers: async msg => {
        if (msg.type === "TT_GET_NETWORK_SENSOR_STATUS") {
          return { ok: false, error: "Docker daemon offline" };
        }
        return undefined;
      }
    });

    render(<App initialMode="developer" />);
    await waitFor(() => {
      expect(screen.getByText("Docker daemon offline")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("tab", { name: /AI Copilot/i }));
    expect(await screen.findByText(/Unconfigured \(no API key\)/i)).toBeInTheDocument();

    // Backend-unavailable state distinct from unpaired + Retry companion trigger
    const { sentMessages: offlineMsgs } = createChromeMock({
      developerMode: { enabled: true, optedInAt: "2026-12-06T12:00:00Z" },
      companion: { connected: false, status: "unavailable", expiresAt: "2099-12-06T20:00:00Z" }
    });
    render(<App initialMode="developer" />);
    expect(await screen.findByText(/Local companion unreachable/i)).toBeInTheDocument();
    const retryBtn = screen.getByRole("button", { name: /Retry companion/i });
    fireEvent.click(retryBtn);
    await waitFor(() => {
      expect(offlineMsgs.some(m => m.type === "TT_GET_DEVELOPER_STATE")).toBe(true);
    });

    // ErrorBoundary isolation test
    function BrokenWidget() {
      throw new Error("Simulated panel section crash");
    }
    const errSpy = globalThis.console.error;
    globalThis.console.error = () => {};
    try {
      render(
        <SectionErrorBoundary sectionName="TestSection">
          <BrokenWidget />
        </SectionErrorBoundary>
      );
      expect(screen.getByText("Unable to render this view")).toBeInTheDocument();
      expect(screen.getByText("Simulated panel section crash")).toBeInTheDocument();
    } finally {
      globalThis.console.error = errSpy;
    }

    // Bridge listener cleanup & unavailable runtime fallback
    const { listeners } = createChromeMock();
    const unsub = subscribeExtensionEvents({
      onStorageChanged: () => {},
      onTabActivated: () => {},
      onTabUpdated: () => {},
      onWindowFocused: () => {}
    });
    expect(listeners.storage.size).toBe(1);
    expect(listeners.tabActivated.size).toBe(1);
    unsub();
    expect(listeners.storage.size).toBe(0);
    expect(listeners.tabActivated.size).toBe(0);

    delete globalThis.chrome;
    const offlineRes = await sendRuntimeMessage({ type: "TT_GET_STATE" });
    expect(offlineRes.ok).toBe(false);
    expect(offlineRes.unavailable).toBe(true);
  });

  it("distinguishes Vite Dev Preview vs Production missing extension context, deduplicates bridge listeners, and loads saved AI analyses", async () => {
    delete globalThis.chrome;

    // Dev Preview shows explicit preview notice and never fakes live connection
    const { unmount: unmountDev } = render(
      <App
        runtimeContext={{
          hasExtensionRuntime: false,
          isDevPreview: true,
          isProductionMissingRuntime: false
        }}
      />
    );
    expect(await screen.findByText(/Vite Development Preview:/i)).toBeInTheDocument();
    unmountDev();

    // Production missing runtime fails closed with integration error
    const { unmount: unmountProd } = render(
      <App
        runtimeContext={{
          hasExtensionRuntime: false,
          isDevPreview: false,
          isProductionMissingRuntime: true
        }}
      />
    );
    expect(await screen.findByText(/Chrome extension runtime required/i)).toBeInTheDocument();
    unmountProd();

    // Singleton bridge subscription prevents duplicate native listeners across multiple callers
    const { listeners, sentMessages, state } = createChromeMock({
      developerMode: { enabled: true, optedInAt: "2026-12-06T12:00:00Z" },
      companion: { connected: true, status: "connected", expiresAt: "2099-12-06T20:00:00Z" }
    });
    state.savedAnalyses = [
      {
        analysis_id: "44444444-4444-4444-8444-444444444444",
        browser_event_id: "11111111-1111-4111-8111-111111111111",
        deterministic_outcome: "outside_capture_scope",
        model_name: "gemini-3.5-flash-lite",
        interpretation: {
          summary: "Saved SQLite analysis restored cleanly.",
          evidence_assessment: "outside_docker_capture_scope",
          uncertainty_notes: [],
          recommended_next_steps: [],
          cited_evidence_ids: ["11111111-1111-4111-8111-111111111111"]
        }
      }
    ];

    let storageHits = 0;
    const unsub1 = subscribeExtensionEvents({ onStorageChanged: () => { storageHits += 1; } });
    const unsub2 = subscribeExtensionEvents({ onStorageChanged: () => { storageHits += 10; } });
    expect(listeners.storage.size).toBe(1);
    for (const fn of listeners.storage) fn();
    expect(storageHits).toBe(11);
    unsub1();
    expect(listeners.storage.size).toBe(1);
    unsub2();
    expect(listeners.storage.size).toBe(0);

    // Named bridge helpers dispatch exact TT_* contracts
    await getExtensionStatus(1);
    await getCompanionStatus();
    await startPairing({ pairingCode: "AB12-CD34", url: "http://127.0.0.1:8765" });
    await getTimeline();
    await getLabStatus();
    await startLabSession();
    await runDockerReplay();
    await cleanupLab();
    await getAIStatus();
    await listAIAnalyses("11111111-1111-4111-8111-111111111111");
    await previewAIAnalysis("11111111-1111-4111-8111-111111111111");
    await runAIAnalysis({
      browserEventId: "11111111-1111-4111-8111-111111111111",
      previewDigest: "b".repeat(64),
      consentGranted: true
    });
    expect(sentMessages.map(m => m.type)).toEqual([
      "TT_GET_STATE",
      "TT_GET_DEVELOPER_STATE",
      "TT_PAIR_COMPANION",
      "TT_GET_TIMELINE",
      "TT_GET_LAB_STATUS",
      "TT_START_LAB_SESSION",
      "TT_RUN_DOCKER_REPLAY",
      "TT_CLEANUP_LAB",
      "TT_GET_AI_STATUS",
      "TT_GET_AI_ANALYSES",
      "TT_PREVIEW_AI_ANALYSIS",
      "TT_RUN_AI_ANALYSIS"
    ]);

    // Saved AI analyses load into AI Copilot tab via TT_GET_AI_ANALYSES
    render(<App initialMode="developer" />);
    fireEvent.click(await screen.findByRole("tab", { name: /AI Copilot/i }));
    expect(await screen.findByRole("region", { name: /Saved AI analyses/i })).toBeInTheDocument();
  });
});
