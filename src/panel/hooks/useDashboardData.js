import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  HOST_ORIGINS,
  checkHostPermissions,
  hasExtensionRuntime,
  queryActiveTab,
  readTrustedOrigins,
  requestHostPermissions,
  sendRuntimeMessage,
  subscribeExtensionEvents
} from "../services/extensionBridge.js";
import { filterAlertsForOrigin, safeOrigin } from "../services/dataAdapter.js";

const DEFAULT_DEV_MODE = { enabled: false, optedInAt: null };
const DEFAULT_COMPANION = { connected: false, status: "disconnected", expiresAt: null };
const DEFAULT_OUTBOX = {
  available: true,
  queuedCount: 0,
  pendingCount: 0,
  inFlightCount: 0,
  exhaustedCount: 0,
  overflowCount: 0,
  expiredCount: 0,
  ackedCount: 0,
  isFull: false,
  maxQueuedEvents: 500
};

export function useDashboardData() {
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState(false);
  const [activeTab, setActiveTab] = useState(null);
  const [hasHostPermission, setHasHostPermission] = useState(false);
  const [monitored, setMonitored] = useState(false);
  const [monitoredOrigin, setMonitoredOrigin] = useState(null);
  const [candidateCount, setCandidateCount] = useState(0);
  const [alerts, setAlerts] = useState([]);
  const [trustedOrigins, setTrustedOrigins] = useState({});
  const [developerMode, setDeveloperMode] = useState(DEFAULT_DEV_MODE);
  const [companion, setCompanion] = useState(DEFAULT_COMPANION);
  const [outbox, setOutbox] = useState(DEFAULT_OUTBOX);
  const [transientNotice, setTransientNotice] = useState(null);
  const [feedback, setFeedback] = useState(null);

  const refreshSeqRef = useRef(0);
  const activeTabRef = useRef(null);
  const mountedRef = useRef(true);

  const refresh = useCallback(async ({ silent = true } = {}) => {
    const seq = ++refreshSeqRef.current;
    if (!silent) setLoading(true);

    if (!hasExtensionRuntime()) {
      setActiveTab(null);
      setHasHostPermission(false);
      setMonitored(false);
      setMonitoredOrigin(null);
      setCandidateCount(0);
      setAlerts([]);
      setTrustedOrigins({});
      setDeveloperMode(DEFAULT_DEV_MODE);
      setCompanion(DEFAULT_COMPANION);
      setOutbox(DEFAULT_OUTBOX);
      setLoading(false);
      return;
    }

    const [tab, hostPerm, trustedMap] = await Promise.all([
      queryActiveTab(),
      checkHostPermissions(HOST_ORIGINS),
      readTrustedOrigins()
    ]);
    if (!mountedRef.current || seq !== refreshSeqRef.current) return;

    activeTabRef.current = tab;
    setActiveTab(tab);
    setHasHostPermission(hostPerm);
    setTrustedOrigins(trustedMap);

    const origin = tab?.url ? safeOrigin(tab.url) : null;
    setTransientNotice(prev => {
      if (prev && tab?.id && (prev.tabId !== tab.id || prev.origin !== origin)) return null;
      return prev;
    });

    if (!tab?.id || !origin) {
      setMonitored(false);
      setMonitoredOrigin(null);
      setCandidateCount(0);
      const devRes = await sendRuntimeMessage({ type: "TT_GET_DEVELOPER_STATE" });
      if (!mountedRef.current || seq !== refreshSeqRef.current) return;
      if (devRes?.ok) {
        setDeveloperMode(devRes.developerMode || DEFAULT_DEV_MODE);
        setCompanion(devRes.companion || DEFAULT_COMPANION);
        setOutbox(devRes.outbox || DEFAULT_OUTBOX);
      }
      setLoading(false);
      return;
    }

    const stateRes = await sendRuntimeMessage({ type: "TT_GET_STATE", tabId: tab.id });
    if (!mountedRef.current || seq !== refreshSeqRef.current) return;

    if (stateRes?.ok) {
      setMonitored(Boolean(stateRes.monitored));
      setMonitoredOrigin(stateRes.origin || null);
      setCandidateCount(Number(stateRes.candidateCount) || 0);
      setAlerts(Array.isArray(stateRes.alerts) ? stateRes.alerts : []);
      if (stateRes.developerMode) setDeveloperMode(stateRes.developerMode);
      if (stateRes.companion) setCompanion(stateRes.companion);
      if (stateRes.outbox) setOutbox(stateRes.outbox);
    } else {
      setMonitored(false);
      setMonitoredOrigin(null);
      setCandidateCount(0);
      setFeedback({
        tone: "warning",
        text: stateRes?.error || "Could not refresh status from background worker."
      });
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void refresh({ silent: false });
    const unsub = subscribeExtensionEvents({
      onStorageChanged: () => {
        void refresh();
      },
      onTabActivated: () => {
        setFeedback(null);
        void refresh();
      },
      onWindowFocused: () => {
        setFeedback(null);
        void refresh();
      },
      onTabUpdated: (tabId, changeInfo) => {
        const cur = activeTabRef.current;
        if ((!cur || cur.id === tabId) && (changeInfo?.url || changeInfo?.status)) {
          void refresh();
        }
      }
    });
    const onVisibilityChange = () => {
      if (typeof document !== "undefined" && !document.hidden) {
        void refresh();
      }
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    return () => {
      mountedRef.current = false;
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
      unsub();
    };
  }, [refresh]);

  const activeOrigin = useMemo(() => (activeTab?.url ? safeOrigin(activeTab.url) : null), [activeTab]);
  const isPermissionPendingTab = useMemo(
    () => Boolean(activeTab?.id && !activeTab?.url && !hasHostPermission),
    [activeTab, hasHostPermission]
  );
  const siteAlerts = useMemo(
    () => (activeOrigin ? filterAlertsForOrigin(alerts, activeOrigin) : []),
    [alerts, activeOrigin]
  );

  const enableMonitoring = useCallback(async () => {
    if (busyAction || !activeTab?.id) return;
    setBusyAction(true);
    setFeedback(null);
    setTransientNotice(null);
    try {
      const origin = activeTab.url ? safeOrigin(activeTab.url) : null;
      const alreadyAllowed = await checkHostPermissions(HOST_ORIGINS);
      if (!alreadyAllowed) {
        const granted = await requestHostPermissions(HOST_ORIGINS);
        if (!granted) {
          setTransientNotice({
            tabId: activeTab.id,
            origin,
            tone: "warning",
            title: "Permission declined",
            text: "Website access permission was not granted. Monitoring remains off."
          });
          setFeedback({
            tone: "warning",
            text: "Website access permission was declined; monitoring stays off."
          });
          return;
        }
      }

      const freshTab = (await queryActiveTab()) || activeTab;
      const liveOrigin = freshTab?.url ? safeOrigin(freshTab.url) : null;
      if (!freshTab?.id || !liveOrigin) {
        setFeedback({
          tone: "warning",
          text: "Only normal HTTP and HTTPS tabs can be monitored."
        });
        return;
      }

      const result = await sendRuntimeMessage({
        type: "TT_START_MONITORING",
        tabId: freshTab.id,
        origin: liveOrigin
      });
      if (result?.ok) {
        setFeedback({ tone: "success", text: `Monitoring active on ${liveOrigin}.` });
      } else {
        setFeedback({
          tone: "danger",
          text: result?.error || "Could not start monitoring for this tab."
        });
      }
    } finally {
      setBusyAction(false);
      await refresh();
    }
  }, [activeTab, busyAction, refresh]);

  const stopMonitoring = useCallback(async () => {
    if (busyAction || !activeTab?.id) return;
    setBusyAction(true);
    setFeedback(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_STOP_MONITORING", tabId: activeTab.id });
      if (res?.ok) {
        setFeedback({
          tone: "info",
          text: "Monitoring stopped and ephemeral tab hashes cleared."
        });
      } else {
        setFeedback({ tone: "danger", text: res?.error || "Could not stop monitoring." });
      }
    } finally {
      setBusyAction(false);
      await refresh();
    }
  }, [activeTab, busyAction, refresh]);

  const rescanTab = useCallback(async () => {
    if (busyAction || !activeTab?.id) return;
    setBusyAction(true);
    setFeedback(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_RESCAN", tabId: activeTab.id });
      if (res?.ok) {
        setFeedback({ tone: "success", text: "Rescanned storage and cookie metadata for this tab." });
      } else {
        setFeedback({ tone: "warning", text: "Rescan could not inspect this page right now." });
      }
    } finally {
      setBusyAction(false);
      await refresh();
    }
  }, [activeTab, busyAction, refresh]);

  const clearAlerts = useCallback(async () => {
    if (busyAction) return false;
    setBusyAction(true);
    setFeedback(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_CLEAR_ALERTS" });
      if (res?.ok) {
        setFeedback({ tone: "success", text: "Cleared stored finding history." });
        return true;
      }
      setFeedback({ tone: "danger", text: res?.error || "Could not clear finding history." });
      return false;
    } finally {
      setBusyAction(false);
      await refresh();
    }
  }, [busyAction, refresh]);

  const trustDestination = useCallback(async (sourceOrigin, destinationOrigin) => {
    if (busyAction) return false;
    setBusyAction(true);
    setFeedback(null);
    try {
      const res = await sendRuntimeMessage({
        type: "TT_TRUST_DESTINATION",
        sourceOrigin,
        destinationOrigin
      });
      if (res?.ok) {
        setFeedback({
          tone: "success",
          text: `Marked ${destinationOrigin} trusted for ${sourceOrigin}.`
        });
        return true;
      }
      setFeedback({ tone: "danger", text: res?.error || "Could not update destination trust." });
      return false;
    } finally {
      setBusyAction(false);
      await refresh();
    }
  }, [busyAction, refresh]);

  const revokeTrustDestination = useCallback(async (sourceOrigin, destinationOrigin) => {
    if (busyAction) return false;
    setBusyAction(true);
    setFeedback(null);
    try {
      const res = await sendRuntimeMessage({
        type: "TT_REVOKE_TRUST_DESTINATION",
        sourceOrigin,
        destinationOrigin
      });
      if (res?.ok) {
        setFeedback({
          tone: "info",
          text: `Revoked trust for ${destinationOrigin} on ${sourceOrigin}.`
        });
        return true;
      }
      setFeedback({ tone: "danger", text: res?.error || "Could not revoke destination trust." });
      return false;
    } finally {
      setBusyAction(false);
      await refresh();
    }
  }, [busyAction, refresh]);

  const setDevModePreference = useCallback(async (enabled, { clearQueued = false } = {}) => {
    if (busyAction) return false;
    setBusyAction(true);
    setFeedback(null);
    try {
      const res = await sendRuntimeMessage({
        type: "TT_SET_DEVELOPER_MODE",
        enabled: Boolean(enabled),
        clearQueued: Boolean(clearQueued)
      });
      if (res?.ok) {
        setFeedback({
          tone: enabled ? "success" : "info",
          text: enabled
            ? "Developer Mode enabled locally. Personal Mode continues running independently."
            : clearQueued
              ? "Developer Mode disabled and queued outbox events cleared."
              : "Developer Mode disabled. Existing queued events stay locally intact."
        });
        return true;
      }
      setFeedback({ tone: "danger", text: res?.error || "Could not update Developer Mode." });
      return false;
    } finally {
      setBusyAction(false);
      await refresh();
    }
  }, [busyAction, refresh]);

  const clearOutbox = useCallback(async () => {
    if (busyAction) return false;
    setBusyAction(true);
    setFeedback(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_CLEAR_OUTBOX" });
      if (res?.ok) {
        setFeedback({ tone: "success", text: "Cleared queued Developer Mode events from IndexedDB." });
        return true;
      }
      setFeedback({ tone: "danger", text: res?.error || "Could not clear queued events." });
      return false;
    } finally {
      setBusyAction(false);
      await refresh();
    }
  }, [busyAction, refresh]);

  return {
    loading,
    busyAction,
    activeTab,
    activeOrigin,
    isPermissionPendingTab,
    hasHostPermission,
    monitored,
    monitoredOrigin,
    candidateCount,
    alerts,
    siteAlerts,
    trustedOrigins,
    developerMode,
    companion,
    outbox,
    transientNotice,
    feedback,
    setFeedback,
    refresh,
    enableMonitoring,
    stopMonitoring,
    rescanTab,
    clearAlerts,
    trustDestination,
    revokeTrustDestination,
    setDevModePreference,
    clearOutbox,
    syncCompanionStatus: setCompanion
  };
}

