import { useCallback, useEffect, useState } from "react";
import {
  COMPANION_ORIGIN,
  checkHostPermissions,
  requestHostPermissions,
  sendRuntimeMessage
} from "../services/extensionBridge.js";

export function useCompanion({
  active,
  devEnabled,
  connected,
  onCompanionStatus,
  onRefreshDashboard,
  onFeedback
}) {
  const [pairingBusy, setPairingBusy] = useState(false);
  const [sensorBusy, setSensorBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [sensorState, setSensorState] = useState(null);
  const [sensorError, setSensorError] = useState(null);
  const [deliveryStats, setDeliveryStats] = useState(null);
  const [showPairForm, setShowPairForm] = useState(false);

  const fetchDeveloperDetails = useCallback(async () => {
    if (!active || !devEnabled) return null;
    const res = await sendRuntimeMessage({ type: "TT_GET_DEVELOPER_STATE" });
    if (res?.ok) {
      if (res.delivery) setDeliveryStats(res.delivery);
      if (res.companion) onCompanionStatus?.(res.companion);
      return res;
    }
    return null;
  }, [active, devEnabled, onCompanionStatus]);

  const checkConnection = useCallback(async () => {
    setPairingBusy(true);
    try {
      const res = await fetchDeveloperDetails();
      await onRefreshDashboard?.();
      if (res?.companion?.connected) {
        onFeedback?.({ tone: "success", text: "Connected to local companion on 127.0.0.1:8765." });
        return true;
      }
      if (res?.companion?.status === "unavailable") {
        onFeedback?.({
          tone: "danger",
          text: "Local companion (127.0.0.1:8765) is still unreachable. Ensure companion is running."
        });
      }
      return false;
    } finally {
      setPairingBusy(false);
    }
  }, [fetchDeveloperDetails, onFeedback, onRefreshDashboard]);

  const refreshSensor = useCallback(async () => {
    if (!active || !devEnabled || !connected) return;
    setSensorBusy(true);
    setSensorError(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_GET_NETWORK_SENSOR_STATUS" });
      if (res?.ok && res.sensor) {
        setSensorState(res.sensor);
      } else {
        setSensorError(res?.error || "Could not inspect Zeek sensor status.");
      }
    } finally {
      setSensorBusy(false);
    }
  }, [active, devEnabled, connected]);

  useEffect(() => {
    if (!active || !devEnabled) {
      setShowPairForm(false);
      return;
    }
    void fetchDeveloperDetails();
  }, [active, devEnabled, fetchDeveloperDetails]);

  useEffect(() => {
    if (active && devEnabled && connected) {
      void refreshSensor();
    } else {
      setSensorState(null);
    }
  }, [active, devEnabled, connected, refreshSensor]);

  const openPairPrompt = useCallback(async () => {
    setPairingBusy(true);
    try {
      const hasLoopback = await checkHostPermissions([COMPANION_ORIGIN]);
      if (!hasLoopback) {
        const granted = await requestHostPermissions([COMPANION_ORIGIN]);
        if (!granted) {
          onFeedback?.({
            tone: "warning",
            text: "Localhost loopback permission (127.0.0.1) is required before pairing."
          });
          return false;
        }
      }
      setShowPairForm(true);
      return true;
    } finally {
      setPairingBusy(false);
    }
  }, [onFeedback]);

  const pairWithCode = useCallback(async pairingCode => {
    const cleaned = String(pairingCode || "").trim();
    if (!cleaned) {
      onFeedback?.({ tone: "warning", text: "Enter the one-time pairing code from the companion." });
      return false;
    }
    setPairingBusy(true);
    try {
      const res = await sendRuntimeMessage({
        type: "TT_PAIR_COMPANION",
        pairingCode: cleaned
      });
      if (res?.ok) {
        setShowPairForm(false);
        const synced = Number(res.flush?.acceptedCount) || 0;
        onFeedback?.({
          tone: "success",
          text: synced > 0
            ? `Paired local companion and synced ${synced} queued event(s).`
            : "Paired local companion on loopback 127.0.0.1."
        });
        await onRefreshDashboard?.();
        return true;
      }
      onFeedback?.({ tone: "danger", text: res?.error || "Companion pairing failed." });
      return false;
    } finally {
      setPairingBusy(false);
    }
  }, [onFeedback, onRefreshDashboard]);

  const disconnectCompanion = useCallback(async () => {
    setPairingBusy(true);
    try {
      const res = await sendRuntimeMessage({ type: "TT_DISCONNECT_COMPANION" });
      if (res?.ok) {
        setSensorState(null);
        onFeedback?.({
          tone: "info",
          text: "Disconnected companion session. Queued local events remain safe."
        });
        await onRefreshDashboard?.();
        return true;
      }
      onFeedback?.({ tone: "danger", text: res?.error || "Failed to disconnect companion." });
      return false;
    } finally {
      setPairingBusy(false);
    }
  }, [onFeedback, onRefreshDashboard]);

  const syncOutboxNow = useCallback(async () => {
    setSyncBusy(true);
    try {
      const res = await sendRuntimeMessage({ type: "TT_FLUSH_OUTBOX" });
      if (res?.ok) {
        const count = Number(res.flush?.acceptedCount) || 0;
        onFeedback?.({
          tone: "success",
          text: `Synced ${count} sanitized event(s) to companion.`
        });
      } else {
        onFeedback?.({
          tone: "warning",
          text: "Companion unreachable or upload deferred; queued events remain preserved."
        });
      }
      await fetchDeveloperDetails();
      await onRefreshDashboard?.();
      return Boolean(res?.ok);
    } finally {
      setSyncBusy(false);
    }
  }, [fetchDeveloperDetails, onFeedback, onRefreshDashboard]);

  const startSensor = useCallback(async () => {
    setSensorBusy(true);
    setSensorError(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_START_NETWORK_SENSOR" });
      if (res?.ok) {
        if (res.sensor) setSensorState(res.sensor);
        onFeedback?.({ tone: "success", text: "Started Docker Zeek capture on eth0." });
        return true;
      }
      setSensorError(res?.error || "Could not start Docker Zeek sensor.");
      onFeedback?.({ tone: "danger", text: res?.error || "Could not start Docker Zeek sensor." });
      return false;
    } finally {
      setSensorBusy(false);
    }
  }, [onFeedback]);

  const stopSensor = useCallback(async () => {
    setSensorBusy(true);
    setSensorError(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_STOP_NETWORK_SENSOR" });
      if (res?.ok) {
        if (res.sensor) setSensorState(res.sensor);
        onFeedback?.({ tone: "success", text: "Stopped Docker Zeek capture and ingested logs." });
        return true;
      }
      setSensorError(res?.error || "Could not stop Docker Zeek sensor.");
      onFeedback?.({ tone: "danger", text: res?.error || "Could not stop Docker Zeek sensor." });
      return false;
    } finally {
      setSensorBusy(false);
    }
  }, [onFeedback]);

  return {
    pairingBusy,
    sensorBusy,
    syncBusy,
    sensorState,
    sensorError,
    deliveryStats,
    showPairForm,
    setShowPairForm,
    openPairPrompt,
    pairWithCode,
    disconnectCompanion,
    syncOutboxNow,
    checkConnection,
    refreshSensor,
    startSensor,
    stopSensor
  };
}

