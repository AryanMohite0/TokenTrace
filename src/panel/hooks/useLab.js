import { useCallback, useState } from "react";
import { sendRuntimeMessage } from "../services/extensionBridge.js";

export function useLab({ active, devEnabled, connected, onTimelineUpdated, onFeedback }) {
  const [labStatus, setLabStatus] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const refreshLabStatus = useCallback(async () => {
    if (!active || !devEnabled || !connected) return null;
    setBusy(true);
    setError(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_GET_LAB_STATUS" });
      if (res?.ok) {
        if (res.lab) setLabStatus(res.lab);
        if (res.timeline) onTimelineUpdated?.(res.timeline);
        return res.lab || null;
      }
      setError(res?.error || "Could not load Replay Lab status.");
      return null;
    } finally {
      setBusy(false);
    }
  }, [active, devEnabled, connected, onTimelineUpdated]);

  const startSession = useCallback(async () => {
    if (!active || !devEnabled || !connected) return null;
    setBusy(true);
    setError(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_START_LAB_SESSION" });
      if (res?.ok) {
        if (res.lab) setLabStatus(res.lab);
        if (res.timeline) onTimelineUpdated?.(res.timeline);
        onFeedback?.({ tone: "success", text: "Started isolated Replay Lab session." });
        return res.lab || null;
      }
      const msg = res?.error || "Could not start lab session.";
      setError(msg);
      onFeedback?.({ tone: "danger", text: msg });
      return null;
    } finally {
      setBusy(false);
    }
  }, [active, devEnabled, connected, onFeedback, onTimelineUpdated]);

  const runDockerReplay = useCallback(async ({ scenario = "http_get_post_dns" } = {}) => {
    if (!active || !devEnabled || !connected) return null;
    setBusy(true);
    setError(null);
    try {
      const res = await sendRuntimeMessage(
        { type: "TT_RUN_DOCKER_REPLAY", scenario },
        { timeoutMs: 45000 }
      );
      if (res?.ok) {
        if (res.lab) setLabStatus(res.lab);
        if (res.timeline) onTimelineUpdated?.(res.timeline);
        onFeedback?.({
          tone: "success",
          text: "Completed Track B Docker/Zeek replay. Browser and Zeek evidence remain independent."
        });
        return res.lab || null;
      }
      const msg = res?.error || "Track B Docker replay failed.";
      setError(msg);
      onFeedback?.({ tone: "danger", text: msg });
      return null;
    } finally {
      setBusy(false);
    }
  }, [active, devEnabled, connected, onFeedback, onTimelineUpdated]);

  const cleanupLab = useCallback(async () => {
    if (!active || !devEnabled || !connected) return false;
    setBusy(true);
    setError(null);
    try {
      const res = await sendRuntimeMessage({ type: "TT_CLEANUP_LAB" });
      if (res?.ok) {
        if (res.lab) setLabStatus(res.lab);
        if (res.timeline) onTimelineUpdated?.(res.timeline);
        onFeedback?.({ tone: "info", text: "Cleaned up managed lab containers and temp logs." });
        return true;
      }
      const msg = res?.error || "Lab cleanup failed.";
      setError(msg);
      onFeedback?.({ tone: "danger", text: msg });
      return false;
    } finally {
      setBusy(false);
    }
  }, [active, devEnabled, connected, onFeedback, onTimelineUpdated]);

  return {
    labStatus,
    busy,
    error,
    refreshLabStatus,
    startSession,
    runDockerReplay,
    cleanupLab
  };
}

