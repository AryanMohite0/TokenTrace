import { useCallback, useState } from "react";
import { sendRuntimeMessage } from "../services/extensionBridge.js";

export function useTimeline({ active, devEnabled, connected, onFeedback }) {
  const [timeline, setTimeline] = useState(null);
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const loadTimeline = useCallback(async ({ outcome = outcomeFilter, limit = 25 } = {}) => {
    if (!active || !devEnabled || !connected) return null;
    setLoading(true);
    setError(null);
    try {
      const res = await sendRuntimeMessage({
        type: "TT_GET_TIMELINE",
        limit,
        outcome: outcome || null
      });
      if (res?.ok && res.timeline) {
        setTimeline(res.timeline);
        return res.timeline;
      }
      const msg = res?.error || "Could not load investigation timeline.";
      setError(msg);
      return null;
    } finally {
      setLoading(false);
    }
  }, [active, devEnabled, connected, outcomeFilter]);

  const runCorrelation = useCallback(async ({ timeWindowSeconds = 10 } = {}) => {
    if (!active || !devEnabled || !connected) return null;
    setLoading(true);
    setError(null);
    try {
      const res = await sendRuntimeMessage({
        type: "TT_RUN_CORRELATION",
        timeWindowSeconds
      });
      if (res?.ok) {
        if (res.timeline) setTimeline(res.timeline);
        const evalCount = Number(res.result?.evaluated_count) || 0;
        onFeedback?.({
          tone: "success",
          text: `Evaluated deterministic correlation across ${evalCount} browser observation(s).`
        });
        return res;
      }
      const msg = res?.error || "Correlation run failed.";
      setError(msg);
      onFeedback?.({ tone: "danger", text: msg });
      return null;
    } finally {
      setLoading(false);
    }
  }, [active, devEnabled, connected, onFeedback]);

  return {
    timeline,
    setTimeline,
    outcomeFilter,
    setOutcomeFilter,
    loading,
    error,
    loadTimeline,
    runCorrelation
  };
}

