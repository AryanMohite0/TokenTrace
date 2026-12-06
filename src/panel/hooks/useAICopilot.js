import { useCallback, useEffect, useState } from "react";
import {
  getAIStatus,
  listAIAnalyses,
  previewAIAnalysis,
  runAIAnalysis
} from "../services/extensionBridge.js";

export function useAICopilot({ active, devEnabled, connected, onFeedback }) {
  const [aiStatus, setAiStatus] = useState(null);
  const [selectedEventId, setSelectedEventId] = useState("");
  const [preview, setPreview] = useState(null);
  const [analysis, setAnalysis] = useState(null);
  const [savedAnalyses, setSavedAnalyses] = useState([]);
  const [loadingStatus, setLoadingStatus] = useState(false);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [loadingAnalysis, setLoadingAnalysis] = useState(false);
  const [error, setError] = useState(null);

  const refreshStatus = useCallback(async (eventId = null) => {
    if (!active || !devEnabled || !connected) return null;
    setLoadingStatus(true);
    try {
      const [statusRes, listRes] = await Promise.all([
        getAIStatus(),
        listAIAnalyses(eventId, 10)
      ]);
      if (listRes?.ok && Array.isArray(listRes.analyses)) {
        setSavedAnalyses(listRes.analyses);
        if (eventId) {
          const matched = listRes.analyses.find(item => item?.browser_event_id === eventId) || null;
          if (matched) setAnalysis(matched);
        }
      }
      if (statusRes?.ok && statusRes.aiStatus) {
        setAiStatus(statusRes.aiStatus);
        return statusRes.aiStatus;
      }
      return null;
    } finally {
      setLoadingStatus(false);
    }
  }, [active, devEnabled, connected]);

  useEffect(() => {
    if (active && devEnabled && connected) {
      void refreshStatus();
    } else {
      setPreview(null);
      setAnalysis(null);
      setSavedAnalyses([]);
      setError(null);
    }
  }, [active, devEnabled, connected, refreshStatus]);

  const selectIncident = useCallback(eventId => {
    setSelectedEventId(eventId);
    setPreview(null);
    setError(null);
    if (eventId) {
      const cached = savedAnalyses.find(item => item?.browser_event_id === eventId) || null;
      setAnalysis(cached);
      if (active && devEnabled && connected) {
        void listAIAnalyses(eventId, 5).then(res => {
          if (res?.ok && Array.isArray(res.analyses) && res.analyses.length > 0) {
            setAnalysis(res.analyses[0]);
          }
        });
      }
    } else {
      setAnalysis(null);
    }
  }, [active, devEnabled, connected, savedAnalyses]);

  const requestPreview = useCallback(async (eventId = selectedEventId) => {
    if (!eventId) {
      setError("Select a browser exposure incident from the timeline first.");
      return null;
    }
    setLoadingPreview(true);
    setError(null);
    try {
      const res = await previewAIAnalysis(eventId);
      if (res?.ok && res.preview) {
        setPreview(res.preview);
        if (res.preview.gemini_status) setAiStatus(res.preview.gemini_status);
        onFeedback?.({
          tone: "info",
          text: "Generated sanitized preview locally. Review carefully before approving external analysis."
        });
        return res.preview;
      }
      const msg = res?.error || "Could not build sanitized evidence preview.";
      setError(msg);
      return null;
    } finally {
      setLoadingPreview(false);
    }
  }, [onFeedback, selectedEventId]);

  const cancelPreview = useCallback(() => {
    setPreview(null);
    setError(null);
    onFeedback?.({ tone: "info", text: "Cancelled Gemini request; zero data left your device." });
  }, [onFeedback]);

  const approveAndAnalyze = useCallback(async () => {
    if (!preview) return null;
    setLoadingAnalysis(true);
    setError(null);
    try {
      const res = await runAIAnalysis({
        browserEventId: preview.browser_event_id,
        previewDigest: preview.preview_digest,
        consentGranted: true
      });
      if (res?.ok && res.analysis) {
        setAnalysis(res.analysis);
        setSavedAnalyses(prev => [
          res.analysis,
          ...prev.filter(item => item?.analysis_id !== res.analysis.analysis_id)
        ]);
        setPreview(null);
        onFeedback?.({
          tone: "success",
          text: "Gemini explanation validated and linked to verified evidence IDs."
        });
        return res.analysis;
      }
      const msg = res?.error || "Gemini analysis failed; deterministic evidence remains unchanged.";
      setError(msg);
      onFeedback?.({ tone: "danger", text: msg });
      return null;
    } finally {
      setLoadingAnalysis(false);
    }
  }, [onFeedback, preview]);

  return {
    aiStatus,
    selectedEventId,
    selectIncident,
    preview,
    analysis,
    savedAnalyses,
    loadingStatus,
    loadingPreview,
    loadingAnalysis,
    error,
    refreshStatus,
    requestPreview,
    cancelPreview,
    approveAndAnalyze
  };
}

