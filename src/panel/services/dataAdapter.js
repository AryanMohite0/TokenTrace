import {
  NEXT_STEP_GUIDANCE,
  filterAlertsForOrigin,
  formatDeveloperOutboxSummary,
  formatMatchType,
  formatTimestamp,
  getFindingExplanation,
  isDestinationTrusted,
  normalizeSeverity,
  safeOrigin
} from "@panel-helpers";

export {
  NEXT_STEP_GUIDANCE,
  filterAlertsForOrigin,
  formatDeveloperOutboxSummary,
  formatMatchType,
  formatTimestamp,
  getFindingExplanation,
  isDestinationTrusted,
  normalizeSeverity,
  safeOrigin
};

export const CORRELATION_OUTCOME_META = {
  correlated: {
    label: "Correlated",
    tone: "success",
    note: "Verified match across independent observations."
  },
  ambiguous: {
    label: "Ambiguous",
    tone: "warning",
    note: "Multiple candidate flows matched; TokenTrace refuses to guess a single flow."
  },
  outside_capture_scope: {
    label: "Outside Docker scope",
    tone: "neutral",
    note: "Windows Chrome traffic does not pass through Docker eth0 capture."
  },
  insufficient_evidence: {
    label: "Insufficient evidence",
    tone: "warning",
    note: "Partial host/DNS agreement only; full transport corroboration is absent."
  },
  uncorrelated: {
    label: "Uncorrelated",
    tone: "info",
    note: "No compatible network flow observed in capture window."
  },
  network_telemetry_unavailable: {
    label: "Telemetry unavailable",
    tone: "neutral",
    note: "No active or retained Zeek telemetry was available for evaluation."
  },
  not_evaluated: {
    label: "Not evaluated",
    tone: "neutral",
    note: "Run deterministic correlation to compare against retained Zeek logs."
  }
};

export function getCorrelationOutcomeMeta(outcome) {
  return CORRELATION_OUTCOME_META[String(outcome || "not_evaluated")] || CORRELATION_OUTCOME_META.not_evaluated;
}

export function formatCandidateLabel(label) {
  const raw = String(label || "credential_value").replaceAll("_", " ");
  return raw.charAt(0).toUpperCase() + raw.slice(1);
}

export function formatEvidenceAssessment(assessment) {
  const map = {
    confirmed_exfiltration_candidate: { label: "Corroborated candidate", tone: "danger" },
    ambiguous_correlation: { label: "Ambiguous evidence", tone: "warning" },
    outside_docker_capture_scope: { label: "Outside Docker capture scope", tone: "neutral" },
    insufficient_evidence: { label: "Insufficient evidence", tone: "warning" },
    browser_only_exposure: { label: "Browser-only observation", tone: "info" },
    telemetry_unavailable: { label: "Network telemetry unavailable", tone: "neutral" }
  };
  return map[String(assessment || "")] || {
    label: String(assessment || "Unclassified").replaceAll("_", " "),
    tone: "neutral"
  };
}

export function sanitizeDisplayText(value, fallback = "") {
  if (typeof value !== "string") return fallback;
  const cleaned = value.replace(/[\u0000-\u001F\u007F]/g, " ").trim();
  return cleaned || fallback;
}

