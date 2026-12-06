/**
 * Pure presentation and filtering helpers for TokenTrace's side panel.
 * No raw credentials, request bodies, or HMAC fingerprints should be handled here.
 */

export function safeOrigin(url) {
  if (typeof url !== "string" || !url) return null;
  try {
    const parsed = new URL(url);
    return ["http:", "https:"].includes(parsed.protocol) ? parsed.origin : null;
  } catch {
    return null;
  }
}

export function filterAlertsForOrigin(alerts, activeOrigin) {
  if (!Array.isArray(alerts) || typeof activeOrigin !== "string" || !activeOrigin) return [];
  return alerts.filter(alert => alert && typeof alert === "object" && alert.sourceOrigin === activeOrigin);
}

export function isDestinationTrusted(trustedMap, sourceOrigin, destinationOrigin) {
  if (!trustedMap || typeof trustedMap !== "object") return false;
  if (typeof sourceOrigin !== "string" || typeof destinationOrigin !== "string") return false;
  const approved = trustedMap[sourceOrigin];
  return Array.isArray(approved) && approved.includes(destinationOrigin);
}

export function normalizeSeverity(severity) {
  const value = String(severity || "").trim().toLowerCase();
  if (value === "high") return { level: "high", badge: "HIGH PRIORITY" };
  if (value === "medium") return { level: "medium", badge: "MEDIUM PRIORITY" };
  if (value === "low") return { level: "low", badge: "LOW PRIORITY" };
  return { level: "unknown", badge: "UNSPECIFIED PRIORITY" };
}

export function formatMatchType(matchType) {
  if (matchType === "exact_hmac_fingerprint") return "Exact HMAC fingerprint";
  if (typeof matchType === "string" && matchType.trim()) return matchType.trim();
  return "Fingerprint match";
}

export function formatTimestamp(timestamp) {
  if (!timestamp) return "Time unavailable";
  const parsed = new Date(timestamp);
  if (Number.isNaN(parsed.getTime())) return "Time unavailable";
  try {
    return parsed.toLocaleString();
  } catch {
    return parsed.toISOString();
  }
}

export function getFindingExplanation(candidateKind) {
  const base = "A value matching a credential-like item stored by this website was observed in supported outbound request data sent to the destination below. This indicates possible exposure. It does not prove that the destination received, used, or replayed the value.";
  if (candidateKind === "high_entropy_candidate") {
    return {
      summary: base,
      confidenceNote: "This candidate was flagged using length and entropy heuristics. It may be an ordinary identifier rather than an authentication credential. Review it before taking action."
    };
  }
  if (candidateKind === "auth_named" || candidateKind === "jwt_shaped") {
    return {
      summary: base,
      confidenceNote: "This value matched a credential-like storage name or JWT structure. Classification does not prove the token is valid, active, or accepted by the server."
    };
  }
  return {
    summary: base,
    confidenceNote: "Severity reflects how the candidate was classified, not proof of malicious destination activity."
  };
}

export const NEXT_STEP_GUIDANCE = [
  "Confirm whether the destination is an expected service for this website (unknown destinations are not automatically malicious).",
  "If unexpected, close the page or sign out using the website's official interface.",
  "Review active sessions and rotate or revoke exposed credentials if needed.",
  "Only trust a destination for this site after verifying the relationship."
];

export function formatDeveloperOutboxSummary(developerMode, outbox, companion = null) {
  const enabled = Boolean(developerMode?.enabled);
  const available = outbox?.available !== false;
  const queuedCount = Math.max(0, Number(outbox?.queuedCount) || 0);
  const overflowCount = Math.max(0, Number(outbox?.overflowCount) || 0);
  const expiredCount = Math.max(0, Number(outbox?.expiredCount) || 0);
  const isFull = Boolean(outbox?.isFull);
  const compStatus = companion?.status === "connected"
    ? "connected"
    : companion?.status === "unavailable"
      ? "unavailable"
      : companion?.status === "expired"
        ? "expired"
        : "disconnected";

  if (!enabled) {
    return {
      enabled: false,
      companionStatus: compStatus,
      companionText: compStatus === "connected"
        ? "Connected"
        : compStatus === "unavailable"
          ? "Companion unavailable"
          : compStatus === "expired"
            ? "Session expired"
            : "Companion disconnected",
      pillText: "DISABLED",
      pillClass: "idle",
      statusText: "Developer integration disabled",
      detailText: queuedCount > 0
        ? `Personal Mode runs independently. ${queuedCount} previously queued sanitized event(s) remain stored locally.`
        : "Personal Mode runs independently without Python, Docker, or Zeek. No events are queued or transmitted.",
      overflowWarning: "",
      queuedCount,
      overflowCount,
      expiredCount
    };
  }

  const companionText = compStatus === "connected"
    ? "Connected"
    : compStatus === "unavailable"
      ? "Companion unavailable"
      : compStatus === "expired"
        ? "Session expired"
        : "Companion disconnected";

  if (compStatus === "unavailable") {
    return {
      enabled: true,
      companionStatus: compStatus,
      companionText,
      pillText: queuedCount > 0 ? "QUEUED (OFFLINE)" : "OFFLINE",
      pillClass: "error",
      statusText: "Local companion unreachable",
      detailText: queuedCount > 0
        ? `Paired session is preserved, and ${queuedCount} sanitized event(s) stay safely queued in IndexedDB until 127.0.0.1:8765 is reachable.`
        : "Paired session is preserved, but local companion (127.0.0.1:8765) is not reachable right now.",
      overflowWarning: "",
      queuedCount,
      overflowCount,
      expiredCount
    };
  }

  if (!available || isFull || overflowCount > 0) {
    const overflowWarning = !available
      ? "Local IndexedDB outbox is currently unavailable. Local Personal Mode findings continue to work normally."
      : isFull
        ? `Outbox capacity reached (${queuedCount}/${Number(outbox?.maxQueuedEvents) || 500}). New Developer Mode events are rejected rather than silently dropping queued events; overflow count: ${overflowCount}.`
        : `Outbox overflow recorded (${overflowCount} rejected event(s)). Queued events are preserved until acknowledged or expired.`;
    return {
      enabled: true,
      companionStatus: compStatus,
      companionText,
      pillText: isFull || !available ? "OUTBOX LIMIT" : "QUEUED",
      pillClass: isFull || !available ? "error" : "warn",
      statusText: "Outbox full or unavailable",
      detailText: "Sanitized findings are preserved locally until acknowledged by the paired companion.",
      overflowWarning,
      queuedCount,
      overflowCount,
      expiredCount
    };
  }

  if (queuedCount > 0) {
    return {
      enabled: true,
      companionStatus: compStatus,
      companionText,
      pillText: "QUEUED",
      pillClass: "warn",
      statusText: "Events queued locally",
      detailText: compStatus === "connected"
        ? `${queuedCount} sanitized metadata event(s) queued locally for authenticated companion upload.`
        : `${queuedCount} sanitized metadata event(s) queued locally (${companionText.toLowerCase()}).`,
      overflowWarning: "",
      queuedCount,
      overflowCount,
      expiredCount
    };
  }

  return {
    enabled: true,
    companionStatus: compStatus,
    companionText,
    pillText: compStatus === "connected" ? "CONNECTED" : "OPTED IN",
    pillClass: "active",
    statusText: compStatus === "connected"
      ? "Developer integration enabled; companion connected"
      : "Developer integration enabled; companion not connected",
    detailText: compStatus === "connected"
      ? "Sanitized exposure metadata uploads over authenticated loopback (127.0.0.1). Raw credentials, bodies, and HMAC fingerprints stay excluded."
      : "Completed sanitized findings queue locally in IndexedDB until you pair the local Python companion.",
    overflowWarning: "",
    queuedCount,
    overflowCount,
    expiredCount
  };
}

