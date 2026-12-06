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

