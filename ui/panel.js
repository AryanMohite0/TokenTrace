import {
  NEXT_STEP_GUIDANCE,
  filterAlertsForOrigin,
  formatMatchType,
  formatTimestamp,
  getFindingExplanation,
  isDestinationTrusted,
  normalizeSeverity,
  safeOrigin
} from "./panel-helpers.js";

const $ = id => document.getElementById(id);
const HOST_ORIGINS = ["http://*/*", "https://*/*"];

let activeTab = null;
let currentState = null;
let inFlightAction = false;
let rescanInFlight = false;
let refreshSeq = 0;
let transientNotice = null;
let actionFeedback = null;
let pendingTrustKey = null;
let pendingClearConfirm = false;

function setStatusUI(pillText, pillClass, hintText, hintClass = "") {
  const pill = $("statusPill");
  pill.textContent = pillText;
  pill.className = `pill ${pillClass}`.trim();
  const hint = $("siteHint");
  hint.textContent = hintText;
  hint.className = hintClass;
}

function setBannerFeedback(text = "", tone = "") {
  const banner = $("feedbackBanner");
  if (!banner) return;
  if (!text) {
    banner.hidden = true;
    banner.textContent = "";
    banner.className = "feedback-banner";
    return;
  }
  banner.hidden = false;
  banner.textContent = text;
  banner.className = `feedback-banner ${tone}`.trim();
}

function setEmptyStateCopy(mode) {
  const titleEl = $("emptyTitle");
  const bodyEl = $("emptyBody");
  if (!titleEl || !bodyEl) return;
  if (mode === "unsupported") {
    titleEl.textContent = "Monitoring unavailable on this page";
    bodyEl.textContent = "Unsupported pages cannot be monitored or inspected. Switch to an HTTP or HTTPS website to inspect findings for that site.";
    return;
  }
  titleEl.textContent = "No matching exposure observed";
  bodyEl.textContent = "TokenTrace has not observed a matching credential-like value in the supported request data inspected for this website. This does not prove that no credential exposure occurred.";
}

function makeButton(label, className) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = className;
  btn.textContent = label;
  return btn;
}

function makeDetail(container, label, value) {
  const key = document.createElement("span");
  key.textContent = label;
  const val = document.createElement("span");
  val.textContent = value || "Unavailable";
  container.append(key, val);
}

function pairKey(sourceOrigin, destinationOrigin) {
  return `${sourceOrigin || ""}=>${destinationOrigin || ""}`;
}

export function renderAlerts(alerts, trustedMap = {}, emptyMode = "site") {
  const host = $("alerts");
  host.replaceChildren();
  const list = Array.isArray(alerts) ? alerts : [];
  $("emptyState").hidden = list.length > 0;
  if (list.length === 0) setEmptyStateCopy(emptyMode);
  $("alertCount").textContent = String(list.length);

  for (const alert of list.slice(0, 20)) {
    if (!alert || typeof alert !== "object") continue;
    const sev = normalizeSeverity(alert.severity);
    const explanation = getFindingExplanation(alert.candidateKind);

    const card = document.createElement("article");
    card.className = `alert-card severity-${sev.level}`;

    const heading = document.createElement("div");
    heading.className = "alert-title";
    const title = document.createElement("h3");
    title.textContent = "Potential credential exposure";
    const severity = document.createElement("span");
    severity.className = `severity ${sev.level}`;
    severity.textContent = sev.badge;
    heading.append(title, severity);

    const copy = document.createElement("p");
    copy.className = "alert-copy";
    copy.textContent = explanation.summary;

    const confidence = document.createElement("p");
    confidence.className = "alert-confidence";
    confidence.textContent = explanation.confidenceNote;

    const details = document.createElement("div");
    details.className = "detail-grid";
    makeDetail(details, "Source website", alert.sourceOrigin);
    makeDetail(details, "Destination", alert.destinationOrigin);
    makeDetail(details, "Request method", String(alert.method || "UNKNOWN").slice(0, 12));
    makeDetail(details, "Storage source", alert.sourceType || "Unknown");
    makeDetail(details, "Candidate label", alert.sourceLabel || "credential_value");
    makeDetail(details, "Match method", formatMatchType(alert.matchType));
    makeDetail(details, "Observed time", formatTimestamp(alert.timestamp));

    const privacy = document.createElement("div");
    privacy.className = "privacy-note";
    privacy.textContent = "TokenTrace stores sanitized finding metadata, not the matched credential value or request body.";

    const stepsBox = document.createElement("div");
    stepsBox.className = "next-steps";
    const stepsTitle = document.createElement("strong");
    stepsTitle.textContent = "What you can do next";
    const stepsList = document.createElement("ol");
    for (const stepText of NEXT_STEP_GUIDANCE) {
      const li = document.createElement("li");
      li.textContent = stepText;
      stepsList.append(li);
    }
    stepsBox.append(stepsTitle, stepsList);

    const actions = document.createElement("div");
    actions.className = "card-actions";
    const validSrc = safeOrigin(alert.sourceOrigin);
    const validDst = safeOrigin(alert.destinationOrigin);
    const key = pairKey(validSrc, validDst);
    const alreadyTrusted = Boolean(validSrc && validDst && isDestinationTrusted(trustedMap, validSrc, validDst));

    const cardFeedback = document.createElement("div");
    cardFeedback.className = "card-feedback";
    cardFeedback.hidden = true;

    if (!validSrc || !validDst) {
      const unavailable = document.createElement("span");
      unavailable.className = "card-feedback";
      unavailable.hidden = false;
      unavailable.textContent = "Origin details are incomplete, so this destination cannot be saved as trusted.";
      actions.append(unavailable);
    } else if (alreadyTrusted) {
      const badge = document.createElement("span");
      badge.className = "trusted-badge";
      badge.textContent = "Trusted for this site — future findings for this source and destination are suppressed";
      actions.append(badge);
    } else {
      const trustBtn = makeButton("Trust this destination for this site", "trust-button");
      const confirmBox = document.createElement("div");
      confirmBox.className = "confirm-box";
      confirmBox.hidden = pendingTrustKey !== key;

      const confirmText = document.createElement("p");
      confirmText.className = "confirm-copy";
      confirmText.textContent = `Approving this destination suppresses future findings only for ${validSrc} → ${validDst}. Trusting a destination for one website does not trust it for other sites.`;

      const confirmRow = document.createElement("div");
      confirmRow.className = "confirm-actions";
      const confirmBtn = makeButton("Confirm trust", "button trust-confirm-btn");
      const cancelBtn = makeButton("Cancel", "button secondary-small");
      confirmRow.append(confirmBtn, cancelBtn);
      confirmBox.append(confirmText, confirmRow);

      trustBtn.addEventListener("click", () => {
        pendingTrustKey = key;
        confirmBox.hidden = false;
        cardFeedback.hidden = true;
      });

      cancelBtn.addEventListener("click", () => {
        if (pendingTrustKey === key) pendingTrustKey = null;
        confirmBox.hidden = true;
        cardFeedback.hidden = true;
      });

      confirmBtn.addEventListener("click", async () => {
        confirmBtn.disabled = true;
        cancelBtn.disabled = true;
        trustBtn.disabled = true;
        confirmBtn.textContent = "Saving…";
        cardFeedback.hidden = true;

        try {
          const result = await chrome.runtime.sendMessage({
            type: "TT_TRUST_DESTINATION",
            sourceOrigin: validSrc,
            destinationOrigin: validDst
          });
          if (result?.ok === true) {
            pendingTrustKey = null;
            actionFeedback = {
              text: `Trusted ${validDst} for ${validSrc} only.`,
              tone: "ok"
            };
            await refresh();
            return;
          }
          cardFeedback.hidden = false;
          cardFeedback.className = "card-feedback error";
          cardFeedback.textContent = result?.error || "Could not save trusted destination.";
        } catch {
          cardFeedback.hidden = false;
          cardFeedback.className = "card-feedback error";
          cardFeedback.textContent = "Could not reach TokenTrace background service to save trust.";
        } finally {
          confirmBtn.disabled = false;
          cancelBtn.disabled = false;
          trustBtn.disabled = false;
          confirmBtn.textContent = "Confirm trust";
        }
      });

      actions.append(trustBtn, confirmBox, cardFeedback);
    }

    card.append(heading, copy, confidence, details, privacy, stepsBox, actions);
    host.append(card);
  }
}

function syncClearControls(totalAlertsCount) {
  const clearBtn = $("clearBtn");
  const clearConfirm = $("clearConfirm");
  if (clearBtn) clearBtn.disabled = totalAlertsCount === 0 || inFlightAction;
  if (clearConfirm) clearConfirm.hidden = !pendingClearConfirm || totalAlertsCount === 0;
}

export async function refresh() {
  const seq = ++refreshSeq;
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  } catch {
    tabs = [];
  }
  if (seq !== refreshSeq) return;

  activeTab = tabs[0] || null;
  const hasHostPermission = await chrome.permissions.contains({ origins: HOST_ORIGINS }).catch(() => false);
  if (seq !== refreshSeq) return;

  const origin = activeTab?.url ? safeOrigin(activeTab.url) : null;
  if (transientNotice && activeTab?.id && (transientNotice.tabId !== activeTab.id || transientNotice.origin !== origin)) {
    transientNotice = null;
  }

  if (!activeTab?.id) {
    currentState = null;
    pendingClearConfirm = false;
    $("siteName").textContent = "No active tab";
    if (transientNotice) {
      setStatusUI(transientNotice.pillText, transientNotice.pillClass, transientNotice.hintText, transientNotice.hintClass);
    } else {
      setStatusUI("UNSUPPORTED", "idle", "Select a normal HTTP or HTTPS tab to use TokenTrace.");
    }
    $("enableBtn").disabled = true;
    $("enableBtn").textContent = "Enable monitoring";
    $("stopBtn").disabled = true;
    $("rescanBtn").disabled = true;
    $("candidateCount").textContent = "0";
    setBannerFeedback(actionFeedback?.text, actionFeedback?.tone);
    syncClearControls(0);
    renderAlerts([], {}, "unsupported");
    return;
  }

  if (!origin) {
    currentState = null;
    pendingClearConfirm = false;
    const isPermissionPendingTab = !activeTab.url && !hasHostPermission;
    $("siteName").textContent = isPermissionPendingTab ? "Tab access required" : "Unsupported page";
    const unsupportedReason = isPermissionPendingTab
      ? "Click the TokenTrace toolbar icon on an HTTP or HTTPS tab to inspect its origin before enabling monitoring."
      : "TokenTrace only monitors normal HTTP or HTTPS websites. Browser pages such as chrome://, chrome-extension://, and about:blank cannot be monitored.";
    setStatusUI(isPermissionPendingTab ? "IDLE" : "UNSUPPORTED", "idle", unsupportedReason);
    $("enableBtn").disabled = true;
    $("enableBtn").textContent = "Enable monitoring";
    $("stopBtn").disabled = true;
    $("rescanBtn").disabled = true;
    $("candidateCount").textContent = "0";
    setBannerFeedback(actionFeedback?.text, actionFeedback?.tone);
    syncClearControls(0);
    renderAlerts([], {}, isPermissionPendingTab ? "site" : "unsupported");
    return;
  }

  $("siteName").textContent = origin;

  let state = null;
  let stateFailed = false;
  try {
    state = await chrome.runtime.sendMessage({ type: "TT_GET_STATE", tabId: activeTab.id });
  } catch {
    stateFailed = true;
  }
  if (seq !== refreshSeq) return;

  const localData = await chrome.storage.local.get("tt_trusted_origins").catch(() => ({}));
  if (seq !== refreshSeq) return;

  const trustedMap = localData?.tt_trusted_origins || {};
  if (stateFailed || !state || state.ok !== true) {
    currentState = null;
    setStatusUI("ERROR", "error", "Could not retrieve current monitoring state from TokenTrace.", "hint-error");
    $("enableBtn").disabled = inFlightAction;
    $("enableBtn").textContent = "Enable monitoring";
    $("stopBtn").disabled = true;
    $("rescanBtn").disabled = true;
    $("candidateCount").textContent = "0";
    setBannerFeedback(actionFeedback?.text, actionFeedback?.tone);
    syncClearControls(0);
    renderAlerts([], trustedMap, "site");
    return;
  }

  currentState = state;
  const isActive = Boolean(state.monitored && state.origin === origin);
  if (isActive) {
    transientNotice = null;
    setStatusUI("MONITORING", "active", "This tab is being monitored for observable credential exposure in supported outbound requests.");
  } else if (transientNotice) {
    setStatusUI(transientNotice.pillText, transientNotice.pillClass, transientNotice.hintText, transientNotice.hintClass);
  } else {
    setStatusUI("IDLE", "idle", "Monitoring is not active for this tab. Enable monitoring to inspect supported outbound requests.");
  }

  $("enableBtn").disabled = isActive || inFlightAction;
  $("enableBtn").textContent = isActive ? "Monitoring enabled" : "Enable monitoring";
  $("stopBtn").disabled = !isActive || inFlightAction;
  $("rescanBtn").disabled = !isActive || inFlightAction || rescanInFlight;
  $("rescanBtn").textContent = rescanInFlight ? "Rescanning…" : "Rescan credentials";
  $("candidateCount").textContent = String(isActive ? (Number(state.candidateCount) || 0) : 0);

  const allAlerts = Array.isArray(state.alerts) ? state.alerts : [];
  const siteAlerts = filterAlertsForOrigin(allAlerts, origin);
  if (allAlerts.length === 0) pendingClearConfirm = false;

  setBannerFeedback(actionFeedback?.text, actionFeedback?.tone);
  syncClearControls(allAlerts.length);
  renderAlerts(siteAlerts, trustedMap, "site");
}

$("enableBtn").addEventListener("click", async () => {
  if (inFlightAction || !activeTab?.id || !activeTab.url) return;
  const targetTabId = activeTab.id;
  const origin = safeOrigin(activeTab.url);
  if (!origin) return;

  inFlightAction = true;
  transientNotice = null;
  actionFeedback = null;
  $("enableBtn").disabled = true;
  $("enableBtn").textContent = "Requesting access…";
  $("stopBtn").disabled = true;
  $("rescanBtn").disabled = true;
  setStatusUI("REQUESTING", "warn", "Approve website access in Chrome's prompt to start monitoring this tab.");

  try {
    // This explicit user gesture is where broad request-observation permissions are requested.
    const granted = await chrome.permissions.request({ origins: HOST_ORIGINS });
    if (!granted) {
      transientNotice = {
        tabId: targetTabId,
        origin,
        pillText: "DENIED",
        pillClass: "warn",
        hintText: "Monitoring was not started because website access was not granted.",
        hintClass: "hint-warn"
      };
      return;
    }

    const latestTabs = await chrome.tabs.query({ active: true, currentWindow: true }).catch(() => []);
    const liveTab = latestTabs.find(t => t.id === targetTabId);
    if (!liveTab) {
      transientNotice = {
        tabId: targetTabId,
        origin,
        pillText: "ERROR",
        pillClass: "error",
        hintText: "Monitoring did not start because the tab closed or became inactive.",
        hintClass: "hint-error"
      };
      return;
    }
    if (safeOrigin(liveTab.url) !== origin) {
      transientNotice = {
        tabId: targetTabId,
        origin: safeOrigin(liveTab.url),
        pillText: "ERROR",
        pillClass: "error",
        hintText: "The tab navigated to a different origin before monitoring could start.",
        hintClass: "hint-error"
      };
      return;
    }

    const result = await chrome.runtime.sendMessage({ type: "TT_START_MONITORING", tabId: targetTabId, origin });
    if (!result?.ok) {
      transientNotice = {
        tabId: targetTabId,
        origin,
        pillText: "ERROR",
        pillClass: "error",
        hintText: result?.error || "Could not start monitoring.",
        hintClass: "hint-error"
      };
    }
  } catch {
    transientNotice = {
      tabId: targetTabId,
      origin,
      pillText: "ERROR",
      pillClass: "error",
      hintText: "Could not enable monitoring. Check the extension permissions.",
      hintClass: "hint-error"
    };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("stopBtn").addEventListener("click", async () => {
  if (inFlightAction || !activeTab?.id) return;
  const targetTabId = activeTab.id;
  const origin = activeTab.url ? safeOrigin(activeTab.url) : null;
  inFlightAction = true;
  actionFeedback = null;
  $("stopBtn").disabled = true;
  try {
    const result = await chrome.runtime.sendMessage({ type: "TT_STOP_MONITORING", tabId: targetTabId });
    if (result?.ok) {
      transientNotice = {
        tabId: targetTabId,
        origin,
        pillText: "STOPPED",
        pillClass: "idle",
        hintText: "Monitoring stopped and this tab's temporary credential state was cleared.",
        hintClass: ""
      };
    } else {
      transientNotice = {
        tabId: targetTabId,
        origin,
        pillText: "ERROR",
        pillClass: "error",
        hintText: "Could not stop monitoring cleanly.",
        hintClass: "hint-error"
      };
    }
  } catch {
    transientNotice = {
      tabId: targetTabId,
      origin,
      pillText: "ERROR",
      pillClass: "error",
      hintText: "Could not stop monitoring cleanly.",
      hintClass: "hint-error"
    };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("rescanBtn").addEventListener("click", async () => {
  if (inFlightAction || rescanInFlight || !activeTab?.id || !currentState?.monitored) return;
  const targetTabId = activeTab.id;
  rescanInFlight = true;
  actionFeedback = null;
  $("rescanBtn").disabled = true;
  $("rescanBtn").textContent = "Rescanning…";
  try {
    let tabReachable = true;
    await chrome.tabs.sendMessage(targetTabId, { type: "TOKEN_TRACE_RESCAN" }).catch(() => {
      tabReachable = false;
    });
    const res = await chrome.runtime.sendMessage({ type: "TT_RESCAN", tabId: targetTabId });
    if (!res?.ok) {
      actionFeedback = {
        text: "Could not rescan this tab. Confirm monitoring is still active.",
        tone: "error"
      };
    } else if (!tabReachable) {
      actionFeedback = {
        text: "Re-injected the scanner for this tab. Candidate sources will refresh once scanning completes.",
        tone: ""
      };
    } else {
      actionFeedback = {
        text: "Rescan requested for this tab.",
        tone: "ok"
      };
    }
  } catch {
    actionFeedback = {
      text: "Could not contact the scanner or background service.",
      tone: "error"
    };
  } finally {
    rescanInFlight = false;
    await refresh();
  }
});

$("clearBtn").addEventListener("click", () => {
  pendingClearConfirm = true;
  actionFeedback = null;
  if ($("clearConfirm")) $("clearConfirm").hidden = false;
});

$("cancelClearBtn")?.addEventListener("click", () => {
  pendingClearConfirm = false;
  if ($("clearConfirm")) $("clearConfirm").hidden = true;
});

$("confirmClearBtn")?.addEventListener("click", async () => {
  const confirmBtn = $("confirmClearBtn");
  const cancelBtn = $("cancelClearBtn");
  if (confirmBtn) confirmBtn.disabled = true;
  if (cancelBtn) cancelBtn.disabled = true;
  try {
    const result = await chrome.runtime.sendMessage({ type: "TT_CLEAR_ALERTS" });
    if (result?.ok) {
      pendingClearConfirm = false;
      actionFeedback = {
        text: "Cleared stored finding history for all websites. Trusted destinations remain unchanged.",
        tone: "ok"
      };
    } else {
      actionFeedback = {
        text: "Could not clear finding history.",
        tone: "error"
      };
    }
  } catch {
    actionFeedback = {
      text: "Could not reach TokenTrace background service to clear history.",
      tone: "error"
    };
  } finally {
    if (confirmBtn) confirmBtn.disabled = false;
    if (cancelBtn) cancelBtn.disabled = false;
    await refresh();
  }
});

chrome.storage?.onChanged?.addListener(() => { void refresh(); });
chrome.tabs?.onActivated?.addListener(() => {
  pendingClearConfirm = false;
  pendingTrustKey = null;
  actionFeedback = null;
  void refresh();
});
chrome.windows?.onFocusChanged?.addListener(windowId => {
  if (windowId === -1) return;
  pendingClearConfirm = false;
  pendingTrustKey = null;
  actionFeedback = null;
  void refresh();
});
chrome.tabs?.onUpdated?.addListener((tabId, changeInfo) => {
  if ((!activeTab || activeTab.id === tabId) && (changeInfo.url || changeInfo.status)) void refresh();
});
void refresh();
