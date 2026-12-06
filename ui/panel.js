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
} from "./panel-helpers.js";

const $ = id => document.getElementById(id);
const HOST_ORIGINS = ["http://*/*", "https://*/*"];
const COMPANION_ORIGIN = "http://127.0.0.1/*";

let activeTab = null;
let currentState = null;
let inFlightAction = false;
let rescanInFlight = false;
let refreshSeq = 0;
let transientNotice = null;
let actionFeedback = null;
let pendingTrustKey = null;
let pendingClearConfirm = false;
let pendingDevOptIn = false;
let pendingDevDisableConfirm = false;
let pendingPairPrompt = false;
let latestSensorState = null;
let latestTimelineState = null;
let latestAiStatus = null;
let pendingAiPreview = null;
let latestAiAnalysis = null;
let latestDevState = {
  developerMode: { enabled: false, optedInAt: null },
  companion: { connected: false, status: "disconnected", expiresAt: null },
  outbox: { available: true, queuedCount: 0, overflowCount: 0, expiredCount: 0, isFull: false, maxQueuedEvents: 500 }
};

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

function renderDeveloperSection(developerMode, outbox, companion = null) {
  const resolvedCompanion = companion && typeof companion === "object"
    ? companion
    : latestDevState.companion;
  const summary = formatDeveloperOutboxSummary(developerMode, outbox, resolvedCompanion);
  latestDevState = {
    developerMode: developerMode && typeof developerMode === "object" ? developerMode : { enabled: false, optedInAt: null },
    companion: resolvedCompanion || { connected: false, status: "disconnected", expiresAt: null },
    outbox: outbox && typeof outbox === "object" ? outbox : { available: true, queuedCount: 0, overflowCount: 0, expiredCount: 0, isFull: false }
  };

  const pill = $("devStatusPill");
  if (pill) {
    pill.textContent = summary.pillText;
    pill.className = `pill ${summary.pillClass}`.trim();
  }
  if ($("devStatusText")) $("devStatusText").textContent = summary.statusText;
  if ($("devDetailText")) $("devDetailText").textContent = summary.detailText;
  if ($("devStatsLine")) {
    $("devStatsLine").textContent = `Queued: ${summary.queuedCount} · Expired: ${summary.expiredCount} · Overflow: ${summary.overflowCount}`;
  }

  const overflowBanner = $("devOverflowBanner");
  if (overflowBanner) {
    if (summary.overflowWarning) {
      overflowBanner.hidden = false;
      overflowBanner.textContent = summary.overflowWarning;
      overflowBanner.className = summary.pillClass === "error" ? "feedback-banner error" : "feedback-banner warn";
    } else {
      overflowBanner.hidden = true;
      overflowBanner.textContent = "";
    }
  }

  const toggleBtn = $("devToggleBtn");
  if (toggleBtn) {
    toggleBtn.disabled = inFlightAction;
    toggleBtn.textContent = summary.enabled ? "Disable Developer Mode" : "Enable Developer Mode";
  }

  const clearOutboxBtn = $("devClearOutboxBtn");
  if (clearOutboxBtn) {
    clearOutboxBtn.hidden = summary.queuedCount === 0;
    clearOutboxBtn.disabled = inFlightAction || summary.queuedCount === 0;
  }

  const companionBlock = $("companionBlock");
  if (companionBlock) companionBlock.hidden = !summary.enabled;
  if ($("companionStatusText")) $("companionStatusText").textContent = summary.companionText;
  const isConnected = summary.companionStatus === "connected";
  if ($("pairCompanionBtn")) {
    $("pairCompanionBtn").hidden = isConnected;
    $("pairCompanionBtn").disabled = inFlightAction || !summary.enabled;
  }
  if ($("disconnectCompanionBtn")) {
    $("disconnectCompanionBtn").hidden = !isConnected;
    $("disconnectCompanionBtn").disabled = inFlightAction;
  }
  if ($("flushOutboxBtn")) {
    $("flushOutboxBtn").hidden = !isConnected || summary.queuedCount === 0;
    $("flushOutboxBtn").disabled = inFlightAction;
  }

  const sensorBlock = $("sensorBlock");
  if (sensorBlock) {
    sensorBlock.hidden = !summary.enabled || !isConnected;
  }
  const timelineBlock = $("timelineBlock");
  if (timelineBlock) {
    timelineBlock.hidden = !summary.enabled || !isConnected;
  }
  if (summary.enabled && isConnected) {
    renderSensorSection(latestSensorState);
    renderTimelineSection(latestTimelineState);
  } else {
    pendingAiPreview = null;
    latestAiAnalysis = null;
  }

  if (summary.enabled) pendingDevDisableConfirm = false;
  if (!summary.enabled || isConnected) pendingPairPrompt = false;
  if (!summary.enabled) pendingDevOptIn = false;
  if ($("devOptInConfirm")) $("devOptInConfirm").hidden = !pendingDevOptIn || summary.enabled;
  if ($("devDisableConfirm")) $("devDisableConfirm").hidden = !pendingDevDisableConfirm || summary.queuedCount === 0;
  if ($("pairPromptBox")) $("pairPromptBox").hidden = !pendingPairPrompt || !summary.enabled || isConnected;
  if ($("devDisableCopy") && summary.queuedCount > 0) {
    $("devDisableCopy").textContent = `Developer integration is disabled and new findings will not be queued. Delete ${summary.queuedCount} queued sanitized event(s) from IndexedDB, or keep them stored locally? Existing v0.1 finding history stays intact.`;
  }
}

async function fetchDeveloperFallbackState() {
  try {
    const devRes = await chrome.runtime.sendMessage({ type: "TT_GET_DEVELOPER_STATE" });
    if (devRes?.ok && devRes.developerMode) {
      return {
        developerMode: devRes.developerMode,
        companion: devRes.companion || latestDevState.companion,
        outbox: devRes.outbox || latestDevState.outbox
      };
    }
  } catch {}
  return latestDevState;
}

function renderSensorSection(sensor) {
  latestSensorState = sensor && typeof sensor === "object" ? sensor : null;
  const stateEl = $("sensorStateText");
  const metaEl = $("sensorMetaText");
  const startBtn = $("sensorStartBtn");
  const stopBtn = $("sensorStopBtn");
  if (!stateEl || !metaEl) return;

  if (!latestSensorState) {
    stateEl.textContent = "Sensor status not loaded";
    metaEl.textContent = "Click Refresh sensor to query Docker Desktop and Zeek status.";
    if (startBtn) startBtn.disabled = inFlightAction;
    if (stopBtn) stopBtn.hidden = true;
    return;
  }

  const stateLabels = {
    stopped: "Sensor stopped",
    starting: "Sensor starting",
    running: "Sensor running (eth0)",
    degraded: "Sensor degraded",
    stopped_with_observations: "Sensor stopped (observations retained)",
    unavailable: "Docker/Zeek unavailable"
  };
  const sState = String(latestSensorState.sensor_state || "stopped");
  stateEl.textContent = stateLabels[sState] || sState;

  const dockerTxt = latestSensorState.docker_ready ? `Docker ${latestSensorState.docker_version || "ready"}` : "Docker unavailable";
  const zeekTxt = latestSensorState.zeek_ready ? `Zeek ${latestSensorState.zeek_version || "ready"}` : "Zeek unavailable";
  const totalObs = Number(latestSensorState.total_observations) || 0;
  const skipped = Number(latestSensorState.latest_run?.skipped_count) || 0;
  const parsedAt = latestSensorState.latest_run?.last_parsed_at ? formatTimestamp(latestSensorState.latest_run.last_parsed_at) : "Never";
  metaEl.textContent = `${dockerTxt} · ${zeekTxt} · Scope: ${latestSensorState.capture_scope || "docker_visible_traffic"} · Obs: ${totalObs} · Skipped: ${skipped} · Last parse: ${parsedAt}`;

  const isRunning = sState === "running" || sState === "starting";
  if (startBtn) {
    startBtn.hidden = isRunning;
    startBtn.disabled = inFlightAction || !latestSensorState.docker_ready || !latestSensorState.zeek_ready;
  }
  if (stopBtn) {
    stopBtn.hidden = !isRunning;
    stopBtn.disabled = inFlightAction;
  }
}

async function refreshSensorStatus() {
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_GET_NETWORK_SENSOR_STATUS" });
    if (res?.ok && res.sensor) {
      renderSensorSection(res.sensor);
    }
  } catch {}
}

function renderTimelineSection(timeline) {
  latestTimelineState = timeline && typeof timeline === "object" ? timeline : null;
  const summaryEl = $("timelineSummaryText");
  const listEl = $("timelineList");
  const runBtn = $("correlateRunBtn");
  const refreshBtn = $("timelineRefreshBtn");
  const labSessionBtn = $("labSessionBtn");
  const labDockerBtn = $("labDockerReplayBtn");
  const labSessionText = $("labSessionText");
  const labEvidenceText = $("labEvidenceText");
  if (!summaryEl || !listEl) return;

  if (runBtn) runBtn.disabled = inFlightAction;
  if (refreshBtn) refreshBtn.disabled = inFlightAction;
  if (labSessionBtn) labSessionBtn.disabled = inFlightAction;
  if (labDockerBtn) labDockerBtn.disabled = inFlightAction;

  const labInv = latestTimelineState?.lab_investigation;
  if (labSessionText) {
    labSessionText.textContent = labInv?.lab_session?.lab_session_id || "Not started";
  }
  if (labEvidenceText) {
    if (labInv?.evidence_availability) {
      const ev = labInv.evidence_availability;
      const sensor = labInv.sensor_status?.sensor_state || "stopped";
      const scopes = Array.isArray(ev.capture_scopes_present) && ev.capture_scopes_present.length > 0
        ? ev.capture_scopes_present.join(", ")
        : (labInv.sensor_status?.capture_scope || "none");
      const corr = Number(ev.correlation_counts_by_outcome?.correlated) || 0;
      labEvidenceText.textContent = `Browser: ${Number(ev.browser_observations_count) || 0} · Zeek: ${Number(ev.network_observations_count) || 0} · Sensor: ${sensor} · Scopes: ${scopes} · Correlated: ${corr}`;
    } else {
      labEvidenceText.textContent = "Load timeline to inspect independent Track A browser and Track B Zeek evidence.";
    }
  }

  while (listEl.firstChild) listEl.removeChild(listEl.firstChild);

  if (!latestTimelineState) {
    summaryEl.textContent = "Not loaded";
    const emptyNote = document.createElement("p");
    emptyNote.className = "dev-subcopy";
    emptyNote.textContent = "Run correlation or click Load timeline to inspect browser and Zeek evidence.";
    listEl.append(emptyNote);
    return;
  }

  const items = Array.isArray(latestTimelineState.items) ? latestTimelineState.items : [];
  const total = Number(latestTimelineState.total) || items.length;
  summaryEl.textContent = `${total} item${total === 1 ? "" : "s"}`;

  if (items.length === 0) {
    const emptyNote = document.createElement("p");
    emptyNote.className = "dev-subcopy";
    emptyNote.textContent = "No matching timeline entries found.";
    listEl.append(emptyNote);
    return;
  }

  for (const item of items.slice(0, 20)) {
    const card = document.createElement("div");
    card.className = "timeline-item";

    const head = document.createElement("div");
    head.className = "timeline-item-head";

    const title = document.createElement("span");
    const badge = document.createElement("span");
    badge.className = "timeline-outcome";

    if (item.entry_type === "browser_exposure") {
      title.textContent = `${item.request_method || "REQ"} ${item.destination_origin || ""}`.trim();
      const outcome = item.correlation?.outcome || "not_evaluated";
      const evidenceStatus = item.correlation?.evidence_status || "not_applicable";
      const isExpired = evidenceStatus === "source_expired";
      const labelText = isExpired
        ? "evidence expired"
        : outcome === "outside_capture_scope"
          ? "outside Docker scope"
          : outcome.replaceAll("_", " ");
      badge.textContent = labelText;
      badge.className = `timeline-outcome ${isExpired ? "source_expired" : outcome}`;
      head.append(title, badge);

      const meta = document.createElement("div");
      meta.className = "timeline-meta";
      const scope = item.correlation?.capture_scope || "unknown_capture_scope";
      const runIds = Array.isArray(item.correlation?.candidate_run_ids) ? item.correlation.candidate_run_ids : [];
      const uids = Array.isArray(item.correlation?.candidate_zeek_uids) ? item.correlation.candidate_zeek_uids : [];
      const signals = Array.isArray(item.correlation?.matched_signals) && item.correlation.matched_signals.length > 0
        ? ` · Signals: ${item.correlation.matched_signals.join(", ")}`
        : "";
      const provenanceText = runIds.length > 0 || uids.length > 0
        ? ` · Runs: ${runIds.join(", ") || "none"} · Candidates (${Number(item.correlation?.candidate_count) || 0}): ${uids.join(", ") || "none"}`
        : "";
      const truncatedNote = item.correlation?.candidates_truncated ? " (truncated to limit)" : "";
      meta.textContent = `${formatTimestamp(item.occurred_at)} · Source: ${item.source_origin || ""} · Scope: ${scope}${signals}${provenanceText}${truncatedNote}`;

      card.append(head, meta);
      if (item.correlation?.explanation) {
        const exp = document.createElement("div");
        exp.className = "timeline-meta";
        exp.textContent = item.correlation.explanation;
        card.append(exp);
      }
    } else {
      title.textContent = `${item.network_event_type || "network"} ${item.hostname || item.destination_ip || ""}`.trim();
      badge.textContent = item.correlation_status || "unlinked";
      head.append(title, badge);

      const meta = document.createElement("div");
      meta.className = "timeline-meta";
      meta.textContent = `${formatTimestamp(item.occurred_at)} · UID: ${item.zeek_uid || "none"} · Port: ${item.destination_port ?? "n/a"} · Scope: ${item.capture_scope || "unknown"}`;
      card.append(head, meta);
    }

    listEl.append(card);
  }
  renderAiSection();
}

function renderAiSection() {
  const statusEl = $("aiStatusText");
  const selectEl = $("aiIncidentSelect");
  const previewBtn = $("aiPreviewBtn");
  const consentBox = $("aiConsentBox");
  const previewTextEl = $("aiPreviewText");
  const confirmBtn = $("aiConfirmAnalyzeBtn");
  const resultBox = $("aiResultBox");
  if (!statusEl || !selectEl || !previewBtn) return;

  const aiStat = pendingAiPreview?.gemini_status || latestAiStatus;
  if (!aiStat) {
    statusEl.textContent = "Preview local / optional";
  } else if (aiStat.ready) {
    statusEl.textContent = `Ready (${aiStat.model_name || "gemini"})`;
  } else if (aiStat.disabled_reason === "gemini_disabled") {
    statusEl.textContent = "Disabled (opt-in off)";
  } else if (aiStat.disabled_reason === "gemini_unconfigured") {
    statusEl.textContent = "Unconfigured (no API key)";
  } else {
    statusEl.textContent = "Unavailable";
  }

  const browserItems = (Array.isArray(latestTimelineState?.items) ? latestTimelineState.items : []).filter(
    item => item?.entry_type === "browser_exposure" && typeof item?.event_id === "string"
  );
  const previousValue = selectEl.value;
  while (selectEl.firstChild) selectEl.removeChild(selectEl.firstChild);
  if (browserItems.length === 0) {
    const emptyOpt = document.createElement("option");
    emptyOpt.value = "";
    emptyOpt.textContent = "Load timeline with browser exposures first";
    selectEl.append(emptyOpt);
  } else {
    for (const item of browserItems.slice(0, 20)) {
      const opt = document.createElement("option");
      opt.value = item.event_id;
      const outcomeLabel = item.correlation?.outcome || "not_evaluated";
      opt.textContent = `${item.request_method || "REQ"} ${item.destination_origin || ""} (${outcomeLabel})`;
      selectEl.append(opt);
    }
    if (previousValue && browserItems.some(item => item.event_id === previousValue)) {
      selectEl.value = previousValue;
    }
  }

  previewBtn.disabled = inFlightAction || !selectEl.value;

  if (consentBox && previewTextEl && confirmBtn) {
    if (pendingAiPreview && pendingAiPreview.browser_event_id === selectEl.value) {
      consentBox.hidden = false;
      const evIds = Array.isArray(pendingAiPreview.allowed_evidence_ids)
        ? pendingAiPreview.allowed_evidence_ids
        : [];
      const netSamples = Number(pendingAiPreview.data_boundary_disclosure?.network_sample_count) || 0;
      const ready = Boolean(pendingAiPreview.gemini_status?.ready);
      previewTextEl.textContent = `Sanitized preview ready (outcome: ${pendingAiPreview.deterministic_outcome}, scope: ${pendingAiPreview.capture_scope}, evidence IDs: ${evIds.length}, network samples: ${netSamples}, digest: ${String(pendingAiPreview.preview_digest || "").slice(0, 12)}). Zero raw secrets, cookies, bodies, or HMAC fingerprints included.${ready ? "" : " Gemini API is disabled or unconfigured; remote send is blocked."}`;
      confirmBtn.disabled = inFlightAction || !ready;
    } else {
      consentBox.hidden = true;
      previewTextEl.textContent = "";
    }
  }

  if (resultBox) {
    while (resultBox.firstChild) resultBox.removeChild(resultBox.firstChild);
    if (latestAiAnalysis && latestAiAnalysis.browser_event_id === selectEl.value) {
      resultBox.hidden = false;
      const header = document.createElement("div");
      header.className = "companion-row";
      const label = document.createElement("strong");
      label.textContent = `Assessment: ${String(latestAiAnalysis.interpretation?.evidence_assessment || "unknown").replaceAll("_", " ")}`;
      const model = document.createElement("span");
      model.className = "companion-label";
      model.textContent = latestAiAnalysis.model_name || "gemini";
      header.append(label, model);

      const summaryP = document.createElement("div");
      summaryP.className = "timeline-meta";
      summaryP.textContent = latestAiAnalysis.interpretation?.summary || "";

      const citedIds = Array.isArray(latestAiAnalysis.interpretation?.cited_evidence_ids)
        ? latestAiAnalysis.interpretation.cited_evidence_ids
        : [];
      const citedP = document.createElement("div");
      citedP.className = "timeline-meta";
      citedP.textContent = `Verified evidence IDs: ${citedIds.join(", ") || "none"}`;

      resultBox.append(header, summaryP, citedP);

      const notes = Array.isArray(latestAiAnalysis.interpretation?.uncertainty_notes)
        ? latestAiAnalysis.interpretation.uncertainty_notes
        : [];
      if (notes.length > 0) {
        const notesP = document.createElement("div");
        notesP.className = "timeline-meta";
        notesP.textContent = `Uncertainty: ${notes.join(" | ")}`;
        resultBox.append(notesP);
      }

      const steps = Array.isArray(latestAiAnalysis.interpretation?.recommended_next_steps)
        ? latestAiAnalysis.interpretation.recommended_next_steps
        : [];
      if (steps.length > 0) {
        const stepsP = document.createElement("div");
        stepsP.className = "timeline-meta";
        stepsP.textContent = `Next steps: ${steps.join(" | ")}`;
        resultBox.append(stepsP);
      }
    } else {
      resultBox.hidden = true;
    }
  }
}

async function refreshTimeline() {
  const outcome = $("timelineOutcomeFilter")?.value || "";
  try {
    const [res, aiRes] = await Promise.all([
      chrome.runtime.sendMessage({
        type: "TT_GET_TIMELINE",
        limit: 25,
        outcome: outcome || null
      }),
      chrome.runtime.sendMessage({ type: "TT_GET_AI_STATUS" }).catch(() => null)
    ]);
    if (aiRes?.ok && aiRes.aiStatus) {
      latestAiStatus = aiRes.aiStatus;
    }
    if (res?.ok && res.timeline) {
      renderTimelineSection(res.timeline);
    } else if (res?.error) {
      actionFeedback = { text: res.error, tone: "error" };
      await refresh();
    }
  } catch {}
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
    const devState = await fetchDeveloperFallbackState();
    if (seq !== refreshSeq) return;
    renderDeveloperSection(devState.developerMode, devState.outbox, devState.companion);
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
    const devState = await fetchDeveloperFallbackState();
    if (seq !== refreshSeq) return;
    renderDeveloperSection(devState.developerMode, devState.outbox, devState.companion);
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
  renderDeveloperSection(
    state.developerMode || latestDevState.developerMode,
    state.outbox || latestDevState.outbox,
    state.companion || latestDevState.companion
  );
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

$("correlateRunBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_RUN_CORRELATION", timeWindowSeconds: 10 });
    if (res?.ok) {
      if (res.timeline) latestTimelineState = res.timeline;
      const evaluated = Number(res.result?.evaluated_count) || 0;
      actionFeedback = { text: `Evaluated deterministic correlation for ${evaluated} browser event(s).`, tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not run correlation.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("timelineRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshTimeline();
});

$("timelineOutcomeFilter")?.addEventListener("change", async () => {
  if (inFlightAction) return;
  await refreshTimeline();
});

$("labSessionBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_LAB_SESSION" });
    if (res?.ok) {
      if (res.timeline) latestTimelineState = res.timeline;
      actionFeedback = { text: "Started new sanitized lab session.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start lab session.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("labDockerReplayBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_RUN_DOCKER_REPLAY" });
    if (res?.ok) {
      if (res.timeline) latestTimelineState = res.timeline;
      const obs = Number(res.lab?.lab_session?.track_b_observations) || 0;
      actionFeedback = { text: `Completed Track B Docker/Zeek replay (${obs} independent Zeek observations).`, tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Docker replay failed cleanly.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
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

$("sensorRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshSensorStatus();
});

$("sensorStartBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Started TokenTrace Zeek sensor on Docker eth0.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorStopBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_STOP_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Stopped TokenTrace Zeek sensor and ingested final logs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not stop Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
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

$("devToggleBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  actionFeedback = null;
  if (!latestDevState.developerMode?.enabled) {
    pendingDevOptIn = true;
    pendingDevDisableConfirm = false;
    if ($("devOptInConfirm")) $("devOptInConfirm").hidden = false;
    if ($("devDisableConfirm")) $("devDisableConfirm").hidden = true;
    return;
  }

  inFlightAction = true;
  try {
    const result = await chrome.runtime.sendMessage({
      type: "TT_SET_DEVELOPER_MODE",
      enabled: false,
      clearQueued: false
    });
    if (result?.ok) {
      const queuedCount = Number(result.outbox?.queuedCount) || 0;
      pendingDevDisableConfirm = queuedCount > 0;
      actionFeedback = {
        text: queuedCount > 0
          ? "Developer integration disabled. Choose whether to delete or keep queued sanitized events."
          : "Developer integration disabled. Existing v0.1 finding history remains intact.",
        tone: "ok"
      };
    } else {
      actionFeedback = { text: result?.error || "Could not disable Developer Mode.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshSensorStatus();
});

$("sensorStartBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Started TokenTrace Zeek sensor on Docker eth0.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorStopBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_STOP_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Stopped TokenTrace Zeek sensor and ingested final logs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not stop Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("cancelDevEnableBtn")?.addEventListener("click", () => {
  pendingDevOptIn = false;
  if ($("devOptInConfirm")) $("devOptInConfirm").hidden = true;
});

$("confirmDevEnableBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  try {
    const result = await chrome.runtime.sendMessage({
      type: "TT_SET_DEVELOPER_MODE",
      enabled: true
    });
    if (result?.ok) {
      pendingDevOptIn = false;
      pendingDevDisableConfirm = false;
      actionFeedback = {
        text: "Developer Mode enabled locally. Pair the local companion to upload queued sanitized events.",
        tone: "ok"
      };
    } else {
      actionFeedback = { text: result?.error || "Could not enable Developer Mode.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshSensorStatus();
});

$("sensorStartBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Started TokenTrace Zeek sensor on Docker eth0.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorStopBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_STOP_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Stopped TokenTrace Zeek sensor and ingested final logs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not stop Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("pairCompanionBtn")?.addEventListener("click", async () => {
  if (inFlightAction || !latestDevState.developerMode?.enabled) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const granted = await chrome.permissions.request({ origins: [COMPANION_ORIGIN] });
    if (!granted) {
      pendingPairPrompt = false;
      actionFeedback = {
        text: "Local loopback permission (127.0.0.1) is required before pairing the companion.",
        tone: "warn"
      };
      return;
    }
    pendingPairPrompt = true;
    if ($("pairPromptBox")) $("pairPromptBox").hidden = false;
    if ($("pairingCodeInput")) $("pairingCodeInput").value = "";
  } catch {
    actionFeedback = { text: "Could not request local companion permission.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshSensorStatus();
});

$("sensorStartBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Started TokenTrace Zeek sensor on Docker eth0.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorStopBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_STOP_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Stopped TokenTrace Zeek sensor and ingested final logs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not stop Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("cancelPairBtn")?.addEventListener("click", () => {
  pendingPairPrompt = false;
  if ($("pairingCodeInput")) $("pairingCodeInput").value = "";
  if ($("pairPromptBox")) $("pairPromptBox").hidden = true;
});

$("submitPairBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  const input = $("pairingCodeInput");
  const code = typeof input?.value === "string" ? input.value.trim() : "";
  if (!code) {
    actionFeedback = { text: "Enter the one-time pairing code displayed by the companion.", tone: "warn" };
    setBannerFeedback(actionFeedback.text, actionFeedback.tone);
    return;
  }
  inFlightAction = true;
  try {
    const result = await chrome.runtime.sendMessage({
      type: "TT_PAIR_COMPANION",
      pairingCode: code
    });
    if (input) input.value = "";
    if (result?.ok) {
      pendingPairPrompt = false;
      actionFeedback = {
        text: "Connected to local TokenTrace companion.",
        tone: "ok"
      };
    } else {
      actionFeedback = { text: result?.error || "Could not pair local companion.", tone: "error" };
    }
  } catch {
    if (input) input.value = "";
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshSensorStatus();
});

$("sensorStartBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Started TokenTrace Zeek sensor on Docker eth0.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorStopBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_STOP_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Stopped TokenTrace Zeek sensor and ingested final logs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not stop Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("disconnectCompanionBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  try {
    const result = await chrome.runtime.sendMessage({ type: "TT_DISCONNECT_COMPANION" });
    if (result?.ok) {
      actionFeedback = {
        text: "Disconnected from local companion. Queued sanitized events remain preserved locally.",
        tone: "ok"
      };
    } else {
      actionFeedback = { text: result?.error || "Could not disconnect companion.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshSensorStatus();
});

$("sensorStartBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Started TokenTrace Zeek sensor on Docker eth0.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorStopBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_STOP_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Stopped TokenTrace Zeek sensor and ingested final logs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not stop Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("flushOutboxBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  try {
    const result = await chrome.runtime.sendMessage({ type: "TT_FLUSH_OUTBOX" });
    if (result?.ok) {
      actionFeedback = {
        text: `Synced ${Number(result.flush?.acceptedCount) || 0} queued event(s) to companion.`,
        tone: "ok"
      };
    } else {
      actionFeedback = { text: "Companion unreachable or sync deferred; queued events remain preserved locally.", tone: "warn" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshSensorStatus();
});

$("sensorStartBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Started TokenTrace Zeek sensor on Docker eth0.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorStopBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_STOP_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Stopped TokenTrace Zeek sensor and ingested final logs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not stop Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("devClearOutboxBtn")?.addEventListener("click", () => {
  if (inFlightAction) return;
  pendingDevDisableConfirm = true;
  if ($("devDisableConfirm")) $("devDisableConfirm").hidden = false;
});

$("keepDevQueueBtn")?.addEventListener("click", () => {
  pendingDevDisableConfirm = false;
  if ($("devDisableConfirm")) $("devDisableConfirm").hidden = true;
  actionFeedback = {
    text: "Kept queued sanitized events locally while Developer integration remains disabled.",
    tone: ""
  };
  setBannerFeedback(actionFeedback.text, actionFeedback.tone);
});

$("confirmDevClearBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  try {
    const result = await chrome.runtime.sendMessage({ type: "TT_CLEAR_OUTBOX" });
    if (result?.ok) {
      pendingDevDisableConfirm = false;
      actionFeedback = {
        text: "Deleted queued sanitized outbox events. Existing v0.1 finding history remains intact.",
        tone: "ok"
      };
    } else {
      actionFeedback = { text: result?.error || "Could not delete queued events.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorRefreshBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  await refreshSensorStatus();
});

$("sensorStartBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_START_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Started TokenTrace Zeek sensor on Docker eth0.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not start Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("sensorStopBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: "TT_STOP_NETWORK_SENSOR" });
    if (res?.ok) {
      latestSensorState = res.sensor || latestSensorState;
      actionFeedback = { text: "Stopped TokenTrace Zeek sensor and ingested final logs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not stop Zeek sensor.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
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

$("aiIncidentSelect")?.addEventListener("change", () => {
  pendingAiPreview = null;
  renderAiSection();
});

$("aiPreviewBtn")?.addEventListener("click", async () => {
  if (inFlightAction) return;
  const eventId = $("aiIncidentSelect")?.value || "";
  if (!eventId) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({
      type: "TT_PREVIEW_AI_ANALYSIS",
      browserEventId: eventId
    });
    if (res?.ok && res.preview) {
      pendingAiPreview = res.preview;
      latestAiStatus = res.preview.gemini_status || latestAiStatus;
      actionFeedback = { text: "Generated sanitized preview locally. Review before approving.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Could not build sanitized preview.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

$("aiCancelAnalyzeBtn")?.addEventListener("click", () => {
  pendingAiPreview = null;
  actionFeedback = { text: "Cancelled Gemini request; no data left your device.", tone: "" };
  renderAiSection();
  setBannerFeedback(actionFeedback.text, actionFeedback.tone);
});

$("aiConfirmAnalyzeBtn")?.addEventListener("click", async () => {
  if (inFlightAction || !pendingAiPreview) return;
  inFlightAction = true;
  actionFeedback = null;
  try {
    const res = await chrome.runtime.sendMessage({
      type: "TT_RUN_AI_ANALYSIS",
      browserEventId: pendingAiPreview.browser_event_id,
      previewDigest: pendingAiPreview.preview_digest,
      consentGranted: true
    });
    if (res?.ok && res.analysis) {
      latestAiAnalysis = res.analysis;
      pendingAiPreview = null;
      actionFeedback = { text: "Gemini analysis validated and linked to verified evidence IDs.", tone: "ok" };
    } else {
      actionFeedback = { text: res?.error || "Gemini analysis failed; deterministic evidence remains intact.", tone: "error" };
    }
  } catch {
    actionFeedback = { text: "Could not reach TokenTrace background service.", tone: "error" };
  } finally {
    inFlightAction = false;
    await refresh();
  }
});

void refresh();
