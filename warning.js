// PhishGuard warning interstitial - explainable High Risk details.

const params = new URLSearchParams(window.location.search);
const blockedUrl = params.get("blocked") || "";
const score = params.get("score") || "-";
let details = null;
try {
  const parsed = JSON.parse(params.get("details") || "null");
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) details = parsed;
} catch (e) {
  details = null;
}

document.getElementById("wn-score").textContent = score;
document.getElementById("wn-url").textContent = blockedUrl;

const detailsBtn = document.getElementById("wn-details-btn");
const detailsPanel = document.getElementById("wn-details-panel");
const detailsReasons = document.getElementById("wn-details-reasons");

function addSection(title, subtitle, rows) {
  const section = document.createElement("div");
  section.className = "wn-detail-section";

  const heading = document.createElement("div");
  heading.className = "wn-detail-section-title";
  heading.textContent = title;
  section.appendChild(heading);

  if (subtitle) {
    const sub = document.createElement("div");
    sub.className = "wn-detail-subtitle";
    sub.textContent = subtitle;
    section.appendChild(sub);
  }

  const list = document.createElement("div");
  list.className = "wn-detail-list";
  for (const item of rows) {
    const row = document.createElement("div");
    row.className = "wn-detail-item";
    const label = document.createElement("span");
    label.className = "wn-detail-label";
    label.textContent = item.label;
    const value = document.createElement("span");
    value.className = "wn-detail-value";
    value.textContent = item.value;
    row.append(label, value);
    list.appendChild(row);
  }
  section.appendChild(list);
  detailsReasons.appendChild(section);
}

function addExplanation(text) {
  const box = document.createElement("div");
  box.className = "wn-detail-explanation";
  box.textContent = text;
  detailsReasons.appendChild(box);
}

function renderExplainableDetails(data) {
  detailsReasons.replaceChildren();

  if (!data || typeof data !== "object") {
    addExplanation("PhishGuard detected multiple independent security signals that satisfied its High Risk decision rules. Detailed evidence was not available for this navigation.");
    return;
  }

  const mlScore = Number.isFinite(data.mlScore) ? Math.round(data.mlScore) : null;
  const mlRows = [];
  if (mlScore != null) mlRows.push({ label: "Phishing Probability", value: `${mlScore}%` });
  mlRows.push({ label: "Evaluation", value: mlScore != null && mlScore >= 60 ? "High phishing likelihood" : "Elevated phishing likelihood" });
  addSection(
    "1. ML Model — Gradient Boosting",
    "The model evaluates multiple extracted URL features together; it does not rely on one single word or rule.",
    mlRows
  );
  addExplanation(
    mlScore != null
      ? `What this means: The trained Gradient Boosting model found a combination of characteristics in this URL that resembles patterns commonly associated with phishing URLs. A ${mlScore}% prediction is one part of the decision, not the only reason the page was blocked.`
      : "What this means: The Gradient Boosting model contributed to the analysis, but its probability was not available to display separately."
  );

  const categories = Array.isArray(data.categories) ? data.categories : [];
  if (categories.length) {
    addSection(
      "2. Other Security Signals",
      "These are the concrete signals that PhishGuard observed in addition to the ML prediction.",
      categories.slice(0, 8).map((item) => ({ label: item.label, value: item.value }))
    );
  }

  const reasons = Array.isArray(data.corroborationReasons) ? data.corroborationReasons : [];
  if (reasons.length) {
    addSection(
      "3. Why PhishGuard reached HIGH RISK",
      "The final decision requires corroborating evidence; ML alone is not sufficient to trigger the blocked page.",
      reasons.map((reason) => ({ label: "Corroborating evidence", value: reason }))
    );
  }

  const evidenceText = Array.isArray(data.evidence) ? data.evidence : [];
  if (evidenceText.length) {
    addSection(
      "4. Detected Evidence",
      "These are the actual analysis messages generated for this URL/page.",
      evidenceText.slice(0, 10).map((text) => ({ label: "Signal", value: text }))
    );
  }

  addExplanation(
    "Important: The ML percentage should not be interpreted as a guarantee that the site is malicious. PhishGuard combines the ML result with independent URL, webpage, domain, DNS, and redirect evidence before applying its High Risk rules."
  );
}

renderExplainableDetails(details);

detailsBtn.addEventListener("click", () => {
  const opening = detailsPanel.hidden;
  detailsPanel.hidden = !opening;
  detailsBtn.textContent = opening ? "Hide Details" : "In Details";
});

document.getElementById("wn-back-btn").addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    chrome.tabs.getCurrent((tab) => {
      if (tab) chrome.tabs.update(tab.id, { url: "chrome://newtab" });
    });
  }
});

document.getElementById("wn-proceed-btn").addEventListener("click", () => {
  chrome.tabs.getCurrent((tab) => {
    if (!tab || !blockedUrl) return;
    chrome.runtime.sendMessage(
      { type: "PHISHGUARD_PROCEED_ANYWAY", tabId: tab.id, url: blockedUrl },
      () => {
        /* background.js performs the navigation */
      }
    );
  });
});

// "View Full Security Analysis": opens the standalone details.html page in a NEW
// browser tab so the blocked site's analysis can be inspected without visiting
// it. This tab stays on the warning page; nothing here navigates to blockedUrl,
// sends PROCEED_ANYWAY, or touches the blocking mechanism. The analysis itself is
// fetched by details.js from background.js (a snapshot saved at the moment of
// blocking) - only the tab id and a short URL fingerprint travel in the URL.
async function blockedUrlFingerprint(url) {
  try {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(url)));
    return Array.from(new Uint8Array(buf)).slice(0, 8).map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch (e) {
    return null;
  }
}

document.getElementById("wn-analysis-btn").addEventListener("click", () => {
  chrome.tabs.getCurrent(async (tab) => {
    if (!tab) return;
    let query = `tabId=${encodeURIComponent(tab.id)}`;
    const fp = await blockedUrlFingerprint(blockedUrl);
    if (fp) query += `&k=${fp}`;
    try {
      await chrome.tabs.create({
        url: chrome.runtime.getURL(`details.html?${query}`),
        index: typeof tab.index === "number" ? tab.index + 1 : undefined,
        openerTabId: tab.id,
        active: true,
      });
    } catch (e) {
      try { await chrome.tabs.create({ url: chrome.runtime.getURL(`details.html?${query}`) }); } catch (e2) { /* ignore */ }
    }
  });
});
