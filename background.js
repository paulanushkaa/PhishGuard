// PhishGuard v5.0 - background service worker.
//
// Owns the full detection pipeline per tab: URL feature extraction + ML,
// DOM evidence merged in from content.js, optional domain/DNS lookups, and
// risk fusion via riskEngine.js. The popup only ever *reads* this state -
// it never runs detection itself, so closing the popup never interrupts
// protection.
//
// NAVIGATION SAFETY (spec section 21-22): every analysis record carries a
// monotonically increasing `generation` counter per tab, in addition to the
// exact normalized URL. Any asynchronous result (domain/DNS
// lookups, or a DOM-analysis message from content.js) is checked against
// BOTH the current URL AND the current generation before being applied -
// this is stronger than a URL-string check alone, since it also handles a
// tab re-navigating to the exact same URL twice in quick succession (the
// second navigation's evidence must never be overwritten by a late-arriving
// result from the first). A stale result is silently dropped, never applied.
//
// REDIRECT SAFETY: the fast local path (URL + ML only) is, by construction,
// incapable of producing a HIGH_RISK verdict on its own - see
// js/riskEngine.js's fixed weight caps (ml + urlHeuristics max = 50 points,
// below the 60-point HIGH_RISK floor). This means the warning interstitial
// can never fire during the "incomplete initial analysis" phase before DOM
// evidence has arrived; it can only fire once genuinely corroborating
// evidence (DOM, domain age, etc.) is present and the risk
// engine's explicit corroboration policy is satisfied.

import { predictUrl } from "./js/mlModel.js";
import { urlFacts, extractFeatures } from "./js/featureExtractor.js";
import { ensurePslLoaded, registrableDomainSync } from "./js/psl.js";
import { computeRisk } from "./js/riskEngine.js";
import { getDomainIntelligence, getDnsRecords } from "./js/domainService.js";
import { resetChain, recordRedirect, recordCommitted, clearChain, summarizeChain } from "./js/redirectTracker.js";

// Warm the PSL cache at service-worker startup so the very first navigation
// doesn't pay the fetch cost inline.
ensurePslLoaded().catch(() => {
  /* if this fails, featureExtractor/psl calls will surface it per-request */
});

const tabAnalysis = new Map(); // tabId -> analysis record
const tabGeneration = new Map(); // tabId -> current generation number
const allowedOnce = new Set(); // "tabId|url" pairs the user chose to proceed past

// ---------------------------------------------------------------------------
// BLOCKED-PAGE ANALYSIS SNAPSHOTS (for the "View Full Security Analysis"
// button on warning.html). When a HIGH_RISK page is replaced by warning.html,
// the tab's live analysis record is cleared (the warning page is not an
// analyzable URL). Just BEFORE that redirect, maybeRedirectToWarning() saves a
// minimal, tab-specific copy of the record here so details.html can still
// explain the block without the user visiting the dangerous site.
//
// Two layers, because MV3 service workers can be suspended:
//  - blockedSnapshots (Map): fast, in-memory, authoritative while the worker lives.
//  - chrome.storage.session: survives worker suspension; memory-only (never
//    written to disk), cleared when the browser closes, and by default only
//    readable from trusted extension contexts - not from content scripts or
//    web pages.
// A snapshot is served ONLY while that exact tab is still showing
// warning.html for that exact blocked URL (see getValidBlockedSnapshot()).
const blockedSnapshots = new Map(); // tabId -> { url, savedAt, record }
const WARNING_PAGE_BASE = chrome.runtime.getURL("warning.html");
const snapshotKey = (tabId) => `pgBlocked:${tabId}`;
const sessionStore = () => (chrome.storage && chrome.storage.session ? chrome.storage.session : null);

// Only what details.html reads - no internal caches, nothing the page does not display.
function buildSnapshotRecord(record) {
  return JSON.parse(JSON.stringify({
    url: record.url,
    generation: record.generation,
    ml: record.ml,
    domSignals: record.domSignals,
    domain: record.domain,
    dns: record.dns,
    redirect: record.redirect,
    risk: record.risk,
    urlFacts: record.urlFacts,
    updatedAt: record.updatedAt,
  }));
}

function saveBlockedSnapshot(tabId, record) {
  try {
    const snap = { url: record.url, savedAt: Date.now(), record: buildSnapshotRecord(record) };
    blockedSnapshots.set(tabId, snap); // synchronous: available immediately
    const store = sessionStore();
    if (store) store.set({ [snapshotKey(tabId)]: snap }).catch(() => { /* in-memory copy still serves */ });
  } catch (e) {
    /* never let snapshotting interfere with blocking */
  }
}

function clearBlockedSnapshot(tabId) {
  blockedSnapshots.delete(tabId);
  try {
    const store = sessionStore();
    if (store) store.remove(snapshotKey(tabId)).catch(() => {});
  } catch (e) { /* ignore */ }
}

async function getValidBlockedSnapshot(tabId) {
  let snap = blockedSnapshots.get(tabId) || null;
  if (!snap) {
    try {
      const store = sessionStore();
      if (store) {
        const got = await store.get(snapshotKey(tabId));
        snap = got && got[snapshotKey(tabId)] ? got[snapshotKey(tabId)] : null;
        if (snap) blockedSnapshots.set(tabId, snap); // worker was restarted - rehydrate
      }
    } catch (e) { snap = null; }
  }
  if (!snap || !snap.record || snap.record.url !== snap.url) return null;
  // The snapshot is only valid while this tab is STILL on warning.html for THIS url.
  let valid = false;
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab && tab.url && tab.url.startsWith(WARNING_PAGE_BASE + "?")) {
      valid = new URL(tab.url).searchParams.get("blocked") === snap.url;
    }
  } catch (e) { valid = false; }
  if (!valid) { clearBlockedSnapshot(tabId); return null; }
  return snap;
}

const NON_ANALYZABLE_SCHEMES = ["chrome:", "chrome-extension:", "edge:", "about:", "devtools:", "view-source:", "file:"];

function isAnalyzable(url) {
  if (!url) return false;
  try {
    const u = new URL(url);
    return !NON_ANALYZABLE_SCHEMES.includes(u.protocol);
  } catch (e) {
    return false;
  }
}

function nextGeneration(tabId) {
  const g = (tabGeneration.get(tabId) || 0) + 1;
  tabGeneration.set(tabId, g);
  return g;
}

function emptyRecord(url, generation) {
  return {
    url,
    generation,
    ml: { available: false, reason: "Not yet analyzed" },
    domSignals: { available: false },
    domain: { available: false },
    dns: { available: false },
    redirect: { available: false }, // Rank 1 - filled in synchronously in startUrlAnalysis before first recomputeRisk
    risk: null,
    updatedAt: Date.now(),
  };
}

/** True only if `record` is still the current, non-stale analysis for this
 * tab (matches both the live URL and generation) - the guard every
 * asynchronous evidence update must pass before mutating shared state. */
function isCurrent(tabId, record) {
  const current = tabAnalysis.get(tabId);
  return !!current && current === record && current.generation === tabGeneration.get(tabId);
}

// RANK 7 (performance): urlFacts()/extractFeatures() are pure functions of
// record.url alone (once the PSL is loaded, both are cheap synchronous
// parsing - no network, no per-call variance). Previously recomputeRisk()
// re-derived both from scratch every single time it ran - and it can run
// up to 4x for one navigation (after ML, after domain, after DNS, after a
// DOM-analysis message) - so a page could pay for the same URL parse,
// entropy calculation, and PSL lookup four times over. Caching them on the
// record, keyed by the exact url string, removes that duplicate work
// entirely while staying provably safe: the moment record.url changes
// (a real re-navigation - see startUrlAnalysis's generation bump), the
// cache key no longer matches and this recomputes for real. This caches
// derived FACTS ONLY, never the risk verdict itself - domSignals/domain/dns
// changes still trigger a full, fresh computeRisk() call every time, so a
// dynamic page (e.g. a form injected after load) remains fully analyzable.
async function getCachedUrlDerivedFacts(record) {
  if (record._factsCache && record._factsCache.url === record.url) {
    return record._factsCache;
  }
  const facts = await urlFacts(record.url);
  let mlFeatures = null;
  try {
    mlFeatures = await extractFeatures(record.url);
  } catch (e) {
    mlFeatures = null;
  }
  const cache = { url: record.url, facts, mlFeatures };
  record._factsCache = cache;
  return cache;
}

async function recomputeRisk(record) {
  const { facts, mlFeatures } = await getCachedUrlDerivedFacts(record);
  record.risk = computeRisk({
    ml: record.ml,
    urlFacts: facts,
    mlFeatures,
    domSignals: record.domSignals,
    domain: record.domain,
    dns: record.dns,
    redirect: record.redirect, // Rank 1 - {available:false} until startUrlAnalysis fills it in
  });
  record.urlFacts = facts;
  record.updatedAt = Date.now();
  return record.risk;
}

async function updateBadge(tabId, risk) {
  try {
    if (!risk) {
      await chrome.action.setBadgeText({ tabId, text: "" });
      return;
    }
    const colors = { SAFE: "#1a9f4a", SUSPICIOUS: "#e0a800", HIGH_RISK: "#d32f2f" };
    const labels = { SAFE: "", SUSPICIOUS: "!", HIGH_RISK: "!!" };
    await chrome.action.setBadgeBackgroundColor({ tabId, color: colors[risk.verdict] || "#888" });
    await chrome.action.setBadgeText({ tabId, text: labels[risk.verdict] || "" });
  } catch (e) {
    /* tab may have closed */
  }
}

// Popups are short-lived and only ever *read* tabAnalysis via
// PHISHGUARD_GET_ANALYSIS - they don't get pushed updates automatically.
// DOM evidence in particular can legitimately arrive well after the popup's
// first snapshot request (document_idle + settle delay + debounced
// MutationObserver re-scans on heavier/SPA pages), which is what left the
// popup stuck showing "Webpage: Unavailable" even once evidence had, in
// fact, arrived a moment later. This reuses the same chrome.runtime
// message channel already used elsewhere (no polling) so the popup can
// re-fetch and re-render the instant fresh DOM evidence lands, however
// late it arrives. If no popup is open, there's simply no listener to
// receive it - safe to ignore.
function notifyPopupOfDomUpdate(tabId) {
  chrome.runtime.sendMessage({ type: "PHISHGUARD_ANALYSIS_UPDATED", tabId }).catch(() => {
    /* no popup currently open to receive this - nothing to update */
  });
}

function buildWarningDetails(risk) {
  const breakdown = risk?.breakdown || {};
  const corroboration = breakdown.corroboration || {};
  const securityAnalysis = Array.isArray(risk?.securityAnalysis) ? risk.securityAnalysis : [];
  const explanation = Array.isArray(risk?.explanation) ? risk.explanation : [];

  // Keep the warning page explainable without changing any risk calculation.
  // The values below are read directly from the already-computed risk result.
  const categories = securityAnalysis
    .filter((row) => row && row.label && row.text && row.id !== 'ml-model')
    .map((row) => ({
      label: row.label,
      value: row.text,
    }));

  const comboLabels = [
    ["credentialHarvestCombo", "Credential-harvesting behavior was directly observed on the page."],
    ["brandPlusMlCombo", "The ML result was corroborated by brand-impersonation evidence."],
    ["newDomainMlUrlCombo", "A newly registered domain was combined with elevated ML and URL evidence."],
    ["strongMlPlusUrlOrDomainCombo", "Strong ML evidence was corroborated by meaningful URL or domain evidence."],
    ["redirectBrandCredentialCombo", "A suspicious redirect chain was combined with brand impersonation and credential-related page behavior."],
    ["redirectDowngradeCredentialCombo", "A suspicious HTTPS-to-HTTP downgrade was combined with a password field."],
    ["typosquatCredentialCombo", "Typosquatting evidence was combined with credential-related page behavior."],
    ["homoglyphCredentialCombo", "Homoglyph/Unicode brand impersonation was combined with credential-related page behavior."],
    ["multiFieldDomainCombo", "Multiple sensitive field types were combined with brand/domain impersonation evidence."],
  ];
  const corroborationReasons = [];
  for (const [key, text] of comboLabels) {
    if (corroboration[key]) corroborationReasons.push(text);
  }
  if (corroboration.elevatedCount >= 2) {
    corroborationReasons.push(`${corroboration.elevatedCount} independent evidence categories reached the elevated-risk level.`);
  }

  const evidence = explanation
    .filter((x) => x && x.text)
    .map((x) => x.text);

  return {
    mlScore: Number.isFinite(breakdown.ml?.score) ? breakdown.ml.score : null,
    categories,
    corroborationReasons: [...new Set(corroborationReasons)].slice(0, 10),
    evidence: [...new Set(evidence)].slice(0, 10),
  };
}

async function maybeRedirectToWarning(tabId, record) {
  if (!record.risk || record.risk.verdict !== "HIGH_RISK") return;
  const key = `${tabId}|${record.url}`;
  if (allowedOnce.has(key)) return;
  if (!isCurrent(tabId, record)) return; // stale - a newer navigation has superseded this record
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!tab || tab.url !== record.url) return; // navigated away already
    const details = encodeURIComponent(JSON.stringify(buildWarningDetails(record.risk)));
    const warningUrl =
      chrome.runtime.getURL("warning.html") +
      `?blocked=${encodeURIComponent(record.url)}&score=${record.risk.riskScore}&details=${details}`;
    saveBlockedSnapshot(tabId, record); // preserve the analysis BEFORE the record is cleared by the redirect
    await chrome.tabs.update(tabId, { url: warningUrl });
  } catch (e) {
    /* tab may have closed or navigated */
  }
}

// RANK 1: turns the raw hostname/scheme-level chain from
// js/redirectTracker.js into the evidence shape js/riskEngine.js scores,
// adding registrable-domain (PSL-aware) comparison of the ORIGINAL vs FINAL
// URL - not just raw hostname equality, so e.g. "shop.example.co.uk" ->
// "cart.example.co.uk" is correctly recognized as the SAME registrable
// domain (no false "domain changed" signal), matching the same PSL logic
// riskEngine.js's brand-impersonation check already relies on.
//
// RANK 7 (performance): `finalFacts` is the caller's already-computed
// urlFacts() result for `url` itself (see getCachedUrlDerivedFacts() and
// startUrlAnalysis() below). js/redirectTracker.js's summarizeChain()
// always sets `finalUrl` to exactly the `currentUrl` argument it was
// called with - `const finalUrl = currentUrl || chain.finalUrl || originalUrl`
// - and startUrlAnalysis always calls it with `url` itself, so
// `raw.finalUrl === url` is guaranteed, not merely likely. That means a
// fresh `urlFacts(raw.finalUrl)` call here would - always - recompute
// exactly what the caller already has. Passing it in instead removes that
// duplicate PSL/registrable-domain lookup on every redirected navigation.
// Only `originalUrl` (which genuinely differs whenever a real redirect
// occurred) still needs its own fresh urlFacts() call.
async function buildRedirectEvidence(tabId, url, finalFacts) {
  const raw = summarizeChain(tabId, url);
  if (!raw.available) return { available: false };
  if (!raw.redirectCount) {
    // Checked and genuinely clean (a direct, non-redirected load) - not
    // "unknown". Skip the extra urlFacts() call for the common case.
    return { ...raw, registrableDomainChanged: false };
  }
  try {
    const originalFacts = await urlFacts(raw.originalUrl);
    return {
      ...raw,
      originalRegistrableDomain: originalFacts.registrableDomain,
      finalRegistrableDomain: finalFacts.registrableDomain,
      registrableDomainChanged: originalFacts.registrableDomain !== finalFacts.registrableDomain,
    };
  } catch (e) {
    // Enrichment failed - still return the hostname/scheme-level chain
    // facts we do have rather than discarding all redirect evidence.
    return { ...raw, registrableDomainChanged: false };
  }
}

async function startUrlAnalysis(tabId, url) {
  if (!isAnalyzable(url)) {
    tabAnalysis.set(tabId, null);
    nextGeneration(tabId);
    updateBadge(tabId, null);
    return;
  }

  const generation = nextGeneration(tabId); // invalidates any in-flight async work from a prior navigation
  const record = emptyRecord(url, generation);
  tabAnalysis.set(tabId, record);

  // RANK 7 (performance): compute this navigation's URL facts + ML feature
  // object exactly ONCE, up front, and reuse the same result for both the
  // redirect-evidence enrichment below and the ML prediction right after -
  // previously each of those independently re-parsed the same URL from
  // scratch (see getCachedUrlDerivedFacts()'s and buildRedirectEvidence()'s
  // own comments for the full reasoning). This call also warms
  // record._factsCache, so the recomputeRisk() call a few lines down (and
  // every later one triggered by domain/DNS/DOM evidence arriving) reuses
  // this exact same result instead of recomputing it yet again.
  const { facts, mlFeatures } = await getCachedUrlDerivedFacts(record);
  if (!isCurrent(tabId, record)) return; // superseded while parsing the URL (synchronous in practice, but PSL may still be loading on the very first navigation)

  // Rank 1: snapshot whatever redirect chain webNavigation observed for
  // this navigation. Purely local/in-memory (js/redirectTracker.js) - no
  // network dependency, so this never blocks or slows down the fast path
  // below on anything external.
  record.redirect = await buildRedirectEvidence(tabId, url, facts);
  if (!isCurrent(tabId, record)) return; // superseded while gathering redirect evidence

  // Fast local step: URL + ML (no network dependency). Structurally cannot
  // reach HIGH_RISK alone - see js/riskEngine.js weight caps.
  const ml = await predictUrl(url, mlFeatures);
  if (!isCurrent(tabId, record)) return; // superseded by a newer navigation while ML ran
  record.ml = ml;
  await recomputeRisk(record);
  updateBadge(tabId, record.risk);
  await maybeRedirectToWarning(tabId, record);

  // Slower, optional steps run in the background and update the record
  // (and badge / warning state) when they resolve. They must never block
  // the fast path above, and their absence must never be treated as safe -
  // each is guarded by isCurrent() so a stale/superseded result is dropped.
  // (`facts`, computed once above, is reused here too - recomputeRisk()
  // sets record.urlFacts to this exact same object, so there is nothing
  // new to read.)

  getDomainIntelligence(facts.registrableDomain).then(async (domain) => {
    if (!isCurrent(tabId, record)) return;
    record.domain = domain;
    await recomputeRisk(record);
    updateBadge(tabId, record.risk);
    maybeRedirectToWarning(tabId, record);
  });

  getDnsRecords(facts.hostname).then(async (dns) => {
    if (!isCurrent(tabId, record)) return;
    record.dns = dns;
    await recomputeRisk(record);
    updateBadge(tabId, record.risk);
    maybeRedirectToWarning(tabId, record);
  });
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    startUrlAnalysis(tabId, changeInfo.url);
  }
});

// Drop a blocked-page snapshot as soon as its tab navigates anywhere other than
// warning.html (Go back, new URL, etc.). Navigating to the blocked URL itself is
// left to the Proceed-anyway handler / the validity check in
// getValidBlockedSnapshot(). Additive listener - the one above is unchanged.
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (!changeInfo.url) return;
  const snap = blockedSnapshots.get(tabId);
  if (!snap) return;
  if (changeInfo.url.startsWith(WARNING_PAGE_BASE + "?") || changeInfo.url === snap.url) return;
  clearBlockedSnapshot(tabId);
});

// RANK 1: chrome.webNavigation and chrome.webRequest are both purely
// observational here (read-only; this extension registers NO "blocking"
// listeners, so no "webRequestBlocking" permission is needed or requested -
// that permission is restricted to force-installed/enterprise extensions
// in MV3 anyway). Two different permissions are required because the
// events genuinely live in two different namespaces:
//   - webNavigation.onBeforeNavigate / onCommitted: real webNavigation
//     events (see Chrome's webNavigation API reference) - used to mark the
//     start of a new top-level navigation and to record where it settled.
//   - webRequest.onBeforeRedirect: NOT a webNavigation event - despite the
//     similar naming, "onBeforeRedirect" only exists on chrome.webRequest
//     (it is not present in chrome.webNavigation at all; that event only
//     surfaces via onCommitted's transitionQualifiers, without hop URLs).
//     This is the only way in MV3 to observe each intermediate hop URL a
//     server-side redirect chain passes through, which is what Rank 1
//     needs. Confirmed against Chrome's official API docs.
// Every handler is scoped to the main frame only (frameId === 0 /
// type === "main_frame"); sub-frame/iframe navigations (ads, embeds,
// widgets) never touch tab-level redirect state. Registered once, at
// module load (same lifetime as every other listener in this file) - never
// re-registered, so there is no risk of duplicate listeners double-counting
// redirects.
//
// DEFENSIVE GUARD: both namespaces are feature-detected before any listener
// is registered. This is NOT here to paper over the bug above (that bug is
// fixed by using the correct namespace) - it exists because a single
// uncaught exception thrown by a top-level statement anywhere in this file
// aborts evaluation of the ENTIRE service worker script, breaking every
// other feature (ML/DOM/domain/DNS analysis, not just redirects), not only
// Rank 1. If either permission is ever unexpectedly inactive - a stale
// reload of an already-loaded unpacked extension after editing
// manifest.json is a common real-world way this happens, since Chrome
// does not always fully re-apply newly ADDED permissions to a running
// unpacked extension until it is removed and reloaded - Rank 1 should
// simply stay off (redirect evidence reports {available:false} and
// riskEngine.js already treats that as "safely continue without it", per
// spec) rather than taking down the whole extension.
if (chrome.webNavigation && chrome.webNavigation.onBeforeNavigate && chrome.webNavigation.onCommitted) {
  chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    if (details.frameId !== 0) return;
    resetChain(details.tabId, details.url);
  });

  chrome.webNavigation.onCommitted.addListener((details) => {
    if (details.frameId !== 0) return;
    recordCommitted(details.tabId, details.url);
  });
} else {
  console.warn("PhishGuard: chrome.webNavigation unavailable - Rank 1 redirect-chain tracking disabled for this session; all other analysis is unaffected.");
}

if (chrome.webRequest && chrome.webRequest.onBeforeRedirect) {
  chrome.webRequest.onBeforeRedirect.addListener(
    (details) => {
      if (details.frameId !== 0 || details.type !== "main_frame") return;
      recordRedirect(details.tabId, details.url, details.redirectUrl);
    },
    { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] } // required (non-optional) filter for webRequest events
  );
} else {
  console.warn("PhishGuard: chrome.webRequest unavailable - Rank 1 will not see individual redirect hops for this session; all other analysis is unaffected.");
}

chrome.tabs.onRemoved.addListener((tabId) => {
  clearBlockedSnapshot(tabId); // never let a closed tab's snapshot linger
  tabAnalysis.delete(tabId);
  tabGeneration.delete(tabId);
  clearChain(tabId); // Rank 1 - never let a closed tab's redirect chain linger

  // RANK 7 (memory-leak fix): allowedOnce entries were previously only ever
  // added, never pruned - a long browsing session that visits and closes
  // many tabs, each with at least one "proceed anyway" click, grew this Set
  // forever. Every entry is keyed "tabId|url", so once a tab is gone every
  // entry for that tabId is permanently unreachable/meaningless anyway
  // (tab IDs aren't reused while the browser session lives) - safe to drop.
  const prefix = `${tabId}|`;
  for (const key of allowedOnce) {
    if (key.startsWith(prefix)) allowedOnce.delete(key);
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Registrable-domain lookups for content.js. The content script cannot load
  // js/psl.js itself (see the note at the top of content.js), so the service
  // worker, which already owns the PSL, answers. Only this extension's own
  // content scripts (sender.tab present, same extension id) are served, and
  // the result is read-only derived data (hostname -> eTLD+1).
  if (message?.type === "PHISHGUARD_RESOLVE_REGISTRABLE_DOMAINS") {
    if (sender.id !== chrome.runtime.id || !sender.tab || !Array.isArray(message.hostnames)) {
      sendResponse({ ok: false });
      return;
    }
    (async () => {
      try {
        const psl = await ensurePslLoaded();
        const domains = {};
        for (const h of message.hostnames.slice(0, 500)) {
          if (typeof h === "string" && h.length > 0 && h.length <= 253) {
            domains[h] = registrableDomainSync(h, psl);
          }
        }
        sendResponse({ ok: true, domains });
      } catch (e) {
        sendResponse({ ok: false });
      }
    })();
    return true; // keep the channel open for the async response
  }

  if (message?.type === "PHISHGUARD_DOM_ANALYSIS" && sender.tab) {
    const tabId = sender.tab.id;
    (async () => {
      const msgUrl = message.payload.url;
      let record = tabAnalysis.get(tabId);

      if (record && record.url === msgUrl) {
        // Common case: matches the record we're already tracking.
        if (!isCurrent(tabId, record)) return;
        record.domSignals = message.payload;
        await recomputeRisk(record);
        updateBadge(tabId, record.risk);
        maybeRedirectToWarning(tabId, record);
        notifyPopupOfDomUpdate(tabId);
        return;
      }

      // URL doesn't match our current record - this is EITHER a stale
      // message for a page the tab has since navigated away from, OR a
      // legitimate late-arriving scan (e.g. service worker woke up after
      // content.js already ran). The only reliable way to tell them apart
      // is to check the tab's actual live URL, not just compare strings
      // we already had cached - trusting the message's own URL here was a
      // real bug (a stale message could otherwise overwrite the current,
      // correct record for a since-superseded page).
      if (!isAnalyzable(msgUrl)) return;
      try {
        const tab = await chrome.tabs.get(tabId);
        if (!tab || tab.url !== msgUrl) return; // confirmed stale - tab has moved on, discard
      } catch (e) {
        return; // tab gone or inaccessible - discard
      }

      await startUrlAnalysis(tabId, msgUrl); // creates the record, runs ML, computes initial risk
      const current = tabAnalysis.get(tabId);
      if (!current || current.url !== msgUrl) return; // a newer navigation superseded this during the await
      current.domSignals = message.payload;
      await recomputeRisk(current);
      updateBadge(tabId, current.risk);
      maybeRedirectToWarning(tabId, current);
      notifyPopupOfDomUpdate(tabId);
    })();
    return;
  }

  if (message?.type === "PHISHGUARD_GET_ANALYSIS") {
    const tabId = message.tabId;
    const record = tabAnalysis.get(tabId);
    sendResponse(record || null);
    return true;
  }

  // Read-only context for the standalone details.html page. Returns the SAME
  // analysis record PHISHGUARD_GET_ANALYSIS returns (never recomputed here),
  // plus whether the user has chosen "Proceed anyway" for this exact tab+URL
  // (so the page can state accurately whether the warning page was bypassed).
  // Accepted only from this extension's own pages.
  if (message?.type === "PHISHGUARD_GET_DETAILS_CONTEXT") {
    if (!sender.url || !sender.url.startsWith(chrome.runtime.getURL("")) || !Number.isInteger(message.tabId)) {
      sendResponse(null);
      return true;
    }
    const tabId = message.tabId;
    (async () => {
      const live = tabAnalysis.get(tabId) || null;
      if (live) {
        sendResponse({ record: live, proceededAnyway: allowedOnce.has(`${tabId}|${live.url}`), source: "live" });
        return;
      }
      // No live record: the tab may be showing warning.html for a HIGH_RISK page.
      const snap = await getValidBlockedSnapshot(tabId);
      sendResponse(snap
        ? { record: snap.record, proceededAnyway: false, source: "blocked-snapshot", savedAt: snap.savedAt }
        : { record: null, proceededAnyway: false, source: "none" });
    })();
    return true;
  }

  if (message?.type === "PHISHGUARD_PROCEED_ANYWAY") {
    const { tabId, url } = message;
    allowedOnce.add(`${tabId}|${url}`);
    clearBlockedSnapshot(tabId);
    chrome.tabs.update(tabId, { url });
    sendResponse({ ok: true });
    return true;
  }
});

// Re-run analysis when a tab becomes active, in case it was never analyzed
// (e.g. extension was just installed/reloaded).
chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  const record = tabAnalysis.get(tabId);
  if (record) return;
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab && tab.url) startUrlAnalysis(tabId, tab.url);
  } catch (e) {
    /* ignore */
  }
});
