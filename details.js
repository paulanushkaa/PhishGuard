// PhishGuard - Detailed Security Analysis page (details.html).
//
// PRESENTATION ONLY. This page never runs detection, never computes a risk
// score, verdict or threshold of its own. It displays the analysis record that
// background.js already produced for the inspected tab (risk verdict, score,
// breakdown, corroboration booleans, securityAnalysis rows, ML output...).
//
// The ONE thing it re-executes is a deterministic "replay" of the stored ML
// feature vector through the shipped model/model.json, purely to show the
// per-tree numbers behind the already-recorded prediction. The replay is
// cross-checked against the recorded probabilities; if it does not match, the
// per-tree detail is withheld rather than shown.
//
// All website-derived text is inserted with textContent / createElement (no
// innerHTML anywhere in this file).

import { THRESHOLDS } from "./js/riskEngine.js"; // real exported thresholds (safeMax / suspiciousMax)

// ---------------------------------------------------------------------------
// Constants that exist in js/riskEngine.js but are not exported from it.
// Mirrored here ONLY to label charts / explain rules; they decide nothing.
// (Values verified against the source by the project's verification script.)
const ENGINE = {
  ELEVATED: 50,        // ELEVATED_THRESHOLD
  ML_STRONG: 90,       // ML_STRONG_THRESHOLD
  ML_ULTRA: 95,        // ML_ULTRA_HIGH_CONFIDENCE
  ML_TIER_MODERATE: 35, // mlFlag / securityAnalysis ML-card tiers (display wording)
  ML_TIER_HIGH: 60,
  URL_MEANINGFUL: 25,  // urlHeur.score >= 25
  URL_COMBO: 30,       // newDomainMlUrlCombo
  DOM_MEANINGFUL: 20,  // dom.score >= 20
  HIGH_RISK_FLOOR: 60, // score floor/cap used by computeRisk()
};

const params = new URLSearchParams(window.location.search);
const TAB_ID = Number(params.get("tabId"));
const URL_KEY_PARAM = params.get("k");
const SNAP_KEY = "phishguard-details-snapshot";

// ---------------------------------------------------------------------------
// DOM helpers (textContent only)
function h(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = String(text);
  return e;
}
function add(parent, ...kids) {
  for (const k of kids) if (k) parent.appendChild(k);
  return parent;
}
function svgEl(tag, attrs, text) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
  if (text != null) e.textContent = String(text);
  return e;
}
const num = (v, d = 2) => (typeof v === "number" && Number.isFinite(v) ? v.toFixed(d) : "Unavailable");
const pct = (p, d = 2) => (typeof p === "number" && Number.isFinite(p) ? (p * 100).toFixed(d) + "%" : "Unavailable");
const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
const sigmoid = (z) => 1 / (1 + Math.exp(-z));

function table(headers, rows, opts = {}) {
  const wrap = h("div", "dt-table-wrap");
  const t = h("table", "dt-table");
  const thead = h("thead");
  const hr = h("tr");
  headers.forEach((x) => hr.appendChild(h("th", null, x)));
  thead.appendChild(hr);
  t.appendChild(thead);
  const tb = h("tbody");
  for (const r of rows) {
    const tr = h("tr", r.cls || "");
    r.cells.forEach((c, i) => {
      const td = h("td", opts.numCols && opts.numCols.includes(i) ? "num" : "");
      if (c instanceof Node) td.appendChild(c);
      else td.textContent = c == null ? "Unavailable" : String(c);
      tr.appendChild(td);
    });
    tb.appendChild(tr);
  }
  t.appendChild(tb);
  wrap.appendChild(t);
  return wrap;
}
function pill(kind, text) { return h("span", "dt-pill " + kind, text); }
function box(label, value, mono) {
  const b = h("div", "dt-box");
  b.appendChild(h("div", "dt-box-label", label));
  b.appendChild(h("div", "dt-box-value" + (mono ? " dt-mono" : ""), value));
  return b;
}
function note(text, warn) { return h("div", "dt-note" + (warn ? " dt-warn" : ""), text); }
function formula(text) { return h("pre", "dt-formula", text); }
function details(summary, ...kids) {
  const d = h("details", "dt-details");
  d.appendChild(h("summary", null, summary));
  const body = h("div", "dt-details-body");
  add(body, ...kids);
  d.appendChild(body);
  return d;
}

const SECTIONS = [
  ["sec-website", "1. Website"],
  ["sec-score", "2. Risk score"],
  ["sec-analysis", "3. Security analysis"],
  ["sec-ml", "4. ML model"],
  ["sec-calc", "5. Risk calculation"],
  ["sec-contrib", "6. Category graph"],
  ["sec-mlgraph", "7. ML graph"],
  ["sec-why", "8. Why flagged?"],
  ["sec-block", "9. Blocking decision"],
  ["sec-facts", "10. Facts & technical"],
];

function card(id, num_, title, intro) {
  const c = h("section", "dt-card");
  c.id = id;
  const hd = h("h2");
  hd.appendChild(h("span", "dt-num", num_));
  hd.appendChild(document.createTextNode(title));
  c.appendChild(hd);
  if (intro) c.appendChild(h("p", "dt-intro", intro));
  return c;
}

// ---------------------------------------------------------------------------
// Data access (existing background service worker; read-only)
function fetchContext() {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ type: "PHISHGUARD_GET_DETAILS_CONTEXT", tabId: TAB_ID }, (resp) => {
        if (chrome.runtime.lastError || !resp) resolve(null);
        else resolve(resp);
      });
    } catch (e) {
      resolve(null);
    }
  });
}
async function urlFingerprint(url) {
  try {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(url)));
    return Array.from(new Uint8Array(buf)).slice(0, 8).map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch (e) {
    return null;
  }
}
function saveSnapshot(ctx) {
  try { sessionStorage.setItem(SNAP_KEY, JSON.stringify(ctx)); } catch (e) { /* ignore */ }
}
function loadSnapshot() {
  try {
    const s = sessionStorage.getItem(SNAP_KEY);
    return s ? JSON.parse(s) : null;
  } catch (e) { return null; }
}

// ---------------------------------------------------------------------------
// Model files (own extension resources) + replay of the stored feature vector
let modelPromise = null;
function loadModelInfo() {
  if (!modelPromise) {
    modelPromise = (async () => {
      try {
        const [model, meta] = await Promise.all([
          fetch(chrome.runtime.getURL("model/model.json")).then((r) => r.json()),
          fetch(chrome.runtime.getURL("model/metadata.json")).then((r) => r.json()).catch(() => null),
        ]);
        return { model, meta };
      } catch (e) {
        return { error: String(e && e.message || e) };
      }
    })();
  }
  return modelPromise;
}

function treeStats(model) {
  let leaves = 0, nodes = 0, maxDepth = 0, depthSum = 0;
  const splitCounts = new Array(model.feature_names.length).fill(0);
  for (const t of model.trees) {
    nodes += t.f.length;
    const stack = [[0, 0]];
    let d = 0;
    while (stack.length) {
      const [n, depth] = stack.pop();
      if (t.f[n] === -2) { leaves++; d = Math.max(d, depth); continue; }
      splitCounts[t.f[n]]++;
      stack.push([t.l[n], depth + 1], [t.r[n], depth + 1]);
    }
    maxDepth = Math.max(maxDepth, d);
    depthSum += d;
  }
  return { leaves, nodes, maxDepth, avgDepth: depthSum / model.trees.length, splitCounts };
}

// Same traversal rule as js/mlModel.js walkTree(): go left if x[f] <= threshold.
function replay(model, x) {
  let sum = 0;
  const trees = [];
  for (let i = 0; i < model.trees.length; i++) {
    const t = model.trees[i];
    let node = 0, steps = 0;
    const path = [];
    while (t.f[node] !== -2) {
      const fi = t.f[node];
      const left = x[fi] <= t.t[node];
      path.push({ fi, thr: t.t[node], value: x[fi], left });
      node = left ? t.l[node] : t.r[node];
      if (++steps > t.f.length + 5) return null;
    }
    const v = t.v[node];
    sum += v;
    trees.push({ index: i, value: v, path, cumulative: model.init_raw_score + model.learning_rate * sum });
  }
  const raw = model.init_raw_score + model.learning_rate * sum;
  return { sum, raw, p: sigmoid(raw), trees };
}

// ---------------------------------------------------------------------------
// Derived (display-only) values. Nothing here decides a verdict.
const CAT_META = [
  { key: "ml", wkey: "ml", label: "ML Model", cls: "ml" },
  { key: "dom", wkey: "dom", label: "DOM Analysis", cls: "dom" },
  { key: "urlHeuristics", wkey: "urlHeuristics", label: "URL Heuristics", cls: "url" },
  { key: "domain", wkey: "domain", label: "Domain Intelligence", cls: "domain" },
  { key: "dns", wkey: "dns", label: "DNS Analysis", cls: "dns" },
];

function buildCats(risk) {
  const bd = risk.breakdown || {};
  const weights = bd.weights_used || {};
  return CAT_META.map((m) => {
    const b = bd[m.key] || { available: false, score: 0 };
    const weight = weights[m.wkey];
    const score = typeof b.score === "number" ? b.score : 0;
    const points = b.available && typeof weight === "number" ? (score / 100) * weight : 0;
    return { ...m, available: !!b.available, score, weight, points };
  });
}

const STATUS_ICON = { clean: "✓", suspicious: "⚠", detected: "✕", info: "•", unavailable: "—" };
const VERDICT_LABEL = { SAFE: "SAFE", SUSPICIOUS: "SUSPICIOUS", HIGH_RISK: "HIGH RISK" };

function modelDisplayName(ml, rows) {
  const mlRow = (rows || []).find((r) => r.key === "ml-model");
  if (mlRow && mlRow.subtitle) return mlRow.subtitle;
  return null;
}

function hostOf(url) { try { return new URL(url).hostname; } catch (e) { return null; } }

function analysisStatus(record) {
  const risk = record.risk;
  if (!risk) return { text: "In progress — risk assessment not yet produced", complete: false };
  const parts = [
    ["ML model", record.ml && record.ml.available],
    ["Webpage (DOM)", record.domSignals && record.domSignals.available],
    ["Domain registration (RDAP)", record.domain && record.domain.available],
    ["DNS", record.dns && record.dns.available],
  ];
  const missing = parts.filter(([, ok]) => !ok).map(([n]) => n);
  if (missing.length === 0) return { text: "Complete — all evidence sources have reported", complete: true };
  return {
    text: "Partial — not available (unavailable or not yet reported): " + missing.join(", ") +
      ". Unavailable evidence contributes 0 points and is never assumed safe or malicious.",
    complete: false,
  };
}

// ---------------------------------------------------------------------------
// 1. Website information
function sectionWebsite(ctx) {
  const { record } = ctx;
  const risk = record.risk;
  const c = card("sec-website", "1", "Website Information & Final Verdict");
  const g = h("div", "dt-grid");
  g.appendChild(box("Complete URL", record.url, true));
  const facts = record.urlFacts || {};
  g.appendChild(box("Domain name (hostname)", facts.hostname || hostOf(record.url) || "Unavailable"));
  g.appendChild(box("Registrable domain", facts.registrableDomain || "Unavailable"));
  const vb = h("div", "dt-box");
  vb.appendChild(h("div", "dt-box-label", "Final security verdict"));
  const v = h("span", "dt-verdict " + (risk ? risk.verdict.toLowerCase() : "pending"), risk ? VERDICT_LABEL[risk.verdict] || risk.verdict : "Analyzing…");
  vb.appendChild(v);
  g.appendChild(vb);
  g.appendChild(box("Final risk score", risk ? `${risk.riskScore} / 100` : "Unavailable"));
  const mlName = risk ? modelDisplayName(record.ml, risk.securityAnalysis) : null;
  const ver = record.ml && record.ml.available ? record.ml.modelVersion : null;
  g.appendChild(box("ML model", mlName ? `${mlName}${ver ? " (" + ver + ")" : ""}` : (record.ml && record.ml.available ? (ver || "Unrecognized model") : "Unavailable" + (record.ml && record.ml.reason ? " — " + record.ml.reason : ""))));
  g.appendChild(box("Analysis status", analysisStatus(record).text));
  g.appendChild(box("Record last updated", record.updatedAt ? new Date(record.updatedAt).toLocaleString() : "Unavailable"));
  c.appendChild(g);
  return c;
}

// ---------------------------------------------------------------------------
// 2. Overall risk score gauge (Graph 1)
function adjustmentNote(risk, cats) {
  const derived = cats.reduce((a, x) => a + x.points, 0);
  const r = Math.round(derived);
  const s = risk.riskScore;
  let msg;
  if (risk.verdict === "HIGH_RISK" && r < ENGINE.HIGH_RISK_FLOOR && s === ENGINE.HIGH_RISK_FLOOR) {
    msg = `The weighted sum of the category scores is about ${derived.toFixed(1)}. HIGH_RISK was decided by the corroboration rules, and the engine then raised the displayed score to the HIGH_RISK floor of ${ENGINE.HIGH_RISK_FLOOR} so score and verdict agree.`;
  } else if (risk.verdict === "SUSPICIOUS" && s === THRESHOLDS.suspiciousMax && r >= ENGINE.HIGH_RISK_FLOOR) {
    msg = `The weighted sum of the category scores is about ${derived.toFixed(1)} (60 or more), but no HIGH_RISK corroboration rule was satisfied, so the engine demoted the verdict to SUSPICIOUS and capped the displayed score at ${THRESHOLDS.suspiciousMax}.`;
  } else if (risk.verdict === "SUSPICIOUS" && s === THRESHOLDS.safeMax + 1 && r <= THRESHOLDS.safeMax) {
    msg = `The weighted sum is about ${derived.toFixed(1)} (inside the SAFE range) but at least two independent weak signals were observed, so the engine set the verdict to SUSPICIOUS and floored the displayed score at ${THRESHOLDS.safeMax + 1}.`;
  } else if (risk.verdict === "SAFE" && s === THRESHOLDS.safeMax && r > THRESHOLDS.safeMax) {
    msg = `The weighted sum is about ${derived.toFixed(1)}, but the only elevated signal was uncorroborated, so the engine kept the verdict SAFE and capped the displayed score at ${THRESHOLDS.safeMax}.`;
  } else {
    msg = `The displayed score matches the weighted sum of the category scores (about ${derived.toFixed(1)}, ±1 rounding).`;
  }
  return msg;
}

function gaugeSvg(score, verdict) {
  const W = 1000, x0 = 40, bw = 920, y = 56, hgt = 30;
  const X = (s) => x0 + (clamp(s, 0, 100) / 100) * bw;
  const svg = svgEl("svg", { viewBox: "0 0 1000 150", class: "dt-svg", role: "img", "aria-label": `Risk score ${score} out of 100` });
  const safeEnd = THRESHOLDS.safeMax + 1, suspEnd = THRESHOLDS.suspiciousMax + 1;
  svg.appendChild(svgEl("rect", { x: X(0), y, width: X(safeEnd) - X(0), height: hgt, class: "z-safe" }));
  svg.appendChild(svgEl("rect", { x: X(safeEnd), y, width: X(suspEnd) - X(safeEnd), height: hgt, class: "z-susp" }));
  svg.appendChild(svgEl("rect", { x: X(suspEnd), y, width: X(100) - X(suspEnd), height: hgt, class: "z-risk" }));
  svg.appendChild(svgEl("text", { x: (X(0) + X(safeEnd)) / 2, y: y + 20, "text-anchor": "middle", class: "t-strong" }, `SAFE (0–${THRESHOLDS.safeMax})`));
  svg.appendChild(svgEl("text", { x: (X(safeEnd) + X(suspEnd)) / 2, y: y + 20, "text-anchor": "middle", class: "t-strong" }, `SUSPICIOUS (${safeEnd}–${THRESHOLDS.suspiciousMax})`));
  svg.appendChild(svgEl("text", { x: (X(suspEnd) + X(100)) / 2, y: y + 20, "text-anchor": "middle", class: "t-strong" }, `HIGH RISK zone (${suspEnd}–100)`));
  const ticks = [[0, "0"], [safeEnd, `${THRESHOLDS.safeMax} | ${safeEnd}`], [suspEnd, `${THRESHOLDS.suspiciousMax} | ${suspEnd}`], [100, "100"]];
  for (const [s, label] of ticks) {
    svg.appendChild(svgEl("line", { x1: X(s), x2: X(s), y1: y - 4, y2: y + hgt + 8, class: "axis" }));
    svg.appendChild(svgEl("text", { x: X(s), y: y + hgt + 24, "text-anchor": "middle" }, label));
  }
  // marker
  const mx = X(score);
  svg.appendChild(svgEl("polygon", { points: `${mx},${y - 2} ${mx - 9},${y - 20} ${mx + 9},${y - 20}`, class: "marker" }));
  svg.appendChild(svgEl("text", { x: mx, y: y - 28, "text-anchor": clamp(score, 0, 100) > 92 ? "end" : clamp(score, 0, 100) < 8 ? "start" : "middle", class: "t-strong" }, `Score ${score} / 100 — ${VERDICT_LABEL[verdict] || verdict}`));
  svg.appendChild(svgEl("text", { x: x0, y: 142 }, `Zones use the engine's thresholds (safeMax ${THRESHOLDS.safeMax}, suspiciousMax ${THRESHOLDS.suspiciousMax}); the verdict itself follows section 5.`));
  return svg;
}

function sectionScore(ctx) {
  const { record } = ctx;
  const risk = record.risk;
  const c = card("sec-score", "2", "Overall Risk Score (Graph 1)", "Where this website's final risk score sits on the 0–100 scale, relative to the engine's threshold boundaries.");
  if (!risk) { c.appendChild(note("The risk assessment has not been produced yet. This page will update automatically.")); return c; }
  c.appendChild(gaugeSvg(risk.riskScore, risk.verdict));
  c.appendChild(note(adjustmentNote(risk, buildCats(risk))));
  c.appendChild(note("A score in the HIGH RISK zone is not by itself a block: the final verdict also needs the corroboration rules described in sections 5 and 9.", false));
  return c;
}

// ---------------------------------------------------------------------------
// 3. Existing security analysis (all rows, same status/text as the popup)
function sectionAnalysis(ctx) {
  const risk = ctx.record.risk;
  const c = card("sec-analysis", "3", "Security Analysis", "Every criterion shown in the PhishGuard popup, with its actual status and the engine's own wording.");
  const rows = (risk && risk.securityAnalysis) || [];
  const grid = h("div", "dt-cards");
  for (const item of rows) {
    const k = h("div", "pg-card " + item.status);
    k.appendChild(h("div", "pg-card-title", item.label));
    if (item.subtitle) k.appendChild(h("div", "pg-card-subtitle", item.subtitle));
    const st = h("div", "pg-card-status");
    st.appendChild(h("span", "pg-card-icon", STATUS_ICON[item.status] || "•"));
    st.appendChild(h("span", "pg-card-detail", item.text));
    k.appendChild(st);
    grid.appendChild(k);
  }
  if (!rows.length) grid.appendChild(h("div", "pg-card info", "Still gathering evidence…"));
  c.appendChild(grid);
  c.appendChild(h("div", "dt-legend", "✓ clean   ⚠ suspicious   ✕ detected   • informational   — unavailable (unknown: not assumed safe, not assumed malicious)"));
  return c;
}

// ---------------------------------------------------------------------------
// 4. ML model explanation
function mlFormulaText(ml, model, cal, rp) {
  const lr = model.learning_rate, init = model.init_raw_score;
  const lines = [];
  lines.push("Step A  Raw boosted score (log-odds)");
  lines.push("        raw_score = init_score + learning_rate × Σ tree_outputs");
  lines.push(`                  = ${init.toFixed(6)} + ${lr} × ${rp.sum.toFixed(6)}`);
  lines.push(`                  = ${rp.raw.toFixed(6)}`);
  lines.push("");
  lines.push("Step B  Sigmoid → raw model probability");
  lines.push("        p_raw = 1 / (1 + e^(−raw_score))");
  lines.push(`              = 1 / (1 + e^(−${rp.raw.toFixed(6)}))`);
  lines.push(`              = ${rp.p.toFixed(6)}   (${pct(rp.p)})`);
  lines.push("");
  if (cal) {
    const z = cal.w * rp.p + cal.b;
    lines.push("Step C  Platt scaling (calibration), exactly as in model/metadata.json");
    lines.push("        p_cal = 1 / (1 + e^(−(w × p_raw + b)))");
    lines.push(`        w = ${cal.w.toFixed(6)}   b = ${cal.b.toFixed(6)}`);
    lines.push(`        z = ${cal.w.toFixed(6)} × ${rp.p.toFixed(6)} + (${cal.b.toFixed(6)}) = ${z.toFixed(6)}`);
    lines.push(`        p_cal = 1 / (1 + e^(−${z.toFixed(6)})) = ${sigmoid(z).toFixed(6)}   (${pct(sigmoid(z))})`);
  } else {
    lines.push("Step C  Platt scaling: not applied (no valid calibration block in metadata) — p_cal = p_raw");
  }
  return lines.join("\n");
}

function sectionMl(ctx) {
  const { record, modelInfo } = ctx;
  const c = card("sec-ml", "4", "ML Model — How the Gradient Boosting Prediction Is Calculated", "A technical walk-through of the model that is actually shipped in model/model.json, using this page's recorded values.");
  const ml = record.ml;
  c.appendChild(note("The ML probability is ONE input to the risk engine. It is not the final risk score and the ML model alone never blocks a website (see sections 5 and 9)."));
  if (!modelInfo || modelInfo.error) {
    c.appendChild(note("Model files could not be read by this page: " + (modelInfo && modelInfo.error || "unknown error") + ". The recorded ML values below are still shown where available.", true));
  }
  const model = modelInfo && modelInfo.model, meta = modelInfo && modelInfo.meta;
  if (model) {
    const st = treeStats(model);
    const g = h("div", "dt-grid");
    g.appendChild(box("Classifier", meta ? meta.classifier_type : model.format));
    g.appendChild(box("Model format / version", `${model.format}${meta ? " / " + meta.model_version : ""}`));
    g.appendChild(box("Trees (n_estimators)", `${model.n_estimators} (loaded: ${model.trees.length})`));
    g.appendChild(box("Learning rate", model.learning_rate));
    g.appendChild(box("Initial raw score (init_raw_score)", model.init_raw_score));
    g.appendChild(box("Input features", model.n_features));
    g.appendChild(box("Tree shape", `${st.nodes} nodes, ${st.leaves} leaves; depth avg ${st.avgDepth.toFixed(1)}, max ${st.maxDepth}`));
    g.appendChild(box("Calibration", meta && meta.calibration ? `${meta.calibration.method} (fit on: ${meta.calibration.fit_on})` : "Unavailable"));
    c.appendChild(g);
  }

  const steps = h("ol", "dt-steps");
  // 1 features
  let li = h("li");
  li.appendChild(h("h4", null, "URL feature extraction"));
  li.appendChild(h("p", null, "js/featureExtractor.js turns the URL string into 36 numeric features: lengths, digit/hyphen/special-character counts, subdomain count, Shannon entropy, IP-address / punycode / shortener flags, suspicious TLD and port flags, percent-encoding, and a suspicious-keyword hit ratio. Only the URL text is used (no page content, no network). A missing scheme is normalised by prepending http://, missing values are imputed as 0, no scaling is applied, and HTTPS is deliberately NOT a feature (metadata.json preprocessing)."));
  steps.appendChild(li);
  // 2 vector
  li = h("li");
  li.appendChild(h("h4", null, "Feature vector for this URL"));
  const vec = ml && ml.available ? ml.featureVector : null;
  if (model && Array.isArray(vec) && vec.length === model.feature_names.length) {
    const st = treeStats(model);
    const rp = ctx.replayResult;
    const tested = new Array(vec.length).fill(0);
    if (rp) for (const t of rp.trees) for (const s of t.path) tested[s.fi]++;
    const rows = model.feature_names.map((n, i) => ({ cells: [String(i), n, String(vec[i]), String(st.splitCounts[i]), rp ? String(tested[i]) : "—"] }));
    li.appendChild(details("Show all 36 feature values (as recorded for this page)",
      table(["#", "Feature", "Value", "Splits in model*", "Tested on this URL's tree paths*"], rows, { numCols: [0, 2, 3, 4] }),
      note("*Structural counts only: how many split nodes across the 120 trees use the feature, and how many of this URL's 120 root-to-leaf paths passed a test on it. They are NOT feature-importance values and do not prove that a feature raised or lowered this prediction.")));
  } else {
    li.appendChild(h("p", "dt-dim", "Unavailable — the ML model did not produce a feature vector for this page" + (ml && ml.reason ? " (" + ml.reason + ")" : "") + "."));
  }
  steps.appendChild(li);
  // 3 trees
  li = h("li");
  li.appendChild(h("h4", null, "Decision trees evaluate the features"));
  li.appendChild(h("p", null, "Gradient boosting builds its trees one after another, each fitted to correct the errors of the ones before it (metadata.json: “sequential trees fit to residuals”). Each tree is a chain of questions of the form “is feature ≤ threshold?”. Starting at the root, the URL's feature value decides left or right until a leaf is reached. Every leaf stores an additive number (it is not a probability)."));
  steps.appendChild(li);
  // 4..7 numbers
  const rp = ctx.replayResult;
  li = h("li");
  li.appendChild(h("h4", null, "Tree outputs → raw score → probability → calibration"));
  if (!ml || !ml.available) {
    li.appendChild(h("p", "dt-dim", "Unavailable — ML inference was not available for this page" + (ml && ml.reason ? ": " + ml.reason : "") + "."));
  } else if (!model || !rp) {
    li.appendChild(note("The per-tree replay could not be produced, so only the recorded values are shown.", true));
    li.appendChild(formula(`recorded raw probability        = ${num(ml.rawProbability, 6)}\nrecorded calibrated probability = ${num(ml.calibratedProbability, 6)}\ncalibration applied            = ${ml.calibrationApplied}`));
  } else if (!ctx.replayVerified) {
    li.appendChild(note("The replay of the stored feature vector did not reproduce the recorded probability, so the per-tree detail is withheld rather than shown inaccurately. Recorded values: raw " + num(ml.rawProbability, 6) + ", calibrated " + num(ml.calibratedProbability, 6) + ".", true));
  } else {
    li.appendChild(h("p", null, "Using the recorded feature vector and the shipped model file, the 120 tree outputs add up as follows (the replay reproduces the recorded probabilities, shown in the check below):"));
    li.appendChild(formula(mlFormulaText(ml, model, ml.calibrationApplied ? meta && meta.calibration : null, rp)));
    li.appendChild(h("p", "dt-dim", `Check: recorded raw probability ${num(ml.rawProbability, 6)} · replayed ${rp.p.toFixed(6)} · recorded calibrated ${num(ml.calibratedProbability, 6)} · calibration applied: ${ml.calibrationApplied ? "yes" : "no"}.`));
    if (ml.calibrationApplied) li.appendChild(note("As implemented (js/mlModel.js applyPlatt and metadata.json), the Platt sigmoid is applied to the raw model PROBABILITY, i.e. 1/(1+e^−(w·p_raw + b)); this page shows that exact formula."));
  }
  steps.appendChild(li);
  // 8 contribution
  li = h("li");
  li.appendChild(h("h4", null, "How the ML probability enters the overall assessment"));
  const wml = record.risk && record.risk.breakdown && record.risk.breakdown.weights_used ? record.risk.breakdown.weights_used.ml : null;
  if (ml && ml.available && record.risk) {
    const s = record.risk.breakdown.ml.score;
    li.appendChild(h("p", null, "The risk engine uses the calibrated probability (phishingProbability) × 100 as the ML category score, then multiplies it by the ML weight:"));
    li.appendChild(formula(`ML category score = calibrated probability × 100 = ${s.toFixed(2)}\nML points = ${s.toFixed(2)} / 100 × ${wml} = ${(s / 100 * wml).toFixed(2)} of a maximum ${wml}`));
  } else {
    li.appendChild(h("p", "dt-dim", "Unavailable — ML contributes exactly 0 points when unavailable; its weight is not redistributed to other categories."));
  }
  li.appendChild(h("p", null, "Distinguish the layers: (1) model prediction = the probabilities above; (2) risk-engine decision = weighted sum of all categories plus the corroboration rules. The probability is never used as the final score."));
  steps.appendChild(li);
  c.appendChild(steps);

  // per-tree detail
  if (rp && ctx.replayVerified && model) {
    const names = model.feature_names;
    const mk = (t) => ({ cells: [`#${t.index + 1}`, t.value.toFixed(5), t.cumulative.toFixed(5), t.path.map((s) => `${names[s.fi]} = ${s.value} ${s.left ? "≤" : ">"} ${s.thr}`).join("  →  ")] });
    const sorted = [...rp.trees].sort((a, b) => b.value - a.value);
    const top = sorted.slice(0, 5), bot = sorted.slice(-5).reverse();
    c.appendChild(details("Largest tree outputs for this URL (raw leaf values and the split tests passed)",
      h("p", "dt-dim", "Tree outputs that pushed the raw score up the most / down the most. The “tests passed” column is the exact path this URL took through that tree. This describes the model's arithmetic for this URL; it is not a claim that one feature “caused” the verdict."),
      h("h3", null, "Highest positive leaf values"),
      table(["Tree", "Leaf value", "Cumulative raw score", "Split tests passed (feature = value vs threshold)"], top.map(mk), { numCols: [1, 2] }),
      h("h3", null, "Most negative leaf values"),
      table(["Tree", "Leaf value", "Cumulative raw score", "Split tests passed (feature = value vs threshold)"], bot.map(mk), { numCols: [1, 2] })));
    c.appendChild(details("All 120 tree outputs",
      table(["Tree", "Leaf value", "Cumulative raw score", "Split tests passed"], rp.trees.map(mk), { numCols: [1, 2] })));
  }
  // reported metrics
  if (meta && meta.test_set_metrics) {
    const m = meta.test_set_metrics;
    c.appendChild(details("Model quality as reported in model/metadata.json (general, not specific to this page)",
      table(["Metric (held-out, domain-disjoint test split)", "Value"], [
        { cells: ["Accuracy", pct(m.accuracy)] }, { cells: ["Precision", pct(m.precision)] }, { cells: ["Recall", pct(m.recall)] },
        { cells: ["F1 score", num(m.f1_score, 4)] }, { cells: ["ROC AUC", num(m.roc_auc, 4)] },
        { cells: ["False-positive rate", pct(m.false_positive_rate)] }, { cells: ["False-negative rate", pct(m.false_negative_rate)] },
      ]),
      note("These figures come from the training pipeline's own evaluation and are copied from metadata.json; this extension does not re-measure them. metadata.json does not state which probability cut-off they were computed at.")));
  }
  return c;
}

// ---------------------------------------------------------------------------
// 5. Risk calculation & thresholds
const CONDITIONS = [
  { key: "credentialHarvestCombo", name: "Credential harvesting", rule: "DOM scan found a password / one-time-code / payment field AND a form that submits to a different domain. This one directly observed pattern qualifies on its own (the only single-category exception).", rows: ["credential-analysis", "dom-analysis"] },
  { key: "brandPlusMlCombo", name: "Brand impersonation + ML", rule: "ML category score ≥ 50 AND exact brand-name impersonation found in the URL.", rows: ["ml-model", "brand-impersonation"] },
  { key: "newDomainMlUrlCombo", name: "New domain + ML + URL evidence", rule: "Domain score ≥ 50 (registered under 30 days ago) AND ML score ≥ 50 AND URL-heuristics score ≥ 30.", rows: ["domain-registration", "ml-model", "url-lexical", "url-obfuscation", "brand-impersonation", "homoglyph"] },
  { key: "strongMlPlusUrlOrDomainCombo", name: "Strong ML + URL/domain evidence", rule: "ML score ≥ 90 AND (URL-heuristics score ≥ 50 OR domain score ≥ 50) AND the domain is not verified as established (age checked and 365+ days).", rows: ["ml-model", "url-lexical", "url-obfuscation", "brand-impersonation", "homoglyph", "domain-registration"] },
  { key: "redirectBrandCredentialCombo", name: "Suspicious redirect + brand + credentials", rule: "Suspicious redirect pattern AND brand impersonation AND (credential-harvest pattern OR a password field).", rows: ["redirect-chain", "brand-impersonation", "credential-analysis"] },
  { key: "redirectDowngradeCredentialCombo", name: "HTTPS→HTTP downgrade + password field", rule: "Redirect chain downgraded from HTTPS to HTTP AND the page has a password field.", rows: ["redirect-chain", "credential-analysis"] },
  { key: "typosquatCredentialCombo", name: "Typosquatting + credential behavior", rule: "Typosquatting detected AND (credential-harvest pattern OR (password field AND DOM score ≥ 20)).", rows: ["brand-impersonation", "credential-analysis"] },
  { key: "homoglyphCredentialCombo", name: "Homoglyph impersonation + credential behavior", rule: "Homoglyph brand impersonation detected AND (credential-harvest pattern OR (password field AND DOM score ≥ 20)).", rows: ["homoglyph", "credential-analysis"] },
  { key: "multiFieldDomainCombo", name: "Multiple sensitive field types + impersonation", rule: "Two or more different sensitive field types (password, one-time-code, payment) on the page AND typosquatting, homoglyph or brand impersonation.", rows: ["credential-analysis", "brand-impersonation", "homoglyph"] },
];

function elevatedCategories(cats) {
  return cats.filter((x) => x.available && x.score >= ENGINE.ELEVATED);
}

function conditionRows(risk, cats) {
  const co = (risk.breakdown && risk.breakdown.corroboration) || {};
  const rows = CONDITIONS.map((c) => ({ ...c, met: !!co[c.key] }));
  const elev = elevatedCategories(cats);
  rows.push({ key: "elevatedCount", name: "Two independent elevated categories", rule: `At least 2 of the 5 weighted categories (ML, URL heuristics, DOM, Domain, DNS) must each be available and score ≥ ${ENGINE.ELEVATED}. (Redirect evidence is deliberately excluded from this count.)`, met: typeof co.elevatedCount === "number" && co.elevatedCount >= 2, rows: [], observed: `engine elevatedCount = ${co.elevatedCount}${elev.length ? " (" + elev.map((e) => `${e.label} ${Math.round(e.score)}`).join(", ") + ")" : ""}` });
  return rows;
}

const SCORING_RULES = [
  ["URL Heuristics (max 15 pts; internal 0–100)", [
    "Raw IP address as host +25 (+10 if also suspicious keyword wording, +5 if unusual port)",
    "'@' in the URL +25", "TLD commonly abused for throwaway domains +15", "Link-shortening service +10",
    "Suspicious keywords in URL: 1 hit 0, 2 hits +10, 3 hits +25, 4+ hits +30",
    "Subdomain chain ≥ 4 levels +10; hostname label ≥ 30 chars +5; hostname ≥ 50% digits +8",
    "Brand impersonation (brand name in hostname / spelled across hyphen / deceptive suffix / brand in path) +35",
    "Typosquatting of a known brand +25 (only when no exact brand impersonation)",
    "Mixed-script hostname +20, or Punycode hostname +15; homoglyph brand impersonation +30",
    "URL parameter redirecting to a different domain +15",
    "URL-complexity family, capped at +20 in total: hostname entropy > 4.3 (+10), URL > 200 chars (+5), ≥ 8 query parameters (+5), heavy percent-encoding (+10), repeated path segment (+5)",
  ]],
  ["DOM Analysis (max 30 pts)", [
    "Sensitive field + form submitting to a different domain: +55, +63 or +70 (by number of sensitive field types)",
    "Sensitive field with unusual/missing form target +20; sensitive field with ordinary form +6; cross-origin form without password +5",
    "Weak signals counted only when corroborated by other real evidence: hidden iframes +15, > 2 cross-origin iframes +8, invisible overlay/behavior flags +12",
    "Hidden/off-screen credential fields +20 (stricter corroboration required)",
  ]],
  ["Domain Intelligence (max 10 pts)", ["Registered < 7 days: 70; < 30 days: 50; < 90 days: 25; < 365 days: 8; 365+ days: 0. Lookup unavailable: 0 points (not “safe”)."]],
  ["DNS Analysis (max 5 pts)", ["Domain does not resolve: 40; unusually short TTL (< 120 s): 15; otherwise 0."]],
  ["Redirect chain (NO weight — corroboration only)", ["3+ hostname changes +25 (2 changes +12); registrable domain changed +8; HTTPS→HTTP downgrade +30. Never added to the weighted sum."]],
];

function sectionCalc(ctx) {
  const { record } = ctx;
  const risk = record.risk;
  const c = card("sec-calc", "5", "Risk Score Calculation, Thresholds & Corroboration", "How PhishGuard turns evidence into a 0–100 score and a SAFE / SUSPICIOUS / HIGH_RISK verdict, taken from js/riskEngine.js.");
  if (!risk) { c.appendChild(note("Risk assessment not yet available.")); return c; }
  const cats = buildCats(risk);
  const w = risk.breakdown.weights_used || {};
  const wsum = cats.reduce((a, x) => a + (x.weight || 0), 0);

  c.appendChild(h("h3", null, "What the score represents"));
  c.appendChild(h("p", null, "The risk score is a 0–100 measure of how much independent phishing evidence PhishGuard gathered for this page (higher = more evidence). The maximum is 100. It is a fixed-budget sum, not a probability."));
  c.appendChild(formula("weighted score = Σ  ( category_score / 100 × category_weight )\n\ncategories: ML · DOM · URL heuristics · Domain · DNS     (each category_score is 0–100)"));
  c.appendChild(table(["Category", "Weight (max points)", "Role"], [
    { cells: ["ML Model", String(w.ml), "Calibrated phishing probability × 100"] },
    { cells: ["DOM Analysis", String(w.dom), "Forms, credential fields, iframes, overlays on the live page"] },
    { cells: ["URL Heuristics", String(w.urlHeuristics), "Rule-based URL checks (IP, brand, typosquatting, keywords…)"] },
    { cells: ["Domain Intelligence", String(w.domain), "Domain age from RDAP"] },
    { cells: ["DNS Analysis", String(w.dns), "Resolution and TTL via DNS-over-HTTPS"] },
    { cells: [h("b", null, "Total"), h("b", null, String(wsum)), "Redirect-chain evidence has no weight and adds nothing to this sum"] },
  ], { numCols: [1] }));
  c.appendChild(note("Fixed weights, no renormalisation: an unavailable category contributes exactly 0 points and its weight is NOT given to other categories."));

  c.appendChild(h("h3", null, "Numerical risk-score thresholds"));
  c.appendChild(table(["Score range", "Zone", "Meaning"], [
    { cells: [`0 – ${THRESHOLDS.safeMax}`, pill("no", "SAFE"), `Score ≤ safeMax (${THRESHOLDS.safeMax}) — little or no corroborated evidence`] },
    { cells: [`${THRESHOLDS.safeMax + 1} – ${THRESHOLDS.suspiciousMax}`, pill("warn", "SUSPICIOUS"), `Above safeMax and at most suspiciousMax (${THRESHOLDS.suspiciousMax}) — warning badge, no blocking`] },
    { cells: [`${THRESHOLDS.suspiciousMax + 1} – 100`, pill("yes", "HIGH RISK zone"), `A score of ${THRESHOLDS.suspiciousMax + 1} or more is the HIGH_RISK zone, but the verdict additionally depends on the corroboration rules below`] },
  ]));

  c.appendChild(h("h3", null, "The additional corroboration conditions (separate from the numbers)"));
  c.appendChild(h("p", null, `HIGH_RISK is decided by the explicit corroboration policy (qualifiesForHighRisk). It is satisfied when ANY ONE of the ${CONDITIONS.length + 1} conditions below is true. A category counts as “elevated” at ${ENGINE.ELEVATED}+ (on its own 0–100 scale).`));
  const condRows = conditionRows(risk, cats).map((r) => ({ cls: r.met ? "met" : "", cells: [r.name, r.rule, r.met ? pill("yes", "Satisfied") : pill("no", "Not satisfied")] }));
  c.appendChild(table(["Condition", "Requirement", "This website"], condRows));

  c.appendChild(h("h3", null, "How the final verdict is chosen (order of evaluation in computeRisk)"));
  const ol = h("ol", "dt-steps");
  const stepsText = [
    ["Corroboration satisfied → HIGH_RISK", `If any corroboration condition is satisfied the verdict is HIGH_RISK and the displayed score is at least ${ENGINE.HIGH_RISK_FLOOR} (raised to ${ENGINE.HIGH_RISK_FLOOR} if the weighted sum is lower).`],
    ["Sum ≥ 60 but no corroboration → SUSPICIOUS", `If the weighted sum reaches ${ENGINE.HIGH_RISK_FLOOR} or more without any corroboration condition, the engine does NOT promote it: the verdict is SUSPICIOUS and the displayed score is capped at ${THRESHOLDS.suspiciousMax}. This is why crossing a numerical threshold alone does not block a website.`],
    [`Sum ${THRESHOLDS.safeMax + 1}–${THRESHOLDS.suspiciousMax} → SUSPICIOUS only if not an isolated signal`, "The page becomes SUSPICIOUS if it has a meaningful URL red flag (URL score ≥ 25), a real DOM finding (DOM score ≥ 20), or — unless the domain is verified as established — very high ML (≥ 95) or another independently observed signal (new domain ≥ 50, or a DNS anomaly). Otherwise it stays SAFE with the score capped at " + THRESHOLDS.safeMax + "."],
    [`Sum ≤ ${THRESHOLDS.safeMax} → SAFE unless two weak signals agree`, `If at least two independent weak signals were genuinely observed (and the domain is not verified as established) the verdict is SUSPICIOUS with the score floored at ${THRESHOLDS.safeMax + 1}; otherwise SAFE.`],
  ];
  for (const [t, d] of stepsText) { const li = h("li"); li.appendChild(h("h4", null, t)); li.appendChild(h("p", null, d)); ol.appendChild(li); }
  c.appendChild(ol);
  c.appendChild(note(`Why ML alone cannot block: the ML category is capped at ${w.ml} points, URL heuristics at ${w.urlHeuristics}, so ML + URL together reach at most ${w.ml + w.urlHeuristics} points — below ${ENGINE.HIGH_RISK_FLOOR} — and none of the corroboration conditions is satisfied by an ML score alone.`));
  c.appendChild(details("How each category's 0–100 score is built (reference from js/riskEngine.js)",
    ...SCORING_RULES.flatMap(([t, items]) => {
      const ul = h("ul", "dt-list");
      items.forEach((i) => ul.appendChild(h("li", null, i)));
      return [h("h3", null, t), ul];
    }),
    note("Per-check points are on each category's internal 0–100 scale and are capped at 100 before the weight is applied. HTTPS is not scored in either direction.")));
  return c;
}

// ---------------------------------------------------------------------------
// 6. Category contribution graph (Graph 2)
function barRow(label, rightText, pctFill, cls, ticks, ghostPct) {
  const wrap = h("div");
  const lab = h("div", "dt-bar-label");
  lab.appendChild(h("b", null, label));
  lab.appendChild(h("span", "dt-dim", rightText));
  wrap.appendChild(lab);
  const tr = h("div", "dt-bar-track");
  if (typeof ghostPct === "number") { const g = h("div", "dt-bar-ghost"); g.style.width = ghostPct + "%"; tr.appendChild(g); }
  if (typeof pctFill === "number") { const f = h("div", "dt-bar-fill " + cls); f.style.width = clamp(pctFill, 0, 100) + "%"; tr.appendChild(f); }
  for (const t of ticks || []) { const k = h("div", "dt-tick"); k.style.left = t.at + "%"; tr.appendChild(k); }
  wrap.appendChild(tr);
  if (ticks && ticks.length) {
    const tl = h("div", "dt-tick-labels");
    for (const t of ticks) { const s = h("span", null, t.label); s.style.left = t.at + "%"; tl.appendChild(s); }
    wrap.appendChild(tl);
  }
  return wrap;
}

function sectionContrib(ctx) {
  const risk = ctx.record.risk;
  const c = card("sec-contrib", "6", "Security Category Contribution (Graph 2)", "Raw category scores versus their weighted contribution to the final score, taken from the risk engine's breakdown.");
  if (!risk) { c.appendChild(note("Risk assessment not yet available.")); return c; }
  const cats = buildCats(risk);
  const bd = risk.breakdown;
  const g = h("div", "dt-grid-2");

  const left = h("div");
  left.appendChild(h("h3", null, "A. Raw category score (0–100)"));
  const bars = h("div", "dt-bars");
  for (const x of cats) {
    bars.appendChild(x.available
      ? barRow(x.label, `${x.score.toFixed(x.key === "ml" ? 1 : 0)} / 100`, x.score, x.cls, [{ at: ENGINE.ELEVATED, label: "50" }])
      : barRow(x.label, "Unavailable — contributes 0", null, x.cls, []));
  }
  const rd = bd.redirect;
  bars.appendChild(rd && rd.available ? barRow("Redirect chain (not weighted)", `${rd.score} / 100`, rd.score, "dns", [{ at: ENGINE.ELEVATED, label: "50" }]) : barRow("Redirect chain (not weighted)", "No redirect chain recorded", null, "dns", []));
  left.appendChild(bars);
  left.appendChild(h("div", "dt-legend", `Tick at ${ENGINE.ELEVATED} = the “elevated” level used by the corroboration rules.`));

  const right = h("div");
  right.appendChild(h("h3", null, "B. Weighted contribution (points)"));
  const bars2 = h("div", "dt-bars");
  for (const x of cats) {
    const maxW = x.weight || 0;
    bars2.appendChild(x.available
      ? barRow(x.label, `${x.points.toFixed(2)} of ${maxW} pts (${x.score.toFixed(x.key === "ml" ? 1 : 0)}% × ${maxW}%)`, maxW ? (x.points / maxW) * 100 : 0, x.cls, [], 100)
      : barRow(x.label, `0 of ${maxW} pts — Unavailable (weight not redistributed)`, 0, x.cls, [], 100));
  }
  right.appendChild(bars2);
  right.appendChild(h("div", "dt-legend", "Each bar is scaled to its own category budget (dashed outline = maximum points for that category)."));
  g.appendChild(left); g.appendChild(right);
  c.appendChild(g);

  const total = cats.reduce((a, x) => a + x.points, 0);
  c.appendChild(table(["Category", "Raw score", "Weight", "Weighted points"], [
    ...cats.map((x) => ({ cells: [x.label, x.available ? x.score.toFixed(x.key === "ml" ? 2 : 0) : "Unavailable", String(x.weight), x.available ? x.points.toFixed(2) : "0 (unavailable)"] })),
    { cells: [h("b", null, "Weighted sum (derived)"), "", "100", h("b", null, total.toFixed(2))] },
    { cells: [h("b", null, "Final displayed score (engine)"), "", "", h("b", null, String(risk.riskScore))] },
  ], { numCols: [1, 2, 3] }));
  c.appendChild(note("Weighted points are calculated here as category score × weight ÷ 100 from the engine's breakdown values (non-ML category scores are stored rounded to whole numbers, so the derived sum may differ from the engine's internal sum by a fraction of a point). Scores are not redistributed or rescaled. " + adjustmentNote(risk, cats)));
  return c;
}

// ---------------------------------------------------------------------------
// 7. ML graph (Graph 3)
function lineChart(opts) {
  const { w = 560, hgt = 300, pts, xLabel, yLabel, xMin, xMax, yMin, yMax, marker, xTicks, yTicks, ref } = opts;
  const m = { l: 56, r: 16, t: 14, b: 44 };
  const X = (x) => m.l + ((x - xMin) / (xMax - xMin)) * (w - m.l - m.r);
  const Y = (y) => hgt - m.b - ((y - yMin) / (yMax - yMin)) * (hgt - m.t - m.b);
  const svg = svgEl("svg", { viewBox: `0 0 ${w} ${hgt}`, class: "dt-svg", role: "img", "aria-label": opts.title });
  for (const t of yTicks) { svg.appendChild(svgEl("line", { x1: m.l, x2: w - m.r, y1: Y(t), y2: Y(t), class: "grid" })); svg.appendChild(svgEl("text", { x: m.l - 6, y: Y(t) + 4, "text-anchor": "end" }, t.toFixed(Math.abs(t) < 10 && t % 1 ? 1 : 0))); }
  for (const t of xTicks) { svg.appendChild(svgEl("line", { x1: X(t), x2: X(t), y1: m.t, y2: hgt - m.b, class: "grid" })); svg.appendChild(svgEl("text", { x: X(t), y: hgt - m.b + 16, "text-anchor": "middle" }, String(t))); }
  svg.appendChild(svgEl("line", { x1: m.l, x2: m.l, y1: m.t, y2: hgt - m.b, class: "axis" }));
  svg.appendChild(svgEl("line", { x1: m.l, x2: w - m.r, y1: hgt - m.b, y2: hgt - m.b, class: "axis" }));
  if (typeof ref === "number") svg.appendChild(svgEl("line", { x1: m.l, x2: w - m.r, y1: Y(ref), y2: Y(ref), class: "ref" }));
  svg.appendChild(svgEl("polyline", { points: pts.map(([x, y]) => `${X(x).toFixed(1)},${Y(y).toFixed(1)}`).join(" "), class: opts.curveClass || "curve" }));
  if (marker) {
    svg.appendChild(svgEl("circle", { cx: X(marker.x), cy: Y(marker.y), r: 6, class: "marker" }));
    const right = X(marker.x) > w * 0.6;
    svg.appendChild(svgEl("text", { x: X(marker.x) + (right ? -10 : 10), y: Y(marker.y) - 10, "text-anchor": right ? "end" : "start", class: "t-strong" }, marker.label));
  }
  svg.appendChild(svgEl("text", { x: (m.l + w - m.r) / 2, y: hgt - 6, "text-anchor": "middle" }, xLabel));
  const yl = svgEl("text", { x: 14, y: hgt / 2, "text-anchor": "middle", transform: `rotate(-90 14 ${hgt / 2})` }, yLabel);
  svg.appendChild(yl);
  return svg;
}

function sectionMlGraph(ctx) {
  const { record, modelInfo } = ctx;
  const ml = record.ml;
  const c = card("sec-mlgraph", "7", "ML Model Analysis (Graph 3)", "Raw versus calibrated phishing probability from the recorded ML output.");
  if (!ml || !ml.available) {
    c.appendChild(note("ML prediction unavailable for this page" + (ml && ml.reason ? ": " + ml.reason : "") + ". No probability is shown and none is assumed."));
    return c;
  }
  const raw = ml.rawProbability * 100, cal = ml.calibratedProbability * 100;
  const bars = h("div", "dt-bars");
  const ticks = [35, 50, 60, 90, 95].map((t) => ({ at: t, label: String(t) }));
  bars.appendChild(barRow("Raw model probability (sigmoid of boosted score)", pct(ml.rawProbability), raw, "raw", ticks));
  bars.appendChild(barRow(ml.calibrationApplied ? "Calibrated phishing probability (after Platt scaling) — used by the risk engine" : "Probability used by the risk engine (calibration not applied)", pct(ml.calibratedProbability), cal, "cal", ticks));
  c.appendChild(bars);
  const lg = h("div", "dt-legend");
  lg.appendChild(h("span", null, `Reference ticks are risk-engine levels, not ML decision thresholds: 35 and 60 = wording tiers of the ML card (“low / moderate / high phishing likelihood”); 50 = “elevated” level; ${ENGINE.ML_STRONG} / ${ENGINE.ML_ULTRA} = “strong” / “ultra-high” ML evidence levels used in corroboration.`));
  c.appendChild(lg);
  c.appendChild(note("No ML classification threshold exists in this implementation. js/mlModel.js only reports probabilities and never labels a URL “phishing” or “legitimate”; model/metadata.json states that the probability is one input into the risk engine's evidence fusion. The ticks above therefore must not be read as a model decision boundary."));

  const model = modelInfo && modelInfo.model, meta = modelInfo && modelInfo.meta;
  const rp = ctx.replayResult;
  const g = h("div", "dt-grid-2");
  if (meta && meta.calibration) {
    const cb = meta.calibration;
    const pts = [];
    for (let i = 0; i <= 100; i++) { const p = i / 100; pts.push([p, sigmoid(cb.w * p + cb.b)]); }
    const left = h("div");
    left.appendChild(h("h3", null, "Platt calibration curve"));
    left.appendChild(lineChart({ title: "Platt calibration curve", pts, xMin: 0, xMax: 1, yMin: 0, yMax: 1, xTicks: [0, 0.25, 0.5, 0.75, 1], yTicks: [0, 0.25, 0.5, 0.75, 1], xLabel: "raw probability", yLabel: "calibrated probability", marker: { x: ml.rawProbability, y: ml.calibratedProbability, label: `raw ${raw.toFixed(1)}% → ${cal.toFixed(1)}%` } }));
    left.appendChild(h("p", "dt-dim", `Curve of p_cal = 1/(1+e^−(${cb.w.toFixed(4)}·p_raw + (${cb.b.toFixed(4)}))) from model/metadata.json; the dot is this page's prediction.`));
    g.appendChild(left);
  }
  if (rp && ctx.replayVerified && model) {
    const pts = [[0, model.init_raw_score], ...rp.trees.map((t, i) => [i + 1, t.cumulative])];
    const ys = pts.map((p) => p[1]);
    const lo = Math.floor(Math.min(...ys, 0) - 0.5), hi = Math.ceil(Math.max(...ys, 0) + 0.5);
    const right = h("div");
    right.appendChild(h("h3", null, "Boosting progression across the trees"));
    const yt = []; const step = Math.max(1, Math.round((hi - lo) / 5)); for (let v = lo; v <= hi; v += step) yt.push(v);
    right.appendChild(lineChart({ title: "Cumulative raw score by tree", pts, xMin: 0, xMax: model.trees.length, yMin: lo, yMax: hi, xTicks: [0, 30, 60, 90, 120].filter((t) => t <= model.trees.length), yTicks: yt, xLabel: "trees added", yLabel: "raw score (log-odds)", curveClass: "curve2", ref: 0, marker: { x: model.trees.length, y: rp.raw, label: `final raw score ${rp.raw.toFixed(3)}` } }));
    right.appendChild(h("p", "dt-dim", "Running value of init_score + learning_rate × Σ tree outputs after each tree, replayed from the recorded feature vector. Dashed line = raw score 0 (probability 50%)."));
    g.appendChild(right);
  }
  c.appendChild(g);
  c.appendChild(table(["Quantity", "Value"], [
    { cells: ["Raw probability (model output)", pct(ml.rawProbability, 3)] },
    { cells: ["Calibrated phishing probability", pct(ml.calibratedProbability, 3)] },
    { cells: ["Calibration applied", ml.calibrationApplied ? "Yes (Platt sigmoid)" : "No"] },
    { cells: ["Value used by risk engine", `${pct(ml.phishingProbability, 3)} → ML category score ${(ml.phishingProbability * 100).toFixed(2)}`] },
    { cells: ["Model version", ml.modelVersion || "Unavailable"] },
  ]));
  return c;
}

// ---------------------------------------------------------------------------
// 8. Why was this website flagged?
const CAT_OF = {
  "ml-model": "ml", "url-lexical": "urlHeuristics", "url-obfuscation": "urlHeuristics", "homoglyph": "urlHeuristics",
  "brand-impersonation": "urlHeuristics", "domain-registration": "domain", "dns": "dns",
  "dom-analysis": "dom", "credential-analysis": "dom", "js-css-analysis": "dom", "redirect-chain": "redirect",
};
// Nominal fixed values from js/riskEngine.js, matched against the engine's own flag wording.
const RULE_PATTERNS = [
  [/raw IP address instead of a domain/i, "+25"], [/Raw IP-address hostname combined with suspicious keyword/i, "+10"],
  [/Raw IP-address hostname on an unusual port/i, "+5"], [/'@' symbol/i, "+25"], [/commonly abused for throwaway/i, "+15"],
  [/link-shortening service/i, "+10"], [/unusually high character randomness/i, "+10 (URL-complexity family, capped +20 total)"],
  [/contains (\d+) suspicious keywords/i, (m) => (Number(m[1]) >= 4 ? "+30" : Number(m[1]) === 3 ? "+25" : "+10")],
  [/unusually deep subdomain chain/i, "+10"], [/unusually long individual label/i, "+5"], [/consists largely of digits/i, "+8"],
  [/Hostname references|spells out|deceptive ".*"-prefixed suffix|URL path references/i, "+35"],
  [/possible typosquatting/i, "+25"], [/mixes Latin letters/i, "+20"], [/Punycode/i, "+15"], [/possible homograph impersonation/i, "+30"],
  [/URL is unusually long/i, "+5 (URL-complexity family, capped +20 total)"], [/unusually large number of query parameters/i, "+5 (URL-complexity family, capped +20 total)"],
  [/redirects to a different domain/i, "+15"], [/unusually high amount of percent-encoding/i, "+10 (URL-complexity family, capped +20 total)"],
  [/repeats the same segment/i, "+5 (URL-complexity family, capped +20 total)"],
  [/submits sensitive data to a different domain/i, "+55 to +70"], [/unusual or missing form target/i, "+20"],
  [/Page contains a login, one-time-code, or payment form/i, "+6"], [/hidden iframe\(s\) detected/i, "+15 (counted only if corroborated by other evidence)"],
  [/Multiple cross-origin iframes/i, "+8 (counted only if corroborated by other evidence)"], [/overlay/i, "+12 (counted only if corroborated by other evidence)"],
  [/hidden or off-screen credential-type field/i, "+20 (counted only under stricter corroboration)"],
  [/registered less than a week ago/i, "internal 70"], [/registered less than a month ago/i, "internal 50"], [/relatively new/i, "internal 25"],
  [/does not currently resolve/i, "internal 40"], [/short DNS TTL/i, "internal 15"],
  [/changed hostnames (\d+) times/i, "+25 (redirect score; no weight)"], [/downgraded from HTTPS to HTTP/i, "+30 (redirect score; no weight)"],
];
function matchRules(text) {
  const out = [];
  for (const [re, val] of RULE_PATTERNS) {
    const m = String(text || "").match(re);
    if (m) out.push(typeof val === "function" ? val(m) : val);
  }
  return out;
}
const WHY = {
  "ml-model": "A trained model compares the URL's lexical/structural pattern with patterns seen in known phishing and legitimate URLs. A high probability means the URL looks statistically similar to phishing URLs; it is evidence, not proof.",
  "url-lexical": "Phishing URLs are often unusually long, deeply nested in subdomains or made of random-looking text to hide the real destination.",
  "url-obfuscation": "Raw IP hosts, '@' tricks, throwaway TLDs, link shorteners and punycode are used to hide or disguise where a link really leads.",
  "homoglyph": "Look-alike characters from other alphabets let attackers register domains that visually imitate a trusted brand.",
  "domain-registration": "Phishing domains are frequently registered days or weeks before use and abandoned quickly; established domains are less likely to be throw-away infrastructure.",
  "dns": "Domains that do not resolve, or that rotate addresses with very short TTLs, can indicate disposable or fast-changing attack infrastructure (a weak signal, as CDNs also use short TTLs).",
  "ssl-tls": "HTTPS only shows the connection is encrypted; phishing sites can use HTTPS too, so it is shown for information and never scored.",
  "dom-analysis": "Hidden or cross-origin iframes can silently load content from another site inside the page.",
  "credential-analysis": "Phishing pages exist to collect passwords, one-time codes or payment data; a form that sends these to a different domain is the classic harvesting pattern.",
  "brand-impersonation": "Attackers place a trusted brand name in the URL (or a near-spelling of it) so the link looks legitimate while the real domain belongs to someone else.",
  "redirect-chain": "Chains that hop across several hosts, or downgrade from HTTPS to HTTP, can be used to hide the final destination (common legitimate redirects are not penalised).",
  "js-css-analysis": "Invisible full-page overlays can trick users into clicking something other than what they see.",
  "external-resources": "Externally hosted scripts are normal on the web; shown for information only.",
};
const STATUS_ORDER = { detected: 0, suspicious: 1, info: 2, unavailable: 3, clean: 4 };

function whyItem(row, cats, bd) {
  const item = h("div", "dt-why-item " + row.status);
  const head = h("div", "dt-why-head");
  head.appendChild(h("span", null, row.label + (row.subtitle ? " — " + row.subtitle : "")));
  const stLabel = { detected: "Detected", suspicious: "Suspicious", info: "Informational", unavailable: "Unavailable", clean: "Checked — clean" }[row.status] || row.status;
  head.appendChild(pill(row.status === "detected" ? "yes" : row.status === "suspicious" ? "warn" : row.status === "clean" ? "no" : "na", stLabel));
  item.appendChild(head);
  const line = (k, v) => { const r = h("div", "dt-why-row"); r.appendChild(h("span", "k", k)); r.appendChild(document.createTextNode(v)); item.appendChild(r); };
  line("Detected value / status:", row.text);

  const catKey = CAT_OF[row.key];
  const cat = cats.find((x) => x.key === catKey);
  const rules = row.key === "ml-model" ? [] : matchRules(row.text);
  let contributes;
  if (row.status === "unavailable") contributes = "Unknown — no evidence was obtained, so it contributes 0 points (not assumed safe, not assumed malicious).";
  else if (row.key === "ssl-tls" || row.key === "external-resources") contributes = "No — informational only; never scored as risk evidence.";
  else if (row.key === "ml-model") contributes = cat && cat.available ? `Yes — the ML probability always feeds the score: ${cat.points.toFixed(2)} of ${cat.weight} points.` : "No — ML unavailable.";
  else if (rules.length) contributes = "Yes — this finding is part of the " + (cat ? cat.label : "Redirect chain") + " evidence.";
  else if (row.status === "clean") contributes = "No — checked, nothing found.";
  else contributes = "Shown as evidence, but the engine does not attach a fixed score to this wording (see the category total below).";
  line("Contributes to risk assessment:", contributes);

  if (rules.length) line("Rule value (nominal, internal 0–100):", rules.join("; "));
  if (row.status === "detected" || row.status === "suspicious" || (row.status === "info" && rules.length) || row.key === "ml-model") {
    if (WHY[row.key] && !(row.key === "ml-model" && row.status === "clean")) line("Why this can indicate phishing:", WHY[row.key]);
  }
  if (row.status !== "unavailable" && row.key !== "ssl-tls" && row.key !== "external-resources") {
    if (catKey === "redirect") {
      const r = bd.redirect;
      line("How it contributed:", `Redirect evidence has no weight: it adds 0 points to the weighted sum${r && r.available ? ` (its own score is ${r.score}/100)` : ""} and can only take part in the corroboration rules in section 5.`);
    } else if (cat) {
      line("How it contributed:", cat.available
        ? `${cat.label} category score ${cat.score.toFixed(cat.key === "ml" ? 1 : 0)}/100 × weight ${cat.weight}% = ${cat.points.toFixed(2)} of ${cat.weight} points (the category score combines all of its checks; per-check points are not exported by the engine).`
        : `${cat.label} is unavailable and adds 0 points.`);
    }
  }
  return item;
}

function sectionWhy(ctx) {
  const { record } = ctx;
  const risk = record.risk;
  const c = card("sec-why", "8", "Why Was This Website Flagged?", "Each criterion PhishGuard implements, with this website's actual result and how it fed the decision.");
  if (!risk) { c.appendChild(note("Risk assessment not yet available.")); return c; }
  const cats = buildCats(risk);
  const rows = (risk.securityAnalysis || []).map((r, i) => ({ r, i }));
  const flagged = rows.filter(({ r }) => r.status === "detected" || r.status === "suspicious").map(({ r }) => r);
  const co = (risk.breakdown && risk.breakdown.corroboration) || {};
  const satisfied = conditionRows(risk, cats).filter((x) => x.met);

  // summary
  const summary = h("div", "dt-outcome " + (risk.verdict === "HIGH_RISK" ? "blocked" : risk.verdict === "SUSPICIOUS" ? "notblocked" : "clear"));
  summary.appendChild(h("div", "dt-outcome-title", `Verdict: ${VERDICT_LABEL[risk.verdict]} (score ${risk.riskScore}/100)`));
  if (flagged.length || satisfied.length) {
    const ul = h("ul", "dt-list");
    flagged.forEach((r) => ul.appendChild(h("li", null, `${r.label}: ${r.text}`)));
    satisfied.forEach((s) => ul.appendChild(h("li", null, `Corroboration rule satisfied — ${s.name}`)));
    summary.appendChild(h("p", null, "Main findings:"));
    summary.appendChild(ul);
  } else if (risk.verdict === "SAFE") {
    summary.appendChild(h("p", null, "No criterion was detected or flagged as suspicious; this website was not flagged. The list below shows what was checked."));
  } else {
    summary.appendChild(h("p", null, "No single criterion carries a detected/suspicious status; the verdict came from the combined evidence shown below (for example several lower-level signals together)."));
  }
  const mlRow = (risk.securityAnalysis || []).find((r) => r.key === "ml-model");
  if (mlRow && mlRow.status !== "unavailable") summary.appendChild(h("p", "dt-dim", `ML phishing prediction: ${mlRow.text}${record.ml && record.ml.available ? " (" + pct(record.ml.calibratedProbability, 1) + ")" : ""} — one input among several.`));
  c.appendChild(summary);

  const sorted = [...rows].sort((a, b) => (STATUS_ORDER[a.r.status] - STATUS_ORDER[b.r.status]) || (a.i - b.i)).map((x) => x.r);
  const list = h("div", "dt-why");
  for (const r of sorted) list.appendChild(whyItem(r, cats, risk.breakdown));
  c.appendChild(list);
  c.appendChild(note("Criteria the engine does not implement (for example external threat-intelligence reputation, screenshot analysis or OCR) are not part of PhishGuard and are not listed. “Unavailable” always means the evidence could not be obtained, never that the site is safe."));
  return c;
}

// ---------------------------------------------------------------------------
// 9. Website blocking decision
function sectionBlock(ctx) {
  const { record, proceeded } = ctx;
  const risk = record.risk;
  const c = card("sec-block", "9", "Website Blocking Decision", "What PhishGuard did with this verdict and exactly which rules produced it (js/riskEngine.js and background.js).");
  if (!risk) { c.appendChild(note("Risk assessment not yet available.")); return c; }
  const cats = buildCats(risk);
  const w = risk.breakdown.weights_used || {};
  const conds = conditionRows(risk, cats);
  const met = conds.filter((x) => x.met);
  const rowsByKey = Object.fromEntries((risk.securityAnalysis || []).map((r) => [r.key, r]));

  const out = h("div", "dt-outcome");
  if (risk.verdict === "HIGH_RISK") {
    out.classList.add("blocked");
    const fromSnap = ctx.source === "blocked-snapshot";
    out.appendChild(h("div", "dt-outcome-title", fromSnap ? "HIGH RISK — BLOCKED: this tab is showing PhishGuard's warning page" : proceeded ? "HIGH RISK — blocking warning was issued; the user chose “Proceed anyway”" : "HIGH RISK — PhishGuard blocks this page with its warning page"));
    out.appendChild(h("p", null, fromSnap
      ? "background.js redirected the tab to PhishGuard's warning page (warning.html) because the verdict is HIGH_RISK. The website itself has not been loaded in this tab; the analysis shown here is the copy saved at the moment of blocking."
      : proceeded
      ? "For HIGH_RISK verdicts, background.js redirects the tab to PhishGuard's warning page (warning.html). The user then selected “Proceed anyway”, so this tab/URL pair is allowed through and is shown in the browser. The verdict itself is unchanged."
      : "For HIGH_RISK verdicts, background.js redirects the tab to PhishGuard's warning page (warning.html), offering “Go back to safety” or “Proceed anyway”. If this tab is still on the website, the redirect is happening or has just occurred."));
  } else if (risk.verdict === "SUSPICIOUS") {
    out.classList.add("notblocked");
    out.appendChild(h("div", "dt-outcome-title", "SUSPICIOUS — NOT blocked"));
    out.appendChild(h("p", null, "background.js only redirects to the warning page for HIGH_RISK. A SUSPICIOUS verdict puts a “!” badge on the PhishGuard icon and a warning in the popup, but the page loads normally."));
  } else {
    out.classList.add("clear");
    out.appendChild(h("div", "dt-outcome-title", "SAFE — not flagged and not blocked"));
    out.appendChild(h("p", null, "The verdict is below the SUSPICIOUS level; no badge warning and no blocking."));
  }
  c.appendChild(out);

  c.appendChild(h("h3", null, "Numerical score vs corroboration"));
  c.appendChild(h("p", null, `Final score: ${risk.riskScore}/100 (${risk.riskScore >= ENGINE.HIGH_RISK_FLOOR ? "in" : "below"} the HIGH RISK zone of ${ENGINE.HIGH_RISK_FLOOR}+). Corroboration conditions satisfied: ${met.length} of ${conds.length}.`));
  if (risk.verdict === "HIGH_RISK") {
    c.appendChild(h("p", null, "HIGH_RISK was assigned because at least one corroboration condition was satisfied — not merely because of the number. The score was then set to at least " + ENGINE.HIGH_RISK_FLOOR + " so the number and the verdict agree. " + adjustmentNote(risk, cats)));
  } else if (risk.verdict === "SUSPICIOUS") {
    c.appendChild(h("p", null, "No corroboration condition was satisfied, which is why this website is SUSPICIOUS and not HIGH_RISK, whatever the numerical score. " + adjustmentNote(risk, cats)));
  } else {
    c.appendChild(h("p", null, "No corroboration condition was satisfied and the evidence did not reach the SUSPICIOUS rules. " + adjustmentNote(risk, cats)));
  }

  c.appendChild(h("h3", null, "Blocking-rule conditions for this website"));
  c.appendChild(table(["Condition", "Requirement", "Result", "Evidence observed"], conds.map((r) => ({
    cls: r.met ? "met" : "",
    cells: [r.name, r.rule, r.met ? pill("yes", "Satisfied") : pill("no", "Not satisfied"),
      r.observed || (r.rows || []).map((k) => rowsByKey[k]).filter(Boolean).map((x) => `${x.label}: ${x.text}`).join(" • ") || "—"],
  }))));

  if (met.length) {
    c.appendChild(h("h3", null, "Signals responsible for the " + (risk.verdict === "HIGH_RISK" ? "blocking" : "verdict")));
    const ul = h("ul", "dt-list");
    for (const m of met) {
      const rel = (m.rows || []).map((k) => rowsByKey[k]).filter((x) => x && x.status !== "clean" && x.status !== "unavailable");
      ul.appendChild(h("li", null, `${m.name}${rel.length ? " — " + rel.map((x) => `${x.label}: ${x.text}`).join("; ") : m.observed ? " — " + m.observed : ""}`));
    }
    c.appendChild(ul);
  }

  c.appendChild(h("h3", null, "Why the ML prediction alone is not enough"));
  const mlc = cats[0];
  c.appendChild(h("p", null, `${mlc.available ? `In this record ML contributed ${mlc.points.toFixed(2)} points (score ${mlc.score.toFixed(1)}).` : "ML was unavailable for this record (0 points)."} The ML category can contribute at most ${w.ml} points and, together with the URL heuristics (max ${w.urlHeuristics}), at most ${w.ml + w.urlHeuristics} — below ${ENGINE.HIGH_RISK_FLOOR}. Every HIGH_RISK corroboration condition that involves ML also requires separate non-ML evidence (brand impersonation, a new domain with URL evidence, or elevated URL/domain scores), and the remaining conditions do not use ML at all.`));

  if (risk.verdict === "SUSPICIOUS" || risk.verdict === "SAFE") {
    c.appendChild(h("h3", null, "Where the evidence stood against the SUSPICIOUS rules (reference)"));
    const get = (k) => cats.find((x) => x.key === k);
    const fmt = (x) => (x.available ? x.score.toFixed(x.key === "ml" ? 1 : 0) : "Unavailable");
    c.appendChild(table(["Rule (from qualifiesForSuspicious / combined-weak-evidence)", "Observed"], [
      { cells: ["URL heuristics score ≥ " + ENGINE.URL_MEANINGFUL, fmt(get("urlHeuristics"))] },
      { cells: ["DOM score ≥ " + ENGINE.DOM_MEANINGFUL + " (a real finding, not just a login form)", fmt(get("dom"))] },
      { cells: ["ML score ≥ " + ENGINE.ML_ULTRA + " (ultra-high, only if the domain is not verified established)", fmt(get("ml"))] },
      { cells: ["Domain score ≥ " + ENGINE.ELEVATED + " (registered under 30 days)", fmt(get("domain"))] },
      { cells: ["DNS anomaly (DNS score > 0)", fmt(get("dns"))] },
      { cells: ["Redirect evidence (suspicious pattern)", risk.breakdown.redirect && risk.breakdown.redirect.available ? `redirect score ${risk.breakdown.redirect.score}` : "No redirect chain recorded"] },
    ]));
    c.appendChild(note("The engine does not export which individual SUSPICIOUS rule fired, so this table lists the observed values next to each rule rather than claiming one rule was the cause. A domain verified as established (age checked, 365+ days) switches several of these rules off."));
  }
  c.appendChild(note("Warning-page behaviour is unchanged: “Go back to safety” and “Proceed anyway” work exactly as before. For a blocked site this page can be opened from the warning page (“View Full Security Analysis”) without visiting the website.", false));
  return c;
}

// ---------------------------------------------------------------------------
// 10. Page facts & technical info
function kvTable(obj, skip = []) {
  const rows = [];
  for (const [k, v] of Object.entries(obj || {})) {
    if (skip.includes(k) || k.startsWith("_")) continue;
    let s;
    if (v === null || v === undefined) s = "Unavailable";
    else if (Array.isArray(v)) s = v.length ? v.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ") : "(none)";
    else if (typeof v === "object") s = JSON.stringify(v);
    else s = String(v);
    if (s.length > 400) s = s.slice(0, 400) + "…";
    rows.push({ cells: [k, s] });
  }
  return rows.length ? table(["Field", "Value"], rows) : h("p", "dt-dim", "Unavailable");
}

function sectionFacts(ctx) {
  const { record } = ctx;
  const risk = record.risk;
  const c = card("sec-facts", "10", "Page Facts & Additional Technical Information", "The remaining data recorded for this page.");
  c.appendChild(h("h3", null, "Page facts (not scored as risk evidence)"));
  const facts = (risk && risk.informational) || [];
  if (facts.length) { const ul = h("ul", "dt-list"); facts.forEach((f) => { const li = h("li"); li.appendChild(document.createTextNode(f.label + ": ")); li.appendChild(h("b", null, f.value)); ul.appendChild(li); }); c.appendChild(ul); }
  else c.appendChild(h("p", "dt-dim", "Unavailable"));
  c.appendChild(h("h3", null, "Current URL"));
  c.appendChild(box("URL", record.url, true));

  c.appendChild(h("h3", null, "Top evidence list (engine explanation)"));
  const ex = (risk && risk.explanation) || [];
  if (ex.length) { const ul = h("ul", "dt-list"); ex.forEach((e) => ul.appendChild(h("li", null, `[${e.level}] ${e.text}`))); c.appendChild(ul); } else c.appendChild(h("p", "dt-dim", "Unavailable"));

  c.appendChild(details("URL facts", kvTable(record.urlFacts)));
  c.appendChild(details("Domain registration (RDAP)", record.domain && record.domain.available ? kvTable(record.domain) : h("p", "dt-dim", "Unavailable" + (record.domain && record.domain.reason ? " — " + record.domain.reason : ""))));
  const dns = record.dns;
  c.appendChild(details("DNS (DNS-over-HTTPS)", dns && dns.available ? kvTable({ resolvesOk: dns.resolvesOk, minTtl: dns.minTtl, ...(dns.records || {}) }) : h("p", "dt-dim", "Unavailable" + (dns && dns.reason ? " — " + dns.reason : ""))));
  const rd = record.redirect;
  c.appendChild(details("Redirect chain", rd && rd.available ? kvTable(rd) : h("p", "dt-dim", "Unavailable — no redirect chain recorded for this navigation")));
  c.appendChild(details("Webpage (DOM) signals", record.domSignals && record.domSignals.available ? kvTable(record.domSignals) : h("p", "dt-dim", "Unavailable" + (record.domSignals && record.domSignals.reason ? " — " + record.domSignals.reason : " — webpage content not analyzed (yet)"))));
  c.appendChild(h("div", "dt-note", "Analysis scope: URL/ML analysis, live webpage (DOM) analysis, RDAP domain age, DNS-over-HTTPS lookup and redirect-chain tracking. All detection runs locally in the extension except the RDAP and DNS lookups."));
  return c;
}

// ---------------------------------------------------------------------------
// Orchestration
const root = () => document.getElementById("dt-root");
let renderSeq = 0;
let pinnedKey = URL_KEY_PARAM || null;
let lastSig = "";

function showBanner(msg, withSwitch, kind) {
  const b = document.getElementById("dt-banner");
  b.replaceChildren();
  b.classList.toggle("info", kind === "info");
  if (!msg) { b.hidden = true; return; }
  b.hidden = false;
  b.appendChild(document.createTextNode(msg));
  if (withSwitch) {
    const btn = h("button", "dt-btn", "Show the tab's current page instead");
    btn.type = "button";
    btn.addEventListener("click", () => { pinnedKey = null; try { sessionStorage.removeItem(SNAP_KEY); } catch (e) {} lastSig = ""; refresh(true); });
    b.appendChild(btn);
  }
}

async function render(ctx) {
  const my = ++renderSeq;
  const modelInfo = await loadModelInfo();
  if (my !== renderSeq) return; // a newer render superseded this one
  ctx.modelInfo = modelInfo;
  ctx.replayResult = null; ctx.replayVerified = false;
  const ml = ctx.record.ml;
  if (modelInfo && modelInfo.model && ml && ml.available && Array.isArray(ml.featureVector) && ml.featureVector.length === modelInfo.model.feature_names.length) {
    const rp = replay(modelInfo.model, ml.featureVector);
    ctx.replayResult = rp;
    ctx.replayVerified = !!rp && Math.abs(rp.p - ml.rawProbability) < 1e-9;
  }
  const r = root();
  r.replaceChildren();
  const builders = [sectionWebsite, sectionScore, sectionAnalysis, sectionMl, sectionCalc, sectionContrib, sectionMlGraph, sectionWhy, sectionBlock, sectionFacts];
  for (const b of builders) {
    try { r.appendChild(b(ctx)); }
    catch (e) { const s = h("section", "dt-card"); s.appendChild(h("p", null, "This section could not be displayed: " + e.message)); r.appendChild(s); }
  }
  document.getElementById("dt-status").hidden = true;
  const hm = document.getElementById("dt-header-meta");
  hm.replaceChildren();
  hm.appendChild(document.createTextNode(ctx.record.risk ? `${VERDICT_LABEL[ctx.record.risk.verdict]} · ${ctx.record.risk.riskScore}/100` : "Analyzing…"));
}

function setStatus(msg) {
  const s = document.getElementById("dt-status");
  s.hidden = false; s.textContent = msg;
  root().replaceChildren();
  document.getElementById("dt-header-meta").replaceChildren();
}

let refreshSeq = 0;
async function refresh(force) {
  const my = ++refreshSeq;
  const resp = await fetchContext();
  if (my !== refreshSeq) return; // a newer request superseded this response
  const snap = loadSnapshot();

  if (!resp || !resp.record) {
    if (snap) { showBanner("The inspected tab is no longer available (it was closed, or PhishGuard's background worker restarted). Showing the saved snapshot of the analysis this page last received.", false); if (force || lastSig !== "snap") { lastSig = "snap"; await render({ ...snap, proceeded: snap.proceeded }); } }
    else { showBanner(null); setStatus("No analysis is available for this tab. Open the PhishGuard popup on the page you want to inspect and choose “View More Details” again."); }
    return;
  }
  const rec = resp.record;
  const key = await urlFingerprint(rec.url);
  if (my !== refreshSeq) return;
  if (!pinnedKey) pinnedKey = key;
  if (key && pinnedKey && key !== pinnedKey) {
    // The tab has navigated to another page since the popup button was clicked.
    if (snap) { showBanner("The inspected tab has navigated to a different page since this analysis was opened. Showing the saved analysis of the ORIGINAL page — not the page the tab is on now.", true); if (force || lastSig !== "stale") { lastSig = "stale"; await render({ ...snap, proceeded: snap.proceeded }); } }
    else { showBanner("The inspected tab has navigated to a different page since the popup button was clicked, so the requested analysis is no longer available.", true); setStatus("The requested analysis no longer matches the tab's current page."); }
    return;
  }
  if (resp.source === "blocked-snapshot") {
    showBanner("This is the analysis PhishGuard saved at the moment it blocked this page. The tab is still showing the warning page and the website has NOT been visited. Evidence that had not arrived by then (for example webpage, domain or DNS data) is shown as Unavailable.", false, "info");
  } else {
    showBanner(null);
  }
  const sig = `${rec.generation}|${rec.updatedAt}|${resp.proceededAnyway}|${resp.source}`;
  if (!force && sig === lastSig) return;
  lastSig = sig;
  const ctx = { record: rec, proceeded: !!resp.proceededAnyway, source: resp.source || "live" };
  saveSnapshot(ctx);
  await render(ctx);
}

function init() {
  const nav = document.getElementById("dt-nav");
  for (const [id, label] of SECTIONS) { const a = h("a", null, label); a.href = "#" + id; nav.appendChild(a); }
  if (!Number.isFinite(TAB_ID)) { setStatus("No tab was specified. Open this page with “View More Details” in the PhishGuard popup."); return; }
  refresh(true);
  // Evidence (DOM, domain, DNS) may arrive after the popup button was clicked.
  [1500, 4000, 9000].forEach((ms) => setTimeout(() => refresh(false), ms));
  chrome.runtime.onMessage.addListener((m) => { if (m && m.type === "PHISHGUARD_ANALYSIS_UPDATED" && m.tabId === TAB_ID) refresh(false); });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(false); });
}
init();
