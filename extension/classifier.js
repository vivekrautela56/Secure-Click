// extension/classifier.js
// Classifier module for SecureClick extension (ES module)
// Exports: async function classify(url, { useRemoteML = true } = {})

const API_ENDPOINT = "http://127.0.0.1:5000/predict"; // adjust if your API lives elsewhere

const BLACKLIST = new Set(["login-paypa1.com", "secure-appleid-reset.example"]);
const WHITELIST = new Set(["www.google.com", "www.microsoft.com", "github.com"]);

function domainFrom(url) {
  try {
    return new URL(url).hostname;
  } catch (e) {
    return "";
  }
}

function baseDomain(hostname) {
  if (!hostname) return "";
  // remove leading www.
  return hostname.replace(/^www\./i, "").toLowerCase();
}

function heuristicScore(url) {
  let s = 0;
  try {
    if (url.startsWith("http://")) s += 0.2;
    if (/@/.test(url)) s += 0.25;
    if (/-{3,}/.test(url)) s += 0.15;
    if (/https?:\/\/(\d{1,3}\.){3}\d{1,3}/.test(url)) s += 0.4; // IP host
    if (url.length > 120) s += 0.2;
  } catch (e) {
    // swallow
  }
  return Math.min(0.9, s);
}

async function remoteMl(url) {
  try {
    const res = await fetch(API_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    if (!res.ok) throw new Error(`API ${res.status}`);
    const data = await res.json();
    const status = (data.status || "").toString();
    const confidence = typeof data.confidence === "number" ? data.confidence : 0;
    const reason = data.reason || "remote-ml";
    return { status, confidence: Math.min(0.99, Math.max(0, confidence)), reason };
  } catch (e) {
    // return a non-fatal indicator; caller will fallback
    return { status: "Safe", confidence: 0.0, reason: "api_error" };
  }
}

/**
 * classify(url, { useRemoteML = true })
 * returns: { status: "Safe"|"Suspicious"|"Phishing", confidence: 0..1, reason }
 */
export async function classify(url, { useRemoteML = true } = {}) {
  // normalize basic
  const hostname = domainFrom(url);
  const dom = baseDomain(hostname);

  // Whitelist / Blacklist checks (immediate, local)
  if (dom && WHITELIST.has(dom)) {
    return { status: "Safe", confidence: 0.0, reason: "whitelist" };
  }
  if (dom && BLACKLIST.has(dom)) {
    return { status: "Phishing", confidence: 1.0, reason: "blacklist" };
  }

  // heuristic baseline
  const h = heuristicScore(url);

  if (useRemoteML) {
    const ml = await remoteMl(url);
    // If remote gives final label, trust it
    if (["Safe", "Suspicious", "Phishing"].includes(ml.status)) {
      return ml;
    }
    // otherwise blend remote confidence & heuristic
    const blended = Math.min(1, 0.7 * (ml.confidence || 0) + 0.3 * h);
    return {
      status: blended === 1 ? "Phishing" : blended >= 0.5 ? "Suspicious" : "Safe",
      confidence: Number(blended.toFixed(3)),
      reason: "blend(remote-ml,heuristics)"
    };
  } else {
    // local heuristics only
    const blended = h;
    return {
      status: blended === 1 ? "Phishing" : blended >= 0.5 ? "Suspicious" : "Safe",
      confidence: Number(blended.toFixed(3)),
      reason: "heuristics-only"
    };
  }
}
