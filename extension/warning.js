// extension/warning.js
// Module: handles the interstitial warning page for Suspicious URLs

const qs = new URLSearchParams(location.search);
const targetUrl = qs.get('url') ? decodeURIComponent(qs.get('url')) : '';
const confidence = qs.get('c') ? parseFloat(qs.get('c')) : null;

const elUrl = document.getElementById('sc-url');
const elConf = document.getElementById('sc-confidence');
const elProceed = document.getElementById('sc-proceed');
const elBack = document.getElementById('sc-back');
const elNote = document.getElementById('sc-note');
const elGauge = document.getElementById('sc-gauge');

function setTextSafe(node, txt) {
  if (!node) return;
  node.textContent = txt;
}

// Draw a simple semi-circular gauge on canvas
function drawGauge(canvas, value) {
  if (!canvas || typeof value !== 'number') return;
  const ctx = canvas.getContext('2d');
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0,0,w,h);

  const cx = w / 2, cy = h * 0.9, r = Math.min(w, h) * 0.36;
  const start = Math.PI;           // left
  const end = 0;                   // right
  // background arc
  ctx.lineWidth = 14;
  ctx.beginPath();
  ctx.strokeStyle = '#e6e6e6';
  ctx.arc(cx, cy, r, start, end, false);
  ctx.stroke();

  // color segments: green (0-0.5), yellow (0.5-1), red at 1
  const midAngle = start + (Math.PI * (0.5)); // midpoint angle (unused directly)
  // draw colored arc proportional to value
  const angle = start + (Math.PI * (1 - Math.min(1, value)));
  // We'll draw two parts: green up to 0.5, then yellow for 0.5-1
  const val = Math.min(1, Math.max(0, value));
  const greenEnd = start + Math.PI * (1 - Math.min(1, 0.5));
  // draw gradient-like by selecting color by value
  let col = '#3e8e41'; // green
  if (val >= 0.5 && val < 1.0) col = '#c77b28'; // yellow/brown
  if (val >= 1.0) col = '#a12b2b'; // red

  ctx.beginPath();
  ctx.strokeStyle = col;
  ctx.lineWidth = 14;
  ctx.arc(cx, cy, r, start, angle, false);
  ctx.stroke();

  // Needle
  const needleAngle = start + Math.PI * (1 - val);
  const nx = cx + (r - 6) * Math.cos(needleAngle);
  const ny = cy + (r - 6) * Math.sin(needleAngle);
  ctx.beginPath();
  ctx.strokeStyle = "#222";
  ctx.lineWidth = 3;
  ctx.moveTo(cx, cy);
  ctx.lineTo(nx, ny);
  ctx.stroke();

  // center dot
  ctx.beginPath();
  ctx.fillStyle = "#222";
  ctx.arc(cx, cy, 4, 0, Math.PI*2);
  ctx.fill();
}

// disable buttons while processing
function setBusy(on, message) {
  if (elProceed) elProceed.disabled = on;
  if (elBack) elBack.disabled = on;
  if (elNote) elNote.textContent = on ? (message || "Processing...") : "";
}

// Send proceed message to background
async function doProceed() {
  setBusy(true, "Proceeding to the site...");
  try {
    // send runtime message; background will add temporary allow and redirect tab
    chrome.runtime.sendMessage({ type: "PROCEED_TO_URL", url: targetUrl }, (resp) => {
      // callback may be undefined in some contexts; fallback to direct navigation
      // close the interstitial or navigate manually
      try { window.close(); } catch {}
      // If still there, try to navigate directly in the tab as last resort
      setTimeout(() => { if (location.href.includes('warning.html')) location.href = targetUrl; }, 700);
    });
  } catch (e) {
    // if messaging fails (rare), navigate directly
    console.warn("Proceed messaging failed, falling back to direct navigation", e);
    location.href = targetUrl;
  }
}

// Send go-back message to background
async function doGoBack() {
  setBusy(true, "Going back...");
  try {
    chrome.runtime.sendMessage({ type: "GO_BACK" }, (resp) => {
      // background should handle navigation; close interstitial if allowed
      try { window.close(); } catch {}
      setTimeout(() => { if (location.href.includes('warning.html')) location.href = "chrome://newtab/"; }, 700);
    });
  } catch (e) {
    console.warn("GO_BACK messaging failed, navigating to new tab", e);
    location.href = "chrome://newtab/";
  }
}

// init UI
function init() {
  setTextSafe(elUrl, targetUrl || "(unknown)");
  setTextSafe(elConf, (confidence !== null && !isNaN(confidence)) ? `Confidence: ${Number(confidence).toFixed(3)}` : "");

  // draw canvas gauge if present
  if (elGauge && elGauge.tagName === "CANVAS") {
    // adapt canvas size to devicePixelRatio for crispness
    const dpr = window.devicePixelRatio || 1;
    elGauge.width = Math.round(220 * dpr);
    elGauge.height = Math.round(120 * dpr);
    elGauge.style.width = "220px";
    elGauge.style.height = "120px";
    drawGauge(elGauge, (typeof confidence === 'number' && !isNaN(confidence)) ? confidence : 0.0);
  }

  if (elProceed) elProceed.addEventListener('click', doProceed);
  if (elBack) elBack.addEventListener('click', doGoBack);
}

// run when DOM ready
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
// warning.js (module)
// Interstitial shown for "Suspicious" URLs (warning.html expects this script)
(function () {
  // helper to read query params
  function getQueryParam(name) {
    const params = new URLSearchParams(window.location.search);
    return params.get(name);
  }

  function safeText(el, text) {
    if (!el) return;
    el.textContent = text || "";
  }

  // Render UI: url and confidence meter
  const rawUrl = getQueryParam("url") || "";
  const conf = parseFloat(getQueryParam("c") || "0") || 0;

  const urlEl = document.getElementById("u");
  const confEl = document.getElementById("conf");
  const barEl = document.getElementById("bar");

  safeText(urlEl, rawUrl);
  safeText(confEl, (conf || 0).toFixed(3));
  if (barEl) {
    // map confidence [0..1] to width %
    const pct = Math.max(0, Math.min(1, conf)) * 100;
    barEl.style.width = pct + "%";
  }

  // Button handlers
  const backBtn = document.getElementById("back");
  const proceedBtn = document.getElementById("proceed");

  async function postMessage(msg) {
    try {
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage(msg, (resp) => {
          // optional callback
          console.log("[warning] background response:", resp);
        });
      } else if (window.opener) {
        // fallback for non-extension environment
        window.opener.postMessage(msg, "*");
      } else {
        console.warn("[warning] cannot post message (no chrome.runtime)");
      }
    } catch (e) {
      console.error("[warning] postMessage error:", e);
    }
  }

  if (backBtn) {
    backBtn.addEventListener("click", async () => {
      await postMessage({ type: "GO_BACK" });
    });
    backBtn.addEventListener("keyup", (e) => { if (e.key === "Enter") backBtn.click(); });
  }

  if (proceedBtn) {
    proceedBtn.addEventListener("click", async () => {
      if (!rawUrl) {
        console.warn("[warning] no url to proceed to");
        return;
      }
      await postMessage({ type: "PROCEED_TO_URL", url: rawUrl });
    });
    proceedBtn.addEventListener("keyup", (e) => { if (e.key === "Enter") proceedBtn.click(); });
  }

  // accessibility: focus primary action
  if (proceedBtn) {
    proceedBtn.focus();
  } else if (backBtn) {
    backBtn.focus();
  }
})();

