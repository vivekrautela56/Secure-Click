// extension/block.js
// Module script for block.html interstitial (Phishing detected)

const qs = new URLSearchParams(location.search);
const targetUrl = qs.get('url') ? decodeURIComponent(qs.get('url')) : '';
const confidence = qs.get('c') ? parseFloat(qs.get('c')) : NaN;

const elUrl = document.getElementById('block-url');
const elConf = document.getElementById('block-confidence');
const btnProceed = document.getElementById('block-proceed');
const btnReport = document.getElementById('block-report');
const btnSupport = document.getElementById('block-support');
const note = document.getElementById('block-note');

function setBusy(on, msg) {
  [btnProceed, btnReport, btnSupport].forEach(b => { if (b) b.disabled = on; });
  if (note) note.textContent = on ? (msg || 'Processing...') : '';
}

function showData() {
  if (elUrl) elUrl.textContent = targetUrl || '(unknown)';
  if (elConf) elConf.textContent = isNaN(confidence) ? '—' : Number(confidence).toFixed(3);
}

function sendProceed() {
  setBusy(true, 'Proceeding to site...');
  try {
    chrome.runtime.sendMessage({ type: 'PROCEED_TO_URL', url: targetUrl }, () => {
      // background will update the tab; we close when possible
      try { window.close(); } catch (e) {}
      setTimeout(() => { if (location.href.includes('block.html')) location.href = targetUrl; }, 700);
    });
  } catch (e) {
    console.warn('PROCEED messaging failed, navigating directly', e);
    location.href = targetUrl;
  }
}

async function sendReport() {
  setBusy(true, 'Reporting site...');
  // If you have a report endpoint on your API (optional), change this URL
  const REPORT_ENDPOINT = 'http://127.0.0.1:5000/report';
  try {
    const res = await fetch(REPORT_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: targetUrl, confidence })
    });
    if (res.ok) {
      note.textContent = 'Reported — thank you.';
    } else {
      note.textContent = `Report failed (${res.status}). Opening mail client...`;
      window.open(`mailto:security@example.com?subject=Report%20phish&body=${encodeURIComponent(targetUrl)}`);
    }
  } catch (e) {
    console.warn('Report API failed, fallback to mailto', e);
    window.open(`mailto:security@example.com?subject=Report%20phish&body=${encodeURIComponent(targetUrl)}`);
  } finally {
    setBusy(false);
  }
}

function openSupport() {
  // adapt to your support URL
  window.open('https://example.com/support');
}

document.addEventListener('DOMContentLoaded', () => {
  showData();
  if (btnProceed) btnProceed.addEventListener('click', sendProceed);
  if (btnReport) btnReport.addEventListener('click', sendReport);
  if (btnSupport) btnSupport.addEventListener('click', openSupport);
});
// block.js (module)
// Interstitial for confirmed Phishing (block.html). Buttons: "Report" (optional), "Go Back", "Proceed" (rare)

(function () {
  function getQueryParam(name) {
    const params = new URLSearchParams(window.location.search);
    return params.get(name);
  }
  function safeText(el, text) { if (!el) return; el.textContent = text || ""; }

  const rawUrl = getQueryParam("url") || "";
  const conf = parseFloat(getQueryParam("c") || "1") || 1;

  const urlEl = document.getElementById("u");
  const confEl = document.getElementById("conf");
  const barEl = document.getElementById("bar");

  safeText(urlEl, rawUrl);
  safeText(confEl, (conf || 0).toFixed(3));
  if (barEl) {
    const pct = Math.max(0, Math.min(1, conf)) * 100;
    barEl.style.width = pct + "%";
  }

  const backBtn = document.getElementById("back");
  const proceedBtn = document.getElementById("proceed");
  const reportBtn = document.getElementById("report"); // optional

  async function postMessage(msg) {
    try {
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage(msg, (resp) => {
          console.log("[block] background response:", resp);
        });
      } else if (window.opener) {
        window.opener.postMessage(msg, "*");
      } else {
        console.warn("[block] cannot post message (no chrome.runtime)");
      }
    } catch (e) {
      console.error("[block] postMessage error:", e);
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
      if (!rawUrl) return;
      // Proceed from a Blocked page implies user accepts risk; still use PROCEED_TO_URL
      await postMessage({ type: "PROCEED_TO_URL", url: rawUrl });
    });
    proceedBtn.addEventListener("keyup", (e) => { if (e.key === "Enter") proceedBtn.click(); });
  }

  if (reportBtn) {
    reportBtn.addEventListener("click", async () => {
      // Optional: send telemetry, or open a reporting page (PhishTank etc)
      // Post a message so background can optionally forward to an API
      await postMessage({ type: "REPORT_SITE", url: rawUrl, confidence: conf });
      // Give user a small feedback
      reportBtn.disabled = true;
      reportBtn.textContent = "Reported";
    });
  }

  // Focus the safest action by default (Go Back)
  if (backBtn) backBtn.focus();
})();
