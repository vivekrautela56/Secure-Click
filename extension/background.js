// extension/background.js  (final combined, MV3 module)
import { classify } from "./classifier.js";

const DB_NAME = "secureclick";
const STORE = "scans";
const DB_VERSION = 1;

const TEMP_ALLOW_KEY = "tempAllow"; // stored as { [url]: expiryMs }
const TEMP_ALLOW_TTL = 5 * 60 * 1000; // 5 minutes

// Runtime tuning (adjustable)
const CLASSIFY_TIMEOUT_MS = 1800; // ms before falling back to local heuristics
const CLASSIFY_CACHE_TTL = 5 * 60 * 1000; // 5 minutes cache
const CLASSIFY_CACHE_MAX = 2000; // max cache entries
const COOLDOWN_MS = 1500; // per-tab cooldown to avoid spam classify
const MAX_CONCURRENT_CLASSIFIES = 6; // concurrency limit

// ----------------- Simple classify cache -----------------
const classifyCache = new Map(); // url => { ts, result }

function cacheGet(url) {
  const v = classifyCache.get(url);
  if (!v) return null;
  if (Date.now() - v.ts > CLASSIFY_CACHE_TTL) {
    classifyCache.delete(url);
    return null;
  }
  return v.result;
}

function cacheSet(url, result) {
  classifyCache.set(url, { ts: Date.now(), result });
  if (classifyCache.size > CLASSIFY_CACHE_MAX) {
    // remove oldest entry (simple LRU-like eviction by insertion order)
    const firstKey = classifyCache.keys().next().value;
    classifyCache.delete(firstKey);
  }
}

// ----------------- Concurrency limiter / queue -----------------
let currentConcurrency = 0;
const queue = [];

function enqueue(fn) {
  return new Promise((resolve, reject) => {
    const run = async () => {
      currentConcurrency++;
      try {
        const r = await fn();
        resolve(r);
      } catch (e) {
        reject(e);
      } finally {
        currentConcurrency--;
        if (queue.length) {
          const next = queue.shift();
          next();
        }
      }
    };
    if (currentConcurrency < MAX_CONCURRENT_CLASSIFIES) run();
    else queue.push(run);
  });
}

// ----------------- IndexedDB helpers with fallback -----------------
function openDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains(STORE)) {
        const store = db.createObjectStore(STORE, { keyPath: "id", autoIncrement: true });
        store.createIndex("ts", "ts", { unique: false });
        store.createIndex("url", "url", { unique: false });
        store.createIndex("status", "status", { unique: false });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function addScan(rec) {
  try {
    const db = await openDB();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error);
      tx.objectStore(STORE).add(rec);
    });
    console.log("[SecureClick] addScan OK:", rec.url, rec.status, rec.confidence);
  } catch (e) {
    console.warn("[SecureClick] addScan failed, falling back to chrome.storage.local:", e);
    // fallback: append to scansFallback in storage
    try {
      const key = "scansFallback";
      const stored = await chrome.storage.local.get(key);
      const arr = stored[key] || [];
      arr.push(rec);
      await chrome.storage.local.set({ [key]: arr });
      console.log("[SecureClick] saved scan to scansFallback");
    } catch (ee) {
      console.error("[SecureClick] fallback save also failed:", ee);
    }
  }
}

// ----------------- Temp allow list -----------------
async function isTempAllowed(url) {
  try {
    const obj = await chrome.storage.local.get(TEMP_ALLOW_KEY);
    const map = obj[TEMP_ALLOW_KEY] || {};
    const exp = map[url];
    if (!exp) return false;
    if (Date.now() > exp) {
      delete map[url];
      await chrome.storage.local.set({ [TEMP_ALLOW_KEY]: map });
      return false;
    }
    return true;
  } catch (e) {
    console.warn("[SecureClick] isTempAllowed failed:", e);
    return false;
  }
}

async function addTempAllow(url, ttl = TEMP_ALLOW_TTL) {
  try {
    const obj = await chrome.storage.local.get(TEMP_ALLOW_KEY);
    const map = obj[TEMP_ALLOW_KEY] || {};
    map[url] = Date.now() + ttl;
    await chrome.storage.local.set({ [TEMP_ALLOW_KEY]: map });
  } catch (e) {
    console.warn("[SecureClick] addTempAllow failed:", e);
  }
}

// ----------------- Utility helpers -----------------
function withTimeout(promise, ms = CLASSIFY_TIMEOUT_MS) {
  return Promise.race([promise, new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), ms))]);
}

const lastSeenUrl = new Map(); // tabId -> lastUrl
const lastClassifyTs = new Map(); // tabId -> { url, ts }

function shouldClassify(tabId, url) {
  const entry = lastClassifyTs.get(tabId);
  if (entry && entry.url === url && (Date.now() - entry.ts) < COOLDOWN_MS) return false;
  lastClassifyTs.set(tabId, { url, ts: Date.now() });
  return true;
}

function isClassifiableUrl(url) {
  if (!url) return false;
  // deny internal/custom schemes
  if (url.startsWith("chrome://") || url.startsWith("edge://") || url.startsWith("about:")) return false;
  if (url.startsWith("chrome-extension://")) return false;
  // only http(s)
  if (!url.startsWith("http://") && !url.startsWith("https://")) return false;
  // exclude localhost & loopback
  try {
    const u = new URL(url);
    const host = u.hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1") return false;
  } catch {
    return false;
  }
  return true;
}

// ----------------- Central classify + act flow -----------------
async function classifyAndAct(url, tabId) {
  if (!isClassifiableUrl(url)) return;
  if (!shouldClassify(tabId, url)) return;
  if (await isTempAllowed(url)) return;

  // Try cache first
  const cached = cacheGet(url);
  let status, confidence, reason;
  if (cached) {
    ({ status = "Safe", confidence = 0, reason = "cache" } = cached);
  } else {
    // Enqueue classification (concurrency-limited)
    try {
      const res = await enqueue(() => withTimeout(classify(url, { useRemoteML: true }), CLASSIFY_TIMEOUT_MS));
      status = res.status || "Safe";
      confidence = typeof res.confidence === "number" ? res.confidence : Number(res.confidence || 0);
      reason = res.reason || "remote-ml";
      cacheSet(url, { status, confidence, reason });
    } catch (e) {
      // remote ML timed out or failed => fallback to heuristics/local classifier
      console.warn("[SecureClick] remote classify failed/timeout:", e);
      try {
        const local = await classify(url, { useRemoteML: false });
        status = local.status || "Safe";
        confidence = typeof local.confidence === "number" ? local.confidence : Number(local.confidence || 0);
        reason = local.reason || "heuristics";
        cacheSet(url, { status, confidence, reason });
      } catch (ee) {
        console.warn("[SecureClick] local classify failed:", ee);
        status = "Safe";
        confidence = 0;
        reason = "error";
      }
    }
  }

  const rec = { url, status, confidence: Number(Number(confidence).toFixed(3)), reason, ts: Date.now() };
  await addScan(rec);

  // Act: redirect to interstitials if needed
  try {
    if (status === "Phishing") {
      const redirect = chrome.runtime.getURL(`block.html?url=${encodeURIComponent(url)}&c=${rec.confidence}`);
      chrome.tabs.update(tabId, { url: redirect });
      return;
    }
    if (status === "Suspicious") {
      const redirect = chrome.runtime.getURL(`warning.html?url=${encodeURIComponent(url)}&c=${rec.confidence}`);
      chrome.tabs.update(tabId, { url: redirect });
      return;
    }
    // Safe -> no redirect
  } catch (e) {
    console.warn("[SecureClick] tab update failed:", e);
  }
}

// ----------------- Listeners -----------------
// Intercept navigations (non-blocking)
chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.frameId !== 0) return;
    const url = details.url;
    if (!isClassifiableUrl(url)) return;
    // de-dupe using lastSeenUrl to avoid double classify on same tab/url
    if (lastSeenUrl.get(details.tabId) === url) return;
    lastSeenUrl.set(details.tabId, url);

    // Run asynchronously under concurrency limits
    enqueue(() => classifyAndAct(url, details.tabId)).catch(e => {
      console.warn("[SecureClick] classifyAndAct error (webRequest):", e);
    });
  },
  { urls: ["<all_urls>"] }
);

// Support SPA and navigation events
function handleTopLevelNav(details) {
  if (!details || details.frameId !== 0) return;
  const url = details.url;
  const tabId = details.tabId;
  if (tabId === undefined || tabId === null) return;
  if (!isClassifiableUrl(url)) return;
  if (lastSeenUrl.get(tabId) === url) return;
  lastSeenUrl.set(tabId, url);

  enqueue(() => classifyAndAct(url, tabId)).catch(e => {
    console.warn("[SecureClick] classifyAndAct error (webNavigation):", e);
  });
}

chrome.webNavigation.onCommitted.addListener(handleTopLevelNav);
chrome.webNavigation.onHistoryStateUpdated.addListener(handleTopLevelNav);

// ----------------- Messages from interstitials -----------------
chrome.runtime.onMessage.addListener((msg, sender) => {
  try {
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "PROCEED_TO_URL") {
      if (!msg.url) return;
      if (sender && sender.tab && sender.tab.id) {
        addTempAllow(msg.url).then(() => {
          chrome.tabs.update(sender.tab.id, { url: msg.url }).catch(err => {
            console.warn("[SecureClick] tabs.update failed on PROCEED_TO_URL:", err);
            chrome.tabs.create({ url: msg.url });
          });
        });
      } else {
        addTempAllow(msg.url).then(() => chrome.tabs.create({ url: msg.url }));
      }
      return;
    }
    if (msg.type === "GO_BACK") {
      if (sender && sender.tab && sender.tab.id) {
        chrome.tabs.goBack(sender.tab.id).catch(() => {
          chrome.tabs.update(sender.tab.id, { url: "chrome://newtab/" });
        });
      } else {
        chrome.tabs.create({ url: "chrome://newtab/" });
      }
      return;
    }
    // Place for additional messages: REPORT_SITE, OVERRIDE, etc.
  } catch (e) {
    console.warn("[SecureClick] onMessage handler error:", e);
  }
});

// Keep service worker warm / initialization
chrome.runtime.onInstalled.addListener(() => {
  console.log("[SecureClick] Installed.");
});

// Service worker activation (best-effort hook)
self.addEventListener("activate", () => {
  console.log("[SecureClick] worker activated");
});
