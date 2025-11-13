// extension/popup.js
// Popup UI script — uses IndexedDB or chrome.storage.local fallback

const DB_NAME = "secureclick";
const STORE = "scans";
const DB_VERSION = 1;

// --------- IndexedDB helper (popup context) -----------
function openDBPopup() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains(STORE)) {
        const store = db.createObjectStore(STORE, { keyPath: "id", autoIncrement: true });
        store.createIndex("ts", "ts");
        store.createIndex("url", "url");
        store.createIndex("status", "status");
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

// Read recent scans for optional URL
async function getScansForUrl(url = null) {
  // prefer IndexedDB
  try {
    const db = await openDBPopup();
    const tx = db.transaction(STORE, "readonly");
    const store = tx.objectStore(STORE);
    const req = store.getAll();
    return await new Promise((resolve) => {
      req.onsuccess = () => {
        const all = req.result || [];
        const filtered = url ? all.filter(r => r.url === url) : all;
        // sort by ts desc
        filtered.sort((a,b) => b.ts - a.ts);
        resolve(filtered);
      };
      req.onerror = () => {
        resolve([]); // fallback
      };
    });
  } catch (e) {
    console.warn("[Popup] IndexedDB unavailable, falling back to chrome.storage.local", e);
    try {
      const obj = await chrome.storage.local.get("scansFallback");
      const arr = obj.scansFallback || [];
      const filtered = url ? arr.filter(r => r.url === url) : arr;
      filtered.sort((a,b) => b.ts - a.ts);
      return filtered;
    } catch (ee) {
      console.error("[Popup] fallback read failed", ee);
      return [];
    }
  }
}

function formatTime(ts) {
  try {
    const d = new Date(ts);
    return d.toLocaleString();
  } catch (e) {
    return String(ts);
  }
}

function badge(label) {
  label = String(label || "");
  return `<span class="badge ${label.toLowerCase()}">${label.toUpperCase()}</span>`;
}

document.addEventListener("DOMContentLoaded", async () => {
  // wire open dashboard button
  const openDash = document.getElementById("openDash");
  if (openDash) openDash.onclick = () => chrome.runtime.openOptionsPage?.();

  // show last scan for active tab if possible
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs && tabs[0];
    const url = tab?.url;
    const container = document.getElementById("lastScan");
    if (container) {
      if (!url) container.innerText = "No active tab URL";
      else {
        const scans = await getScansForUrl(url);
        if (scans.length === 0) {
          container.innerText = "No scans recorded yet for this page.";
        } else {
          const s = scans[0];
          container.innerHTML = `
            <div>
              <div>${badge(s.status)}</div>
              <div><small>${formatTime(s.ts)}</small></div>
              <div class="url">${s.url}</div>
              <div>Confidence: ${Number(s.confidence).toFixed(3)}</div>
              <div>Reason: ${s.reason || "-"}</div>
            </div>`;
        }
      }
    }
  } catch (e) {
    console.warn("[Popup] failed to show last scan", e);
  }
});
