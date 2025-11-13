// extension/dashboard.js
// Dashboard logic for SecureClick - MV3/CSP-safe jsPDF loading and PDF export

console.log("[SecureClick] dashboard.js loaded");

// -------- jsPDF loader (works with UMD or ES bundle placed in extension/libs/) --------
async function ensureJsPdf() {
  // If window.jspdf exists (UMD) use it
  if (window.jspdf && (window.jspdf.jsPDF || window.jspdf)) {
    return window.jspdf.jsPDF || window.jspdf;
  }
  // Try to import ES module build first (if you have jspdf.es.min.js)
  try {
    const esPath = chrome.runtime.getURL("./libs/jspdf.es.min.js");
    await import(esPath);
    if (window.jspdf && (window.jspdf.jsPDF || window.jspdf)) return window.jspdf.jsPDF || window.jspdf;
  } catch (e) {
    // ignore
  }
  // Fallback: import the UMD bundle (it will populate window.jspdf)
  try {
    await import(chrome.runtime.getURL("./libs/jspdf.umd.min.js"));
    const ctor = (window.jspdf && (window.jspdf.jsPDF || window.jspdf));
    if (!ctor) throw new Error("jsPDF not found on window after UMD import");
    return ctor;
  } catch (err) {
    console.error("[Dashboard] Failed to load jsPDF:", err);
    throw err;
  }
}

// -------- IndexedDB helper --------
const DB_NAME = "secureclick";
const STORE = "scans";
const DB_VERSION = 1;

function openDB() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains(STORE)) {
        const store = db.createObjectStore(STORE, { keyPath: "id", autoIncrement: true });
        store.createIndex("ts", "ts"); store.createIndex("url", "url"); store.createIndex("status", "status");
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function getAllScans() {
  // Try IndexedDB, fallback to chrome.storage.local.scansFallback
  try {
    const db = await openDB();
    return await new Promise((resolve) => {
      const tx = db.transaction(STORE, "readonly");
      const store = tx.objectStore(STORE);
      const req = store.getAll();
      req.onsuccess = () => {
        const arr = (req.result || []).slice().sort((a, b) => b.ts - a.ts);
        resolve(arr);
      };
      req.onerror = () => resolve([]);
    });
  } catch (e) {
    console.warn("[Dashboard] openDB/getAllScans failed, trying storage fallback:", e);
    try {
      const obj = await chrome.storage.local.get("scansFallback");
      return (obj.scansFallback || []).slice().sort((a, b) => b.ts - a.ts);
    } catch (ee) {
      console.error("[Dashboard] fallback read also failed:", ee);
      return [];
    }
  }
}

// -------- Render helpers --------
const tbody = document.getElementById("rows");
const search = document.getElementById("search");
let scans = [];

function rowHtml(r) {
  const time = new Date(r.ts).toLocaleString();
  const urlEsc = (r.url || "").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const reason = r.reason ? ("" + r.reason).replace(/</g, "&lt;") : "";
  return `<tr>
    <td>${time}</td>
    <td style="max-width:520px;word-break:break-all">${urlEsc}</td>
    <td><span class="badge ${r.status || ""}">${(r.status || "").toUpperCase()}</span></td>
    <td>${Number(r.confidence || 0).toFixed(3)}</td>
    <td>${reason}</td>
  </tr>`;
}

function render(list) {
  if (!tbody) return;
  if (!list || list.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:#888;">No scans yet</td></tr>';
  } else {
    tbody.innerHTML = list.map(rowHtml).join("");
  }
}

function filterScans(q) {
  const term = (q || "").trim().toLowerCase();
  if (!term) return scans;
  return scans.filter(s =>
    (s.url || "").toLowerCase().includes(term) ||
    ((s.status || "").toLowerCase().includes(term)) ||
    ((s.reason || "").toLowerCase().includes(term))
  );
}

if (search) {
  search.addEventListener("input", () => render(filterScans(search.value)));
}

// -------- Confidence meter drawing for PDF --------
function drawConfidenceMeter(doc, x, y, width, height, confidence) {
  const c = Math.max(0, Math.min(1, Number(confidence) || 0));
  // background track
  doc.setDrawColor(60, 72, 88);
  doc.setFillColor(26, 32, 44);
  // small rounded rect: use roundedRect if available, fallback to rect
  if (typeof doc.roundedRect === "function") {
    doc.roundedRect(x, y, width, height, 4, 4, "F");
  } else {
    doc.rect(x, y, width, height, "F");
  }

  const greenW = width * 0.5;
  // green block
  doc.setFillColor(6, 78, 59);
  doc.rect(x, y, greenW, height, "F");
  // yellow block
  doc.setFillColor(120, 53, 15);
  doc.rect(x + greenW, y, width - greenW, height, "F");

  // needle
  const needleX = x + width * c;
  doc.setDrawColor(229, 231, 235);
  doc.setLineWidth(1.5);
  doc.line(needleX, y - 6, needleX, y + height + 6);

  // labels
  doc.setFontSize(9);
  doc.setTextColor(200, 203, 209);
  doc.text("0.0", x, y + height + 14);
  doc.text("0.5", x + width * 0.5 - 6, y + height + 14);
  doc.text("1.0", x + width - 12, y + height + 14);

  // status label
  let status = "Safe";
  if (c >= 1) status = "Phishing";
  else if (c >= 0.5) status = "Suspicious";
  doc.setFontSize(10);
  doc.text(`Confidence: ${c.toFixed(3)}  (${status})`, x, y - 8);
}

// -------- PDF export --------
async function exportPdf() {
  const spinner = document.getElementById("pdfSpinner");
  try {
    spinner?.classList.remove("hidden");
    const jsPDFCtor = await ensureJsPdf();
    const doc = new jsPDFCtor({ unit: "pt", format: "a4" });

    doc.setFontSize(14);
    doc.setTextColor(229, 231, 235);
    doc.text("SecureClick – Recent Scans", 40, 40);

    const localScans = await getAllScans();
    if (!localScans || localScans.length === 0) {
      doc.setFontSize(12);
      doc.text("No scans recorded.", 40, 70);
      doc.save(`secureclick_report_${Date.now()}.pdf`);
      return;
    }

    // overall meter for latest scan
    drawConfidenceMeter(doc, 40, 60, 520, 14, localScans[0].confidence);

    let y = 110;
    doc.setFontSize(10);
    const entries = localScans.slice(0, 200);
    for (let i = 0; i < entries.length; i++) {
      const r = entries[i];
      const header = `${i + 1}. ${new Date(r.ts).toLocaleString()}  [${(r.status || "").toUpperCase()} c=${Number(r.confidence || 0).toFixed(3)}]`;
      doc.text(header, 40, y);
      y += 14;

      const urlLines = doc.splitTextToSize(r.url || "", 520);
      doc.text(urlLines, 40, y);
      y += (urlLines.length * 12) + 6;

      // small meter
      drawConfidenceMeter(doc, 40, y, 240, 10, r.confidence);
      y += 24;

      if (y > 760) { doc.addPage(); y = 40; }
    }

    doc.save(`secureclick_report_${Date.now()}.pdf`);
    console.log("[Dashboard] PDF exported, entries:", entries.length);
  } catch (e) {
    console.error("[Dashboard] exportPdf failed:", e);
    alert("Failed to generate PDF. See console for details.");
  } finally {
    spinner?.classList.add("hidden");
  }
}

const exportBtn = document.getElementById("exportPdf") || document.getElementById("downloadPdf") || document.querySelector("button.download");
exportBtn?.addEventListener && exportBtn.addEventListener("click", exportPdf);

// -------- Initialization (render table) --------
document.addEventListener("DOMContentLoaded", async () => {
  scans = await getAllScans();
  render(scans);
});
