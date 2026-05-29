/* ── Lightbox ────────────────────────────────────────────────── */
function openLightbox(img) {
  // Hindari buka lightbox di atas lightbox
  if (document.querySelector(".lightbox-overlay")) return;

  const overlay = document.createElement("div");
  overlay.className = "lightbox-overlay";
  overlay.innerHTML = `
    <button class="lightbox-close" onclick="event.stopPropagation();this.closest('.lightbox-overlay').remove()">✕</button>
    <img src="${img.src}" alt="${img.alt}" onclick="event.stopPropagation()" />
    <div class="lightbox-caption">${img.alt} — klik di luar gambar atau tekan ESC untuk tutup</div>`;
  overlay.onclick = () => overlay.remove();
  document.body.appendChild(overlay);

  const esc = (e) => {
    if (e.key === "Escape") {
      overlay.remove();
      document.removeEventListener("keydown", esc);
    }
  };
  document.addEventListener("keydown", esc);
}

/* ──IDSNetwork — app.js ─────────────────────────────────── */

const CMAP = { Normal: "#34d399", DoS: "#f87171", Probe: "#fbbf24", U2R: "#f472b6" };
const PRESET_COLORS = { normal: "#34d399", dos: "#f87171", probe: "#fbbf24", u2r: "#f472b6" };

/* ── Preset Loader ───────────────────────────────────────────── */
function loadPreset(key, el) {
  const p = window.PRESETS[key];
  if (!p) return;
  document.querySelectorAll(".sc-card").forEach((c) => c.classList.remove("active"));
  el.classList.add("active");
  const setVal = (id, val) => {
    const el = document.getElementById("f_" + id);
    if (!el) return;
    if (el.tagName === "SELECT") {
      for (let opt of el.options) {
        if (opt.value === String(val)) {
          el.value = opt.value;
          break;
        }
      }
    } else {
      el.value = val !== undefined ? val : 0;
    }
  };
  Object.keys(p).forEach((k) => {
    if (k !== "label") setVal(k, p[k]);
  });
  ["srv_serror_rate", "srv_rerror_rate", "su_attempted", "num_root", "num_file_creations", "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login", "urgent"].forEach((k) => {
    if (p[k] === undefined) setVal(k, 0);
  });
  const panel = document.getElementById("formPanel");
  panel.style.transition = "border-color .15s";
  panel.style.borderColor = PRESET_COLORS[key] || "#38bdf8";
  setTimeout(() => {
    panel.style.borderColor = "";
  }, 600);
}

/* ── Reset Form ──────────────────────────────────────────────── */
function resetForm() {
  document.querySelectorAll('#mainForm input[type="number"]').forEach((el) => {
    el.value = el.dataset.default || "0";
  });
  document.querySelectorAll("#mainForm select").forEach((el) => (el.selectedIndex = 0));
  document.querySelectorAll(".sc-card").forEach((c) => c.classList.remove("active"));
  const panel = document.getElementById("formPanel");
  panel.style.transition = "border-color .15s";
  panel.style.borderColor = "#38bdf8";
  setTimeout(() => {
    panel.style.borderColor = "";
  }, 400);
}

/* ── Tab Switcher ────────────────────────────────────────────── */
function switchTab(name, btn) {
  document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
  document.getElementById("tab-" + name).classList.add("active");
  btn.classList.add("active");
}

function restoreFormData(savedData) {
  for (const key in savedData) {
    const el = document.getElementsByName(key)[0];
    if (el) el.value = savedData[key];
  }
}

/* ── Confidence Badge ────────────────────────────────────────── */
function confBadge(conf) {
  const level = conf >= 90 ? "high" : conf >= 70 ? "medium" : "low";
  const icon = conf >= 90 ? "●" : conf >= 70 ? "◐" : "○";
  return `<span class="conf-badge ${level}">${icon} ${conf}%</span>`;
}

/* ── Mode Badge ──────────────────────────────────────────────── */
function modeBadge(mode) {
  if (!mode || mode === "-") return "";
  const isScapy = mode === "scapy";
  return `<span class="mode-tag ${isScapy ? "scapy" : "psutil"}">${isScapy ? "⚡" : "📊"} ${mode.toUpperCase()}</span>`;
}

/* ── History ─────────────────────────────────────────────────── */
let historyData = [];

function loadHistory() {
  fetch("/history")
    .then((r) => r.json())
    .then((data) => {
      historyData = data;
      renderHistory(data);
    })
    .catch(() => {});
}

function renderHistory(data) {
  const wrap = document.getElementById("historyBody");
  const count = document.getElementById("historyCount");
  if (!wrap) return;

  if (count) count.textContent = data.length ? `${data.length} entri` : "";

  if (!data.length) {
    wrap.innerHTML = `<tr><td colspan="8" class="history-empty">
      Belum ada riwayat. Jalankan <strong>Monitor Real-Time</strong> terlebih dahulu.
    </td></tr>`;
    return;
  }

  wrap.innerHTML = data
    .map((e) => {
      const c = CMAP[e.prediction] || "#94a3b8";
      const cls = e.prediction !== "Normal" ? "threat-row" : "";
      return `<tr class="${cls}">
      <td style="color:var(--muted);font-size:11px">${e.id}</td>
      <td style="color:var(--muted);font-size:11px">${e.timestamp}</td>
      <td><span style="color:${c};font-weight:700">${e.icon} ${e.prediction}</span></td>
      <td>${confBadge(e.confidence)}</td>
      <td style="color:var(--muted);font-size:11px">${e.protocol}</td>
      <td style="color:var(--muted);font-size:11px">${e.service}</td>
      <td style="color:var(--muted);font-size:11px">${e.flag}</td>
      <td>${modeBadge(e.mode)}</td>
    </tr>`;
    })
    .join("");
}

function clearHistory() {
  if (!confirm("Hapus semua riwayat monitoring?")) return;
  fetch("/clear-history", { method: "POST" })
    .then(() => {
      historyData = [];
      renderHistory([]);
    })
    .catch(() => {});
}

function exportCSV() {
  window.location.href = "/export-csv";
}
function exportPDF() {
  window.open("/export-pdf", "_blank");
}

/* ── Real-time Monitor ───────────────────────────────────────── */
let rtInterval = null;

function startCapture(mode = "psutil") {
  if (rtInterval) clearInterval(rtInterval);
  fetch("/start-capture", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode }),
  })
    .then((r) => r.json())
    .then((d) => {
      document.getElementById("rtStatusText").textContent = `Status: 🔴 Monitoring aktif (${d.mode.toUpperCase()})`;
      document.getElementById("rtDot").style.animation = "blink 1s infinite";
      document.getElementById("btnStartPsutil").disabled = true;
      document.getElementById("btnStartScapy").disabled = true;
      const mb = document.getElementById("modeBadge");
      if (mb) {
        mb.textContent = d.mode === "scapy" ? "⚡ SCAPY" : "📊 PSUTIL";
        mb.className = `mode-badge ${d.mode}`;
      }
      rtInterval = setInterval(() => {
        fetchResults();
        fetchStats();
      }, 1500);
    })
    .catch(() => alert("Gagal memulai monitoring."));
}

function stopCapture() {
  fetch("/stop-capture", { method: "POST" }).catch(() => {});
  if (rtInterval) clearInterval(rtInterval);
  document.getElementById("rtStatusText").textContent = "Status: ⏹ Dihentikan — riwayat tersimpan";
  document.getElementById("rtDot").style.animation = "none";
  document.getElementById("btnStartPsutil").disabled = false;
  document.getElementById("btnStartScapy").disabled = false;
  // Refresh history setelah stop
  setTimeout(loadHistory, 500);
}

function clearLog() {
  document.getElementById("rtLog").innerHTML = '<div class="rt-empty">Log dikosongkan.</div>';
}

function fetchStats() {
  fetch("/realtime-stats")
    .then((r) => r.json())
    .then((d) => {
      document.getElementById("rs_total").textContent = d.total;
      document.getElementById("rs_normal").textContent = d.normal;
      document.getElementById("rs_threats").textContent = d.threats;
      document.getElementById("rs_dos").textContent = d.dos;
      document.getElementById("rs_probe").textContent = d.probe;
      document.getElementById("rs_u2r").textContent = (d.r2l || 0) + (d.u2r || 0);
    })
    .catch(() => {});
}

function fetchResults() {
  fetch("/realtime-results")
    .then((r) => r.json())
    .then((data) => {
      if (!data.length) return;
      const log = document.getElementById("rtLog");
      const empty = document.getElementById("rtEmpty");
      if (empty) empty.remove();

      log.innerHTML = data
        .map((r) => {
          const c = CMAP[r.prediction] || "#64748b";
          const isThrt = r.prediction !== "Normal";
          const mTag = r.mode === "scapy" ? `<span style="color:var(--accent);font-size:10px;margin-left:4px">[Scapy]</span>` : `<span style="color:var(--muted);font-size:10px;margin-left:4px">[psutil]</span>`;
          return `
          <div class="rt-row${isThrt ? " threat" : ""}">
            <span style="color:var(--muted);flex-shrink:0;width:62px;font-size:11px">${r.time}</span>
            <span style="color:${c};font-weight:700;flex-shrink:0;width:88px">${r.icon} ${r.prediction}</span>
            <span style="flex-shrink:0">${confBadge(r.confidence)}</span>
            <span style="color:var(--muted);flex-shrink:0;width:38px;font-size:11px">${r.proto}</span>
            <span style="color:#38bdf8;flex-shrink:0;width:100px;font-size:11px">↑${r.bytes_sent}B</span>
            <span style="color:#34d399;flex-shrink:0;width:60px;font-size:11px">↓${r.bytes_recv}B</span>
            <span style="color:var(--muted);font-size:11px">${r.pkts_sent}↑ ${r.pkts_recv}↓</span>
            ${mTag}
          </div>`;
        })
        .join("");

      log.scrollTop = 0;
      document.getElementById("rtLastUpdate").textContent = "Update: " + new Date().toLocaleTimeString();
    })
    .catch(() => {});
}

/* ── Init ────────────────────────────────────────────────────── */
document.addEventListener("DOMContentLoaded", () => {
  loadHistory();
  // Refresh history setiap 5 detik saat halaman aktif
  setInterval(loadHistory, 5000);
});
