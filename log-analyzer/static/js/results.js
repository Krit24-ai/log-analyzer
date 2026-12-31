const scanDataEl = document.getElementById("scanData");
const allAlerts = JSON.parse(scanDataEl.textContent || "[]");
const scanId = scanDataEl.dataset.scanId || "";

let activeCategory = "ALL";

const tableBody = document.getElementById("alertsTableBody");
const searchInput = document.getElementById("searchInput");
const severityFilter = document.getElementById("severityFilter");
const catButtons = document.querySelectorAll(".cat-card");
const exportCsvBtn = document.getElementById("exportCsvBtn");
const exportJsonBtn = document.getElementById("exportJsonBtn");

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function getFilteredAlerts() {
  const query = (searchInput ? searchInput.value : "").trim().toLowerCase();
  const sev = severityFilter ? severityFilter.value : "ALL";

  return allAlerts.filter((alert) => {
    const matchesCat = activeCategory === "ALL" || alert.category === activeCategory;
    const matchesSev = sev === "ALL" || alert.severity === sev;

    const haystack = [
      alert.line,
      alert.severity,
      alert.category,
      alert.rule,
      alert.mitre,
      alert.src_ip,
      alert.summary,
      alert.raw,
    ]
      .join(" ")
      .toLowerCase();

    const matchesQuery = !query || haystack.includes(query);
    return matchesCat && matchesSev && matchesQuery;
  });
}

function renderTable() {
  const filtered = getFilteredAlerts();

  if (filtered.length === 0) {
    tableBody.innerHTML = `
      <tr class="empty-row">
        <td colspan="7">[ NO MATCHING EVENTS DETECTED ]</td>
      </tr>
    `;
    return;
  }

  tableBody.innerHTML = filtered
    .map((alert) => {
      const displaySummary = escapeHtml(alert.summary || alert.raw);
      const alertId = alert.id ?? 0;
      const inspectUrl = scanId ? `/event/${encodeURIComponent(scanId)}/${alertId}` : "#";

      return `
        <tr>
          <td>${escapeHtml(alert.line)}</td>
          <td><span class="badge badge-${escapeHtml(alert.severity)}">${escapeHtml(alert.severity)}</span></td>
          <td>${escapeHtml(alert.category)}</td>
          <td>${escapeHtml(alert.rule)}</td>
          <td>${escapeHtml(alert.mitre)}</td>
          <td>${escapeHtml(alert.src_ip)}</td>
          <td class="raw-log">
            <a class="event-link" href="${inspectUrl}" target="_blank" rel="noopener">
              ${displaySummary}
              <span class="inspect-tag">[ DEEP INSPECT → ]</span>
            </a>
          </td>
        </tr>
      `;
    })
    .join("");
}

// Category tabs
catButtons.forEach((btn) => {
  btn.addEventListener("click", () => {
    catButtons.forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    activeCategory = btn.dataset.category || "ALL";
    renderTable();
  });
});

// Search & severity filters
if (searchInput) {
  searchInput.addEventListener("input", renderTable);
}
if (severityFilter) {
  severityFilter.addEventListener("change", renderTable);
}

// Export CSV
if (exportCsvBtn) {
  exportCsvBtn.addEventListener("click", () => {
    const filtered = getFilteredAlerts();
    const headers = ["Line", "Severity", "Category", "Rule", "MITRE", "Source IP", "Summary", "Raw Event"];
    const rows = filtered.map((a) =>
      [a.line, a.severity, a.category, a.rule, a.mitre, a.src_ip, a.summary || "", a.raw || ""]
        .map((v) => `"${String(v).replace(/"/g, '""')}"`)
        .join(",")
    );
    const csv = [headers.join(","), ...rows].join("\n");
    downloadFile(csv, `minisoc_report_${scanId || "export"}.csv`, "text/csv;charset=utf-8;");
  });
}

// Export JSON
if (exportJsonBtn) {
  exportJsonBtn.addEventListener("click", () => {
    const filtered = getFilteredAlerts();
    const json = JSON.stringify(filtered, null, 2);
    downloadFile(json, `minisoc_report_${scanId || "export"}.json`, "application/json;charset=utf-8;");
  });
}

function downloadFile(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// Initial render
renderTable();