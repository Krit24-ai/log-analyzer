const allAlerts = JSON.parse(document.getElementById("scanData").textContent || "[]");
let activeCategory = "ALL";

const searchInput = document.getElementById("searchInput");
const severityFilter = document.getElementById("severityFilter");
const alertsTableBody = document.getElementById("alertsTableBody");
const exportCsvBtn = document.getElementById("exportCsvBtn");
const exportJsonBtn = document.getElementById("exportJsonBtn");

function init() {
  document.getElementById("kpiTotalAlerts").textContent = allAlerts.length;
  document.getElementById("kpiCritical").textContent = allAlerts.filter((a) => a.severity === "CRITICAL").length;
  document.getElementById("kpiHigh").textContent = allAlerts.filter((a) => a.severity === "HIGH").length;
  document.getElementById("kpiMedLow").textContent = allAlerts.filter(
    (a) => a.severity === "MEDIUM" || a.severity === "LOW"
  ).length;

  document.getElementById("catAll").textContent = allAlerts.length;
  document.getElementById("catAuth").textContent = allAlerts.filter(
    (a) => a.category === "Authentication & Access"
  ).length;
  document.getElementById("catNet").textContent = allAlerts.filter(
    (a) => a.category === "Network & Traffic"
  ).length;
  document.getElementById("catSys").textContent = allAlerts.filter(
    (a) => a.category === "System & Process"
  ).length;
  document.getElementById("catWeb").textContent = allAlerts.filter(
    (a) => a.category === "Application & Web"
  ).length;
  document.getElementById("catInt").textContent = allAlerts.filter(
    (a) => a.category === "Log Integrity"
  ).length;

  exportCsvBtn.disabled = allAlerts.length === 0;
  exportJsonBtn.disabled = allAlerts.length === 0;

  renderTable(getFilteredAlerts());
}

document.querySelectorAll(".cat-card").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".cat-card").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    activeCategory = btn.dataset.cat;
    renderTable(getFilteredAlerts());
  });
});

function getFilteredAlerts() {
  const q = searchInput.value.trim().toLowerCase();
  const sev = severityFilter.value;

  return allAlerts.filter((a) => {
    const matchCat = activeCategory === "ALL" || a.category === activeCategory;
    const matchSev = sev === "ALL" || a.severity === sev;
    const matchQ =
      !q ||
      a.src_ip.toLowerCase().includes(q) ||
      a.rule.toLowerCase().includes(q) ||
      a.category.toLowerCase().includes(q) ||
      a.mitre.toLowerCase().includes(q) ||
      a.raw.toLowerCase().includes(q);
    return matchCat && matchSev && matchQ;
  });
}

function renderTable(alerts) {
  if (!alerts.length) {
    alertsTableBody.innerHTML = `<tr class="empty-row"><td colspan="7">[ NO MATCHING EVENTS DETECTED ]</td></tr>`;
    return;
  }

  alertsTableBody.innerHTML = alerts
    .map(
      (a) => `
      <tr>
        <td>${a.line}</td>
        <td><span class="badge badge-${a.severity}">${a.severity}</span></td>
        <td>${escapeHtml(a.category)}</td>
        <td>${escapeHtml(a.rule)}</td>
        <td>${escapeHtml(a.mitre)}</td>
        <td>${escapeHtml(a.src_ip)}</td>
        <td class="raw-log">${escapeHtml(a.raw)}</td>
      </tr>`
    )
    .join("");
}

searchInput.addEventListener("input", () => renderTable(getFilteredAlerts()));
severityFilter.addEventListener("change", () => renderTable(getFilteredAlerts()));

exportJsonBtn.addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(getFilteredAlerts(), null, 2)], {
    type: "application/json",
  });
  downloadBlob(blob, "minisoc_incident_report.json");
});

exportCsvBtn.addEventListener("click", () => {
  const rows = getFilteredAlerts();
  const headers = ["line", "severity", "category", "rule", "mitre", "src_ip", "raw"];
  const csv = [
    headers.join(","),
    ...rows.map((r) => headers.map((h) => `"${String(r[h]).replace(/"/g, '""')}"`).join(",")),
  ];
  downloadBlob(new Blob([csv.join("\n")], { type: "text/csv" }), "minisoc_incident_report.csv");
});

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

init();