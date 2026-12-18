document.addEventListener("DOMContentLoaded", function () {
  const togglePassword = document.getElementById("togglePassword");
  const passwordInput = document.getElementById("password");
  if (togglePassword && passwordInput) {
    togglePassword.addEventListener("click", function () {
      const showing = passwordInput.type === "text";
      passwordInput.type = showing ? "password" : "text";
      togglePassword.textContent = showing ? "Show" : "Hide";
      togglePassword.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    });
  }
  // Mobile sidebar toggle
  const menuBtn = document.getElementById("sidebarToggleBtn");
  const sidebar = document.getElementById("appSidebar");
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
    });
  }

  // Confirmation before destructive actions
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      const msg = form.getAttribute("data-confirm") || "Are you sure you want to proceed?";
      if (!window.confirm(msg)) {
        e.preventDefault();
      }
    });
  });

  // Live expense variance preview on Add Expense page
  const appAmt = document.getElementById("approved_amount");
  const actAmt = document.getElementById("actual_expenditure");
  const varianceBox = document.getElementById("expenseVariancePreview");
  function updateVariance() {
    if (!appAmt || !actAmt || !varianceBox) return;
    const app = parseFloat(appAmt.value);
    const act = parseFloat(actAmt.value);
    if (isNaN(app) || isNaN(act)) {
      varianceBox.textContent = "Enter Approved and Actual amounts to preview variance.";
      varianceBox.className = "alert-banner info";
      return;
    }
    const diff = act - app;
    const pct = app > 0 ? (diff / app) * 100 : (act > 0 ? 100 : 0);
    if (diff > 0) {
      varianceBox.textContent =
        "Overage Warning: Actual expenditure exceeds Approved amount by ₹" +
        diff.toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) +
        " (+" + pct.toFixed(1) + "%). An anomaly alert will be evaluated automatically.";
      varianceBox.className = "alert-banner warning";
    } else {
      varianceBox.textContent =
        "Within Approved Limit (Variance: ₹" +
        diff.toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) + ").";
      varianceBox.className = "alert-banner success";
    }
  }
  if (appAmt && actAmt) {
    appAmt.addEventListener("input", updateVariance);
    actAmt.addEventListener("input", updateVariance);
  }

  // In-app notification dropdown
  const notificationBell = document.getElementById("notificationBell");
  const notificationDropdown = document.getElementById("notificationDropdown");
  if (notificationBell && notificationDropdown) {
    notificationBell.addEventListener("click", function (event) {
      event.stopPropagation();
      const open = notificationDropdown.classList.toggle("open");
      notificationBell.setAttribute("aria-expanded", open ? "true" : "false");
    });
    document.addEventListener("click", function (event) {
      if (!notificationDropdown.contains(event.target) && event.target !== notificationBell) {
        notificationDropdown.classList.remove("open");
        notificationBell.setAttribute("aria-expanded", "false");
      }
    });
  }
});

/**
 * Render all 5 dashboard charts using Chart.js when data is present.
 */
function initDashboardCharts(chartsData) {
  if (typeof Chart === "undefined" || !chartsData) {
    document.querySelectorAll(".chart-box canvas").forEach(function (canvas) {
      const emptyState = document.createElement("div");
      emptyState.className = "empty-state";
      emptyState.textContent = "Charts could not be loaded. Please refresh the page.";
      canvas.replaceWith(emptyState);
    });
    return;
  }

  const palette = ["#0b2d5b", "#2563eb", "#0f766e", "#d97706", "#dc2626", "#6366f1", "#0284c7"];

  const statusCanvas = document.getElementById("chartProjectStatus");
  if (statusCanvas && chartsData.status_labels && chartsData.status_labels.length > 0) {
    new Chart(statusCanvas, {
      type: "doughnut",
      data: {
        labels: chartsData.status_labels,
        datasets: [{
          data: chartsData.status_values,
          backgroundColor: palette,
          borderWidth: 1
        }]
      },
      options: { responsive: true, maintainAspectRatio: false }
    });
  }

  const appVsActCanvas = document.getElementById("chartApprovedVsActual");
  if (appVsActCanvas && chartsData.approved_vs_actual_labels && chartsData.approved_vs_actual_labels.length > 0) {
    new Chart(appVsActCanvas, {
      type: "bar",
      data: {
        labels: chartsData.approved_vs_actual_labels,
        datasets: [
          {
            label: "Sanctioned / Approved (₹)",
            data: chartsData.approved_vs_actual_approved,
            backgroundColor: "#0b2d5b"
          },
          {
            label: "Actual Expenditure (₹)",
            data: chartsData.approved_vs_actual_actual,
            backgroundColor: "#3b82f6"
          }
        ]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: { y: { beginAtZero: true } }
      }
    });
  }

  const monthlyCanvas = document.getElementById("chartMonthlyExp");
  if (monthlyCanvas && chartsData.monthly_labels && chartsData.monthly_labels.length > 0) {
    new Chart(monthlyCanvas, {
      type: "line",
      data: {
        labels: chartsData.monthly_labels,
        datasets: [{
          label: "Monthly Expenditure (₹)",
          data: chartsData.monthly_values,
          borderColor: "#1a529e",
          backgroundColor: "rgba(37, 99, 235, 0.14)",
          fill: true,
          tension: 0.25
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: { y: { beginAtZero: true } }
      }
    });
  }

  const stateCanvas = document.getElementById("chartStateDist");
  if (stateCanvas && chartsData.state_labels && chartsData.state_labels.length > 0) {
    new Chart(stateCanvas, {
      type: "bar",
      data: {
        labels: chartsData.state_labels,
        datasets: [{
          label: "Projects",
          data: chartsData.state_values,
          backgroundColor: "#2563eb"
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } }
      }
    });
  }

  const alertCatCanvas = document.getElementById("chartAlertCategories");
  if (alertCatCanvas && chartsData.alert_category_labels && chartsData.alert_category_labels.length > 0) {
    new Chart(alertCatCanvas, {
      type: "pie",
      data: {
        labels: chartsData.alert_category_labels,
        datasets: [{
          data: chartsData.alert_category_values,
          backgroundColor: ["#dc2626", "#d97706", "#2563eb", "#0f766e", "#7c3aed", "#475569"]
        }]
      },
      options: { responsive: true, maintainAspectRatio: false }
    });
  }

}
