// Asynchronous fleet health fetch on index.html (never blocks initial SSR).
(function () {
  async function loadFleetHealth() {
    var tbody = document.getElementById("servers-body");
    if (!tbody) return;

    try {
      var resp = await fetch("/fleet/health", {
        headers: { Accept: "application/json" },
        credentials: "same-origin"
      });
      if (!resp.ok) return;
      var data = await resp.json();
      if (!data || !data.servers) return;

      Object.keys(data.servers).forEach(function (id) {
        var h = data.servers[id];
        var row = tbody.querySelector('tr[data-server-id="' + id + '"]');
        var badge = document.querySelector('[data-server-health="' + id + '"]');
        var metrics = document.querySelector('[data-server-metrics="' + id + '"]');
        if (row) {
          row.dataset.live = h.state || "";
        }
        if (badge) {
          if (h.state === "online") {
            badge.className = "status-badge success";
            badge.innerHTML = '<i class="dot" aria-hidden="true"></i><span>Trực tuyến</span>';
          } else if (h.state === "offline") {
            badge.className = "status-badge critical";
            badge.innerHTML = '<i class="dot" aria-hidden="true"></i><span>Mất kết nối</span>';
          } else {
            badge.className = "status-badge warning";
            badge.innerHTML = '<i class="dot" aria-hidden="true"></i><span>Chưa triển khai</span>';
          }
        }
        if (metrics) {
          if (h.state === "online") {
            metrics.innerHTML =
              '<span class="tabular-nums"><b>' + h.clientCounts + "</b> client · <b>" + h.proxyCount + "</b> proxy</span>" +
              '<small class="muted tabular-nums">' + h.trafficOutHuman + "</small>";
          } else if (h.state === "offline") {
            metrics.innerHTML = '<span class="muted">Không phản hồi</span>';
          } else {
            metrics.innerHTML = '<span class="muted">—</span>';
          }
        }
      });

      var summary = data.summary || {};
      var onlineEl = document.getElementById("kpi-online");
      var clientsEl = document.getElementById("kpi-clients");
      var trafficEl = document.getElementById("kpi-traffic");
      if (onlineEl) onlineEl.textContent = String(summary.online || 0) + " trực tuyến";
      if (clientsEl) clientsEl.textContent = String(summary.totalClients || 0);
      if (trafficEl) trafficEl.textContent = (summary.trafficOutHuman || "0 B") + " · " + (summary.totalProxies || 0) + " proxy";
    } catch (_) {
      // Non-fatal: SSR rows remain usable if /fleet/health fails.
    }
  }

  document.addEventListener("DOMContentLoaded", loadFleetHealth);
})();
