// Reusable inut-operator-ui filter -> sortRows -> pageRows -> markSortHeaders -> renderPager.
(function () {
  var tables = {
    servers: { sort: "name", dir: "asc", page: 1, pageSize: 20, query: "", statusFilter: "", certFilter: "" },
    frpUsers: { sort: "name", dir: "asc", page: 1, pageSize: 20, query: "", ownerFilter: "all" }
  };

  function normalizeSearch(value) {
    return String(value || "")
      .trim()
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "");
  }

  function compareValues(left, right) {
    if (left == null && right == null) return 0;
    if (left == null) return 1;
    if (right == null) return -1;
    if (typeof left === "number" && typeof right === "number") return left - right;
    return String(left).localeCompare(String(right), "vi", { numeric: true, sensitivity: "base" });
  }

  function sortRows(rows, valueFn, dir) {
    var factor = dir === "desc" ? -1 : 1;
    return rows.slice().sort(function (a, b) {
      return compareValues(valueFn(a), valueFn(b)) * factor;
    });
  }

  function pageRows(rows, page, pageSize) {
    var total = rows.length;
    var pages = Math.max(1, Math.ceil(total / pageSize) || 1);
    var current = Math.min(Math.max(1, page), pages);
    return {
      rows: rows.slice((current - 1) * pageSize, current * pageSize),
      page: current,
      pages: pages,
      total: total
    };
  }

  function markSortHeaders(tableId, sortKey, dir) {
    document.querySelectorAll('[data-table-sort="' + tableId + '"]').forEach(function (button) {
      var header = button.closest("th");
      var active = button.dataset.sortKey === sortKey;
      var label = button.dataset.sortLabel || button.textContent.replace(/ [↑↓]$/, "");
      button.dataset.sortLabel = label;
      button.textContent = label + (active ? (dir === "desc" ? " ↓" : " ↑") : "");
      if (header) header.classList.toggle("is-sorted", active);
    });
  }

  function renderPager(elementId, page, pages, total) {
    var el = document.getElementById(elementId);
    if (!el) return;
    el.innerHTML =
      '<button type="button" class="btn small" data-pager="' + elementId + '" data-pager-step="-1" ' + (page <= 1 ? "disabled" : "") + ">← Trước</button>" +
      '<span class="muted tabular-nums">' + page + "/" + pages + " · " + total + "</span>" +
      '<button type="button" class="btn small" data-pager="' + elementId + '" data-pager-step="1" ' + (page >= pages ? "disabled" : "") + ">Sau →</button>";
  }

  function tableControl(id) {
    return tables[id];
  }

  function syncEmptyRow(tbody, visibleCount, colSpan, message) {
    var existing = tbody.querySelector("tr.js-empty-row");
    if (visibleCount === 0) {
      if (!existing) {
        existing = document.createElement("tr");
        existing.className = "js-empty-row empty-row";
        var td = document.createElement("td");
        td.colSpan = colSpan;
        td.className = "muted table-empty";
        td.textContent = message;
        existing.appendChild(td);
        tbody.appendChild(existing);
      } else {
        existing.querySelector("td").textContent = message;
        existing.classList.remove("hidden");
      }
    } else if (existing) {
      existing.remove();
    }
  }

  function renderServers() {
    var tbody = document.getElementById("servers-body");
    if (!tbody) return;
    var control = tableControl("servers");
    var allRows = Array.prototype.slice.call(tbody.querySelectorAll("tr[data-server-id]"));
    var q = normalizeSearch(control.query);

    var filtered = allRows.filter(function (row) {
      if (q) {
        var hay = normalizeSearch((row.dataset.name || "") + " " + (row.dataset.domain || "") + " " + (row.dataset.host || ""));
        if (hay.indexOf(q) === -1) return false;
      }
      if (control.statusFilter) {
        var st = row.dataset.status || "";
        var live = row.dataset.live || "";
        if (control.statusFilter === "ready" && st !== "ready") return false;
        if (control.statusFilter === "draft" && st === "ready") return false;
        if (control.statusFilter === "online" && live !== "online") return false;
        if (control.statusFilter === "offline" && live !== "offline") return false;
      }
      if (control.certFilter) {
        var certState = row.dataset.certState || "none";
        if (control.certFilter !== certState) return false;
      }
      return true;
    });

    var sorted = sortRows(filtered, function (row) {
      switch (control.sort) {
        case "status": return row.dataset.live || row.dataset.status || "";
        case "domain": return row.dataset.domain || row.dataset.host || "";
        case "port": return Number(row.dataset.port || 0);
        case "cert": return Number(row.dataset.certDays || 99999);
        case "users": return Number(row.dataset.users || 0);
        case "deployed": return Number(row.dataset.deployed || 0);
        default: return row.dataset.name || "";
      }
    }, control.dir);

    var paged = pageRows(sorted, control.page, control.pageSize);
    control.page = paged.page;

    var visibleSet = new Set(paged.rows);
    sorted.forEach(function (row) {
      tbody.appendChild(row);
    });
    allRows.forEach(function (row) {
      row.classList.toggle("hidden", !visibleSet.has(row));
    });

    markSortHeaders("servers", control.sort, control.dir);
    renderPager("servers-pager", paged.page, paged.pages, paged.total);
    syncEmptyRow(tbody, paged.rows.length, 8, allRows.length === 0 ? "Chưa có máy chủ nào." : "Không có máy chủ phù hợp với bộ lọc.");
  }

  function renderFrpUsers() {
    var tbody = document.getElementById("frp-users-body");
    if (!tbody) return;
    var control = tableControl("frpUsers");
    var allRows = Array.prototype.slice.call(tbody.querySelectorAll("tr[data-frp-user]"));
    var q = normalizeSearch(control.query);

    var filtered = allRows.filter(function (row) {
      if (q) {
        var hay = normalizeSearch((row.dataset.name || "") + " " + (row.dataset.owner || ""));
        if (hay.indexOf(q) === -1) return false;
      }
      if (control.ownerFilter === "mine" && row.dataset.mine !== "1") {
        return false;
      }
      return true;
    });

    var sorted = sortRows(filtered, function (row) {
      switch (control.sort) {
        case "owner": return row.dataset.owner || "";
        default: return row.dataset.name || "";
      }
    }, control.dir);

    var paged = pageRows(sorted, control.page, control.pageSize);
    control.page = paged.page;

    var visibleSet = new Set(paged.rows);
    sorted.forEach(function (row) {
      tbody.appendChild(row);
    });
    allRows.forEach(function (row) {
      row.classList.toggle("hidden", !visibleSet.has(row));
    });

    markSortHeaders("frpUsers", control.sort, control.dir);
    renderPager("frp-users-pager", paged.page, paged.pages, paged.total);
    syncEmptyRow(tbody, paged.rows.length, 5, allRows.length === 0 ? "Chưa có FP user trên site này." : "Không có FP user phù hợp.");
  }

  function renderNamedTable(id) {
    if (id === "servers") renderServers();
    else if (id === "frpUsers") renderFrpUsers();
  }

  function bindControls() {
    var srvSearch = document.getElementById("servers-search");
    var srvStatus = document.getElementById("servers-status-filter");
    var srvCert = document.getElementById("servers-cert-filter");
    var srvSize = document.getElementById("servers-page-size");

    if (srvSearch && !srvSearch.dataset.bound) {
      srvSearch.dataset.bound = "1";
      srvSearch.addEventListener("input", function (e) {
        tableControl("servers").query = e.currentTarget.value;
        tableControl("servers").page = 1;
        renderServers();
      });
    }
    if (srvStatus && !srvStatus.dataset.bound) {
      srvStatus.dataset.bound = "1";
      srvStatus.addEventListener("change", function (e) {
        tableControl("servers").statusFilter = e.currentTarget.value;
        tableControl("servers").page = 1;
        renderServers();
      });
    }
    if (srvCert && !srvCert.dataset.bound) {
      srvCert.dataset.bound = "1";
      srvCert.addEventListener("change", function (e) {
        tableControl("servers").certFilter = e.currentTarget.value;
        tableControl("servers").page = 1;
        renderServers();
      });
    }
    if (srvSize && !srvSize.dataset.bound) {
      srvSize.dataset.bound = "1";
      srvSize.addEventListener("change", function (e) {
        tableControl("servers").pageSize = Number(e.currentTarget.value) || 20;
        tableControl("servers").page = 1;
        renderServers();
      });
    }

    var usrSearch = document.getElementById("frp-users-search");
    var usrOwner = document.getElementById("frp-users-owner-filter");
    var usrSize = document.getElementById("frp-users-page-size");

    if (usrSearch && !usrSearch.dataset.bound) {
      usrSearch.dataset.bound = "1";
      usrSearch.value = tableControl("frpUsers").query;
      usrSearch.addEventListener("input", function (e) {
        tableControl("frpUsers").query = e.currentTarget.value;
        tableControl("frpUsers").page = 1;
        renderFrpUsers();
      });
    }
    if (usrOwner && !usrOwner.dataset.bound) {
      usrOwner.dataset.bound = "1";
      usrOwner.value = tableControl("frpUsers").ownerFilter;
      usrOwner.addEventListener("change", function (e) {
        tableControl("frpUsers").ownerFilter = e.currentTarget.value;
        tableControl("frpUsers").page = 1;
        renderFrpUsers();
      });
    }
    if (usrSize && !usrSize.dataset.bound) {
      usrSize.dataset.bound = "1";
      usrSize.value = String(tableControl("frpUsers").pageSize);
      usrSize.addEventListener("change", function (e) {
        tableControl("frpUsers").pageSize = Number(e.currentTarget.value) || 20;
        tableControl("frpUsers").page = 1;
        renderFrpUsers();
      });
    }
  }

  document.addEventListener("click", function (event) {
    var sortBtn = event.target.closest("[data-table-sort]");
    if (sortBtn) {
      var tableId = sortBtn.dataset.tableSort;
      var key = sortBtn.dataset.sortKey;
      var control = tableControl(tableId);
      if (!control) return;
      if (control.sort === key) {
        control.dir = control.dir === "asc" ? "desc" : "asc";
      } else {
        control.sort = key;
        control.dir = "asc";
      }
      control.page = 1;
      renderNamedTable(tableId);
      return;
    }

    var pagerBtn = event.target.closest("[data-pager]");
    if (pagerBtn) {
      var pagerId = pagerBtn.dataset.pager;
      var map = { "servers-pager": "servers", "frp-users-pager": "frpUsers" };
      var tid = map[pagerId];
      var ctrl = tid && tableControl(tid);
      if (!ctrl) return;
      ctrl.page = Math.max(1, ctrl.page + Number(pagerBtn.dataset.pagerStep || 0));
      renderNamedTable(tid);
    }
  });

  document.addEventListener("DOMContentLoaded", function () {
    bindControls();
    renderServers();
    renderFrpUsers();
  });

  document.addEventListener("htmx:afterSwap", function () {
    bindControls();
    renderFrpUsers();
  });

  window.fdmTables = {
    renderNamedTable: renderNamedTable
  };
})();
