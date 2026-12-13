// Attach CSRF token to htmx requests, handle 409 deploy conflict swap, and
// surface htmx network/HTTP errors through #global-toast in Vietnamese.
(function () {
  function showToast(message, tone) {
    var stack = document.getElementById("global-toast");
    if (!stack || !message) return;
    var el = document.createElement("div");
    el.className = "toast-item " + (tone || "info");
    el.setAttribute("role", tone === "error" ? "alert" : "status");
    el.textContent = message;
    stack.appendChild(el);
    window.setTimeout(function () {
      el.classList.add("leaving");
      window.setTimeout(function () {
        el.remove();
      }, 220);
    }, 4500);
  }

  window.fdmToast = showToast;

  document.addEventListener("htmx:configRequest", function (e) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      e.detail.headers["X-CSRF-Token"] = meta.content;
    }
  });

  // Allow HTTP 409 Conflict partial to swap cleanly into #deploy-result.
  document.addEventListener("htmx:beforeSwap", function (e) {
    var xhr = e.detail && e.detail.xhr;
    var target = e.detail && e.detail.target;
    if (xhr && xhr.status === 409 && target && target.id === "deploy-result") {
      e.detail.shouldSwap = true;
      e.detail.isError = false;
    }
  });

  document.addEventListener("htmx:responseError", function (e) {
    var xhr = e.detail && e.detail.xhr;
    var status = xhr ? xhr.status : 0;
    if (status === 401) {
      showToast("Phiên đăng nhập đã hết hạn. Đang chuyển về trang đăng nhập…", "error");
      return;
    }
    if (status === 403) {
      showToast("Lỗi xác thực hoặc không đủ quyền thực hiện thao tác (403).", "error");
      return;
    }
    if (status === 404) {
      showToast("Không tìm thấy tài nguyên được yêu cầu (404).", "error");
      return;
    }
    if (status === 409) {
      showToast("Máy chủ đang bận thực hiện thao tác khác (409).", "warning");
      return;
    }
    if (status >= 500) {
      showToast("Máy chủ gặp lỗi nội bộ (" + status + "). Vui lòng thử lại.", "error");
      return;
    }
    showToast("Yêu cầu thất bại (HTTP " + status + ").", "error");
  });

  document.addEventListener("htmx:sendError", function () {
    showToast("Mất kết nối tới máy chủ quản trị. Kiểm tra mạng và thử lại.", "error");
  });

  document.addEventListener("htmx:timeout", function () {
    showToast("Yêu cầu quá thời gian chờ. Vui lòng thử lại.", "error");
  });
})();
