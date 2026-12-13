document.addEventListener("DOMContentLoaded", function () {
  var toggle = document.querySelector("[data-nav-toggle]");
  var closeBtn = document.querySelector("[data-nav-close]");
  var sidebar = document.querySelector(".sidebar");
  var backdrop = document.querySelector(".sidebar-backdrop");
  var topbar = document.querySelector(".topbar");
  var appContent = document.querySelector(".app-content");

  function getFocusable(root) {
    return Array.prototype.slice.call(
      root.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')
    ).filter(function (el) {
      return el.offsetParent !== null;
    });
  }

  if (toggle && sidebar && backdrop) {
    var lastFocused = null;
    var setOpen = function (open) {
      sidebar.classList.toggle("open", open);
      backdrop.classList.toggle("open", open);
      document.body.classList.toggle("nav-open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      if (topbar) topbar.inert = open;
      if (appContent) appContent.inert = open;

      if (open) {
        lastFocused = document.activeElement;
        var focusables = getFocusable(sidebar);
        if (focusables.length > 0) {
          focusables[0].focus();
        }
      } else if (lastFocused && typeof lastFocused.focus === "function") {
        lastFocused.focus();
        lastFocused = null;
      } else if (!open) {
        toggle.focus();
      }
    };

    var close = function () {
      if (sidebar.classList.contains("open")) setOpen(false);
    };

    toggle.addEventListener("click", function () {
      setOpen(!sidebar.classList.contains("open"));
    });
    if (closeBtn) closeBtn.addEventListener("click", close);
    backdrop.addEventListener("click", close);
    sidebar.addEventListener("click", function (event) {
      if (event.target.closest("a")) close();
    });

    document.addEventListener("keydown", function (event) {
      if (!sidebar.classList.contains("open")) return;
      if (event.key === "Escape") {
        event.preventDefault();
        close();
        return;
      }
      if (event.key === "Tab") {
        var focusables = getFocusable(sidebar);
        if (focusables.length === 0) return;
        var first = focusables[0];
        var last = focusables[focusables.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    });
  }

  // Event-delegated copy buttons & secret reveal toggles (survive htmx swaps).
  document.addEventListener("click", async function (event) {
    var revealBtn = event.target.closest("[data-reveal-toggle]");
    if (revealBtn) {
      var targetId = revealBtn.getAttribute("data-reveal-toggle");
      var codeEl = targetId ? document.getElementById(targetId) : null;
      if (codeEl) {
        var revealed = revealBtn.getAttribute("aria-pressed") === "true";
        if (revealed) {
          codeEl.textContent = "••••••••••••";
          revealBtn.setAttribute("aria-pressed", "false");
          revealBtn.textContent = "Hiện";
        } else {
          codeEl.textContent = codeEl.getAttribute("data-masked-value") || "";
          revealBtn.setAttribute("aria-pressed", "true");
          revealBtn.textContent = "Ẩn";
        }
      }
      return;
    }

    var btn = event.target.closest("[data-copy], [data-copy-target]");
    if (!btn) return;
    var text = btn.getAttribute("data-copy") || "";
    if (!text && btn.getAttribute("data-copy-target")) {
      var selector = btn.getAttribute("data-copy-target");
      var srcEl = selector === "next" ? btn.nextElementSibling : document.querySelector(selector);
      if (srcEl) {
        text = srcEl.getAttribute("data-masked-value") || srcEl.textContent || "";
      }
    }
    if (!text) return;
    var orig = btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    btn.textContent = "Đã chép";
    btn.classList.add("copied");
    window.setTimeout(function () {
      btn.textContent = orig;
      btn.classList.remove("copied");
    }, 1500);
  });

  // Server form: toggle Key path field visibility based on auth_kind.
  var authSelect = document.querySelector("[data-auth-kind-select]");
  var keyWrap = document.querySelector("[data-key-ref-wrap]");
  if (authSelect && keyWrap) {
    var syncAuthKind = function () {
      var isKeyPath = authSelect.value === "key_path";
      keyWrap.classList.toggle("hidden", !isKeyPath);
      var input = keyWrap.querySelector("input");
      if (input) input.disabled = !isKeyPath;
    };
    authSelect.addEventListener("change", syncAuthKind);
    syncAuthKind();
  }

  // Danger zone typed server-name confirmation unlocks delete button.
  document.addEventListener("input", function (event) {
    var input = event.target.closest("[data-typed-confirm]");
    if (!input) return;
    var expected = input.getAttribute("data-typed-confirm") || "";
    var form = input.closest("form");
    var submit = form ? form.querySelector("[data-typed-submit]") : null;
    if (submit) {
      submit.disabled = input.value !== expected;
    }
  });

  // Refresh server badges/overview when SSE deploy completes cleanly.
  document.addEventListener("htmx:sseClose", function (event) {
    var target = event.target;
    if (target && target.hasAttribute("data-deploy-stream") && event.detail && event.detail.type === "message") {
      if (window.htmx) {
        window.htmx.trigger(document.body, "serverUpdated");
      }
    }
  });

  // Trigger live-status refresh when returning to a hidden tab.
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState !== "visible") return;
    var liveEl = document.getElementById("live-status");
    if (liveEl && liveEl.hasAttribute("hx-get") && window.htmx) {
      window.htmx.trigger(liveEl, "serverUpdated");
    }
  });
});
