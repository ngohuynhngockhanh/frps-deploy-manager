// Confirmation modal (#confirm-modal) and frpc config preview modal (#frpc-modal).
(function () {
  var pendingAction = null;
  var confirmReturnFocus = null;
  var frpcReturnFocus = null;
  var activeFrpc = { user: "", token: "", addr: "", port: "" };

  function getConfirmDialog() {
    return document.getElementById("confirm-modal");
  }

  function getFrpcDialog() {
    return document.getElementById("frpc-modal");
  }

  function openConfirm(opts, triggerEl) {
    var dlg = getConfirmDialog();
    if (!dlg || typeof dlg.showModal !== "function") {
      if (window.confirm(opts.message || "Xác nhận thao tác này?")) {
        opts.onConfirm();
      }
      return;
    }
    confirmReturnFocus = triggerEl || document.activeElement;
    pendingAction = opts.onConfirm;

    var titleEl = document.getElementById("confirm-modal-title");
    var msgEl = document.getElementById("confirm-modal-message");
    var okBtn = document.getElementById("confirm-modal-ok");
    if (titleEl) titleEl.textContent = opts.title || "Xác nhận thao tác";
    if (msgEl) msgEl.textContent = opts.message || "Bạn có chắc chắn muốn thực hiện thao tác này?";
    if (okBtn) {
      okBtn.textContent = opts.okLabel || "Xác nhận";
      okBtn.className = opts.danger ? "btn danger" : "btn primary";
    }
    dlg.showModal();
  }

  function closeConfirm() {
    var dlg = getConfirmDialog();
    pendingAction = null;
    if (dlg && dlg.open) dlg.close();
    if (confirmReturnFocus && typeof confirmReturnFocus.focus === "function") {
      confirmReturnFocus.focus();
      confirmReturnFocus = null;
    }
  }

  function buildFrpcText(format) {
    var addr = activeFrpc.addr || "frps.example.com";
    var port = activeFrpc.port || "9000";
    var user = activeFrpc.user || "client";
    var token = activeFrpc.token || "";
    if (format === "ini") {
      return [
        "[common]",
        "server_addr = " + addr,
        "server_port = " + port,
        "user = " + user,
        "meta_token = " + token,
        "",
        "[web]",
        "type = http",
        "local_ip = 127.0.0.1",
        "local_port = 8080",
        "subdomain = " + user
      ].join("\n");
    }
    return [
      'serverAddr = "' + addr + '"',
      "serverPort = " + port,
      'user = "' + user + '"',
      "",
      "[metadatas]",
      'token = "' + token + '"',
      "",
      "[[proxies]]",
      'name = "web"',
      'type = "http"',
      'localIP = "127.0.0.1"',
      "localPort = 8080",
      'subdomain = "' + user + '"'
    ].join("\n");
  }

  function setFrpcTab(format) {
    var pre = document.getElementById("frpc-modal-code");
    var copyBtn = document.getElementById("frpc-modal-copy");
    var text = buildFrpcText(format);
    if (pre) pre.textContent = text;
    if (copyBtn) copyBtn.setAttribute("data-copy", text);
    document.querySelectorAll("[data-frpc-tab]").forEach(function (tabBtn) {
      var active = tabBtn.getAttribute("data-frpc-tab") === format;
      tabBtn.classList.toggle("active", active);
      tabBtn.setAttribute("aria-selected", active ? "true" : "false");
    });
  }

  function openFrpcModal(btn) {
    var dlg = getFrpcDialog();
    if (!dlg) return;
    frpcReturnFocus = btn;
    activeFrpc = {
      user: btn.getAttribute("data-frpc-user") || "",
      token: btn.getAttribute("data-frpc-token") || "",
      addr: btn.getAttribute("data-frpc-addr") || "",
      port: btn.getAttribute("data-frpc-port") || ""
    };
    var titleEl = document.getElementById("frpc-modal-title");
    if (titleEl) {
      titleEl.textContent = "Cấu hình frpc · " + activeFrpc.user;
    }
    setFrpcTab("toml");
    dlg.showModal();
  }

  function closeFrpcModal() {
    var dlg = getFrpcDialog();
    if (dlg && dlg.open) dlg.close();
    if (frpcReturnFocus && typeof frpcReturnFocus.focus === "function") {
      frpcReturnFocus.focus();
      frpcReturnFocus = null;
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var confirmDlg = getConfirmDialog();
    var okBtn = document.getElementById("confirm-modal-ok");
    var cancelBtn = document.getElementById("confirm-modal-cancel");

    if (okBtn) {
      okBtn.addEventListener("click", function () {
        var fn = pendingAction;
        closeConfirm();
        if (fn) fn();
      });
    }
    if (cancelBtn) {
      cancelBtn.addEventListener("click", closeConfirm);
    }
    if (confirmDlg) {
      confirmDlg.addEventListener("cancel", function (e) {
        e.preventDefault();
        closeConfirm();
      });
      confirmDlg.addEventListener("click", function (e) {
        if (e.target === confirmDlg) closeConfirm();
      });
    }

    var frpcDlg = getFrpcDialog();
    var frpcClose = document.getElementById("frpc-modal-close");
    if (frpcClose) {
      frpcClose.addEventListener("click", closeFrpcModal);
    }
    if (frpcDlg) {
      frpcDlg.addEventListener("cancel", function (e) {
        e.preventDefault();
        closeFrpcModal();
      });
      frpcDlg.addEventListener("click", function (e) {
        if (e.target === frpcDlg) closeFrpcModal();
      });
    }
  });

  // Intercept standard form submissions carrying data-confirm-message.
  document.addEventListener("submit", function (event) {
    var form = event.target.closest("form[data-confirm-message]");
    if (!form) return;
    if (form.dataset.confirmed === "1") {
      form.dataset.confirmed = "";
      return;
    }
    event.preventDefault();
    event.stopImmediatePropagation();
    openConfirm(
      {
        title: form.getAttribute("data-confirm-title") || "Xác nhận thao tác",
        message: form.getAttribute("data-confirm-message"),
        okLabel: form.getAttribute("data-confirm-ok") || "Xác nhận",
        danger: form.getAttribute("data-confirm-danger") === "true",
        onConfirm: function () {
          form.dataset.confirmed = "1";
          if (typeof form.requestSubmit === "function") {
            form.requestSubmit();
          } else {
            form.submit();
          }
        }
      },
      event.submitter || form.querySelector('button[type="submit"]')
    );
  }, true);

  // Intercept htmx element requests carrying data-confirm-message.
  document.addEventListener("htmx:confirm", function (event) {
    var elt = event.detail && event.detail.elt;
    if (!elt) return;
    var msg = elt.getAttribute("data-confirm-message");
    if (!msg) return;
    event.preventDefault();
    openConfirm(
      {
        title: elt.getAttribute("data-confirm-title") || "Xác nhận thao tác",
        message: msg,
        okLabel: elt.getAttribute("data-confirm-ok") || "Xác nhận",
        danger: elt.getAttribute("data-confirm-danger") === "true",
        onConfirm: function () {
          event.detail.issueRequest(true);
        }
      },
      elt
    );
  });

  // Delegate frpc config preview modal clicks and tabs.
  document.addEventListener("click", function (event) {
    var openBtn = event.target.closest("[data-open-frpc]");
    if (openBtn) {
      openFrpcModal(openBtn);
      return;
    }
    var tabBtn = event.target.closest("[data-frpc-tab]");
    if (tabBtn) {
      setFrpcTab(tabBtn.getAttribute("data-frpc-tab") || "toml");
    }
  });
})();
