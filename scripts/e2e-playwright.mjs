#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "..");

if (!process.env.PLAYWRIGHT_BROWSERS_PATH) {
  const defaultBrowsers = "/home/ksp/.cache/ms-playwright";
  if (fs.existsSync(defaultBrowsers)) {
    process.env.PLAYWRIGHT_BROWSERS_PATH = defaultBrowsers;
  }
}

function resolvePlaywright() {
  const require = createRequire(import.meta.url);
  const candidates = [];
  if (process.env.NODE_PATH) {
    for (const dir of process.env.NODE_PATH.split(path.delimiter).filter(Boolean)) {
      candidates.push(path.join(dir, "playwright"));
    }
  }
  candidates.push(
    "playwright",
    "/home/ksp/inut-opc/node_modules/playwright",
    path.join(repoRoot, ".toolcache/pw/node_modules/playwright")
  );
  for (const cand of candidates) {
    try {
      return require(cand);
    } catch (_) {
      // try next candidate
    }
  }
  throw new Error(
    "Unable to resolve 'playwright' module (checked NODE_PATH, /home/ksp/inut-opc/node_modules/playwright, .toolcache/pw/node_modules/playwright)"
  );
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealth(baseUrl, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`${baseUrl}/healthz`);
      if (resp.ok) {
        const body = await resp.json();
        if (body && body.status === "ok") return;
      }
    } catch (_) {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/healthz`);
}

function attachMonitors(page, label) {
  const pageErrors = [];
  const consoleErrors = [];
  const cspViolations = [];
  let expectedHttpStatuses = new Set();

  page.on("pageerror", (err) => {
    pageErrors.push(`[${label}] pageerror: ${err?.message || err}`);
  });
  page.on("console", (msg) => {
    if (msg.type() !== "error") return;
    const text = msg.text();
    if (text.startsWith("CSP_VIOLATION:")) {
      cspViolations.push(`[${label}] ${text}`);
      return;
    }
    const m = text.match(/^Failed to load resource: the server responded with a status of (\d{3})\b/);
    if (m && expectedHttpStatuses.has(Number(m[1]))) {
      return;
    }
    consoleErrors.push(`[${label}] console.error: ${text}`);
  });

  async function installInitScript() {
    await page.addInitScript(() => {
      window.__cspViolations = [];
      document.addEventListener("securitypolicyviolation", (e) => {
        const entry = `${e.violatedDirective}:${e.blockedURI || "inline"}`;
        window.__cspViolations.push(entry);
        console.error(`CSP_VIOLATION:${entry}`);
      });
    });
  }

  async function withExpectedHttpStatus(codes, fn) {
    const prev = expectedHttpStatuses;
    expectedHttpStatuses = new Set(codes);
    try {
      return await fn();
    } finally {
      expectedHttpStatuses = prev;
    }
  }

  function assertClean() {
    assert.equal(pageErrors.length, 0, `Unexpected pageerror(s):\n${pageErrors.join("\n")}`);
    assert.equal(consoleErrors.length, 0, `Unexpected console error(s):\n${consoleErrors.join("\n")}`);
    assert.equal(cspViolations.length, 0, `Unexpected CSP violation(s):\n${cspViolations.join("\n")}`);
  }

  return { installInitScript, withExpectedHttpStatus, assertClean };
}

function findChromiumExecutable(chromium) {
  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && fs.existsSync(defaultPath)) {
      return undefined;
    }
  } catch (_) {
    // fall through to browser cache scan
  }
  const cacheDir = process.env.PLAYWRIGHT_BROWSERS_PATH;
  if (!cacheDir || !fs.existsSync(cacheDir)) {
    return undefined;
  }
  const entries = fs.readdirSync(cacheDir).sort().reverse();
  for (const name of entries) {
    if (name.startsWith("chromium_headless_shell-")) {
      const p = path.join(cacheDir, name, "chrome-headless-shell-linux64", "chrome-headless-shell");
      if (fs.existsSync(p)) return p;
    }
  }
  for (const name of entries) {
    if (name.startsWith("chromium-")) {
      const p = path.join(cacheDir, name, "chrome-linux64", "chrome");
      if (fs.existsSync(p)) return p;
    }
  }
  return undefined;
}

async function main() {
  const { chromium } = resolvePlaywright();
  const executablePath = findChromiumExecutable(chromium);
  const binPath = path.join(repoRoot, "bin/frps-deploy-manager");
  assert.ok(fs.existsSync(binPath), `Missing binary: ${binPath}`);

  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const tmpDataDir = fs.mkdtempSync("/tmp/fdm-e2e-");
  const initPass = `InitTest#${crypto.randomBytes(6).toString("hex")}`;
  const adminNewPass = `AdminPass#${crypto.randomBytes(6).toString("hex")}`;
  const mgrTempPass = `MgrTemp#${crypto.randomBytes(6).toString("hex")}`;
  const mgrNewPass = `MgrFinal#${crypto.randomBytes(6).toString("hex")}`;

  let serverLogs = "";
  const child = spawn(binPath, [], {
    cwd: repoRoot,
    env: {
      ...process.env,
      FDM_ADDR: `127.0.0.1:${port}`,
      FDM_DATA_DIR: tmpDataDir,
      FDM_ADMIN_INITIAL_PASSWORD: initPass,
      FDM_CLOUDFLARE_TOKEN: "",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => {
    serverLogs += d.toString();
  });
  child.stderr.on("data", (d) => {
    serverLogs += d.toString();
  });

  let browser;
  try {
    await waitForHealth(baseUrl);
    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });

    const adminCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await adminCtx.newPage();
    const mon = attachMonitors(page, "admin");
    await mon.installInitScript();

    // 1) Unauthenticated redirect & HX-Redirect: /login + Login layout geometry
    console.log("E2E 1/8: Unauthenticated redirect, HX-Redirect, and login layout geometry...");
    await page.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    assert.equal(page.url(), `${baseUrl}/login`, "Unauthenticated / should redirect to /login");

    const hxResp = await adminCtx.request.get(`${baseUrl}/servers/1/frp-users`, {
      headers: { "HX-Request": "true" },
    });
    assert.equal(hxResp.status(), 401, "Unauthenticated HTMX request must return 401");
    assert.equal(hxResp.headers()["hx-redirect"], "/login", "Unauthenticated HTMX must send HX-Redirect: /login");

    const loginGeom = await page.evaluate(() => {
      const card = document.querySelector(".login-card");
      const copy = document.querySelector(".login-copy");
      const cr = card ? card.getBoundingClientRect() : null;
      const cpr = copy ? copy.getBoundingClientRect() : null;
      return {
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
        cardRect: cr ? { x: cr.x, width: cr.width, height: cr.height } : null,
        copyRect: cpr ? { x: cpr.x, width: cpr.width, height: cpr.height } : null,
      };
    });
    assert.ok(loginGeom.scrollWidth <= loginGeom.innerWidth, `Horizontal overflow on /login: ${JSON.stringify(loginGeom)}`);
    assert.ok(loginGeom.cardRect && loginGeom.cardRect.width >= 260 && loginGeom.cardRect.height >= 200, "Invalid .login-card box");
    assert.ok(loginGeom.copyRect && loginGeom.copyRect.width >= 260, "Invalid .login-copy box on desktop");

    // 2) First-login forced /change-password -> /login?changed=1 -> login with new password
    console.log("E2E 2/8: First-login forced /change-password flow...");
    await page.fill('input[name="username"]', "admin");
    await page.fill('input[name="password"]', initPass);
    await Promise.all([page.waitForURL(`${baseUrl}/change-password`), page.click('form[action="/login"] button[type="submit"]')]);

    assert.equal(await page.locator(".sidebar").count(), 0, "Sidebar must be hidden on forced change-password");
    assert.equal(await page.locator("[data-nav-toggle]").count(), 0, "Nav toggle must be hidden on forced change-password");
    assert.equal(await page.locator('input[name="current_password"]').count(), 0, "MustChange must not ask for current_password");

    await page.fill('input[name="password"]', adminNewPass);
    await page.fill('input[name="confirm"]', adminNewPass);
    await Promise.all([page.waitForURL(`${baseUrl}/login?changed=1`), page.click('form[action="/change-password"] button[type="submit"]')]);
    const changedNotice = await page.locator(".notice.success").textContent();
    assert.ok(changedNotice && changedNotice.includes("Mật khẩu đã được cập nhật"), `Missing changed=1 banner: ${changedNotice}`);

    await page.fill('input[name="username"]', "admin");
    await page.fill('input[name="password"]', adminNewPass);
    await Promise.all([page.waitForURL(`${baseUrl}/`), page.click('form[action="/login"] button[type="submit"]')]);

    // 3) Create 2 Servers + form UX (auth_kind toggles key_ref; duplicate port shows inline field error)
    console.log("E2E 3/8: Create 2 servers and verify form UX + inline field validation...");
    await page.goto(`${baseUrl}/servers/new`, { waitUntil: "networkidle" });
    assert.equal(await page.locator('select[name="auth_kind"]').inputValue(), "agent");
    assert.equal(await page.locator('input[name="key_ref"]').isDisabled(), true, "key_ref must be disabled when auth_kind=agent");
    await page.selectOption('select[name="auth_kind"]', "key_path");
    assert.equal(await page.locator('input[name="key_ref"]').isDisabled(), false, "key_ref must be enabled when auth_kind=key_path");
    await page.selectOption('select[name="auth_kind"]', "agent");
    assert.equal(await page.locator('input[name="key_ref"]').isDisabled(), true);

    await page.fill('input[name="name"]', "srv-alpha");
    await page.fill('input[name="host"]', "203.0.113.10");
    await page.fill('input[name="domain"]', "alpha.example.com");
    await page.fill('input[name="cert_email"]', "ops@example.com");
    await page.fill('input[name="dashboard_port"]', "9000"); // duplicate of bind_port 9000

    await mon.withExpectedHttpStatus([400], async () => {
      await Promise.all([page.waitForURL(`${baseUrl}/servers`), page.click('form[action="/servers"] button[type="submit"]')]);
    });
    assert.ok(await page.locator(".notice.error").isVisible(), "Expected top error notice on duplicate port");
    const fieldErrText = await page.locator(".field-err").first().textContent();
    assert.ok(fieldErrText && fieldErrText.includes("9000"), `Expected inline field-err mentioning 9000, got: ${fieldErrText}`);

    await page.fill('input[name="dashboard_port"]', "9001");
    await Promise.all([page.waitForURL(`${baseUrl}/servers/1`), page.click('form[action="/servers"] button[type="submit"]')]);

    await page.goto(`${baseUrl}/servers/new`, { waitUntil: "networkidle" });
    await page.fill('input[name="name"]', "srv-beta");
    await page.fill('input[name="host"]', "203.0.113.11");
    await page.fill('input[name="project"]', "frps-beta");
    await page.fill('input[name="domain"]', "beta.example.com");
    await page.fill('input[name="cert_email"]', "ops@example.com");
    await page.fill('input[name="bind_port"]', "9100");
    await page.fill('input[name="dashboard_port"]', "9101");
    await page.fill('input[name="vhost_http_port"]', "9102");
    await page.fill('input[name="fpmu_port"]', "9103");
    await Promise.all([page.waitForURL(`${baseUrl}/servers/2`), page.click('form[action="/servers"] button[type="submit"]')]);

    // 4) Fleet Overview (/): KPI cards, table.js search, status filter & column sort
    console.log("E2E 4/8: Fleet overview KPIs, search, status filter, and sort...");
    await page.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    assert.equal(await page.locator(".metric-card").count(), 4);
    assert.equal((await page.locator(".metric-card b").first().textContent())?.trim(), "2");
    assert.equal(await page.locator("#servers-body tr[data-server-id]").count(), 2);

    await page.fill("#servers-search", "beta");
    assert.equal(await page.locator("#servers-body tr[data-server-id]:not(.hidden)").count(), 1);
    assert.ok(await page.locator('#servers-body tr[data-server-id="2"]:not(.hidden)').isVisible());

    await page.fill("#servers-search", "");
    await page.selectOption("#servers-status-filter", "ready");
    assert.equal(await page.locator("#servers-body tr[data-server-id]:not(.hidden)").count(), 0);
    assert.ok(await page.locator("#servers-body tr.js-empty-row").isVisible());
    await page.selectOption("#servers-status-filter", "");
    assert.equal(await page.locator("#servers-body tr[data-server-id]:not(.hidden)").count(), 2);

    // Default sort is name asc (srv-alpha, srv-beta). Click name sort -> desc (srv-beta, srv-alpha).
    await page.click('button[data-table-sort="servers"][data-sort-key="name"]');
    const namesDesc = await page.locator("#servers-body tr[data-server-id]").evaluateAll((rows) => rows.map((r) => r.dataset.name));
    assert.deepEqual(namesDesc, ["srv-beta", "srv-alpha"]);
    await page.click('button[data-table-sort="servers"][data-sort-key="name"]');
    const namesAsc = await page.locator("#servers-body tr[data-server-id]").evaluateAll((rows) => rows.map((r) => r.dataset.name));
    assert.deepEqual(namesAsc, ["srv-alpha", "srv-beta"]);

    // 5) server_detail 4-tab switching + FRP user add -> #frpc-modal (TOML & INI, no table collapse) -> #confirm-modal rotate
    console.log("E2E 5/8: server_detail 4-tab switching, FRP user add, frpc modal, and confirm modal...");
    await page.goto(`${baseUrl}/servers/1`, { waitUntil: "networkidle" });
    for (const [tab, checkSel] of [
      ["overview", ".facts-card"],
      ["certs", "#cert-panel .cert-panel"],
      ["deploy", ".danger-delete-form"],
      ["users", "#frp-users .create-user-form"],
    ]) {
      await Promise.all([
        page.waitForURL(`${baseUrl}/servers/1?tab=${tab}`),
        page.click(`.tab-nav a[href="/servers/1?tab=${tab}"]`),
      ]);
      await page.locator(checkSel).waitFor({ state: "visible" });
    }

    await page.fill('.create-user-form input[name="username"]', "cam-01");
    await page.click('.create-user-form button[type="submit"]');
    await page.locator(".credential-banner").waitFor({ state: "visible" });
    const rowCam = page.locator('#frp-users-body tr[data-name="cam-01"]');
    await rowCam.waitFor({ state: "visible" });
    const tokenBefore = (await rowCam.locator("code.tok").textContent())?.trim();
    assert.ok(tokenBefore && tokenBefore.length >= 16, `Expected generated token, got: ${tokenBefore}`);

    const tableWidthBefore = await page.locator("#frp-users-table").evaluate((el) => el.getBoundingClientRect().width);
    await rowCam.locator("[data-open-frpc]").click();
    assert.equal(await page.locator("#frpc-modal").evaluate((el) => el.open), true, "#frpc-modal must open");
    const tomlText = await page.locator("#frpc-modal-code").textContent();
    assert.ok(tomlText && tomlText.includes('serverAddr = "alpha.example.com"'), `Unexpected TOML text: ${tomlText}`);

    await page.click('[data-frpc-tab="ini"]');
    const iniText = await page.locator("#frpc-modal-code").textContent();
    assert.ok(iniText && iniText.includes("[common]") && iniText.includes("meta_token = "), `Unexpected INI text: ${iniText}`);

    const layoutAfterModal = await page.evaluate(() => ({
      tableWidth: document.getElementById("frp-users-table")?.getBoundingClientRect().width || 0,
      scrollWidth: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
    }));
    assert.ok(layoutAfterModal.tableWidth >= 200 && Math.abs(layoutAfterModal.tableWidth - tableWidthBefore) <= 2, `Table collapsed/shifted: before=${tableWidthBefore} after=${layoutAfterModal.tableWidth}`);
    assert.ok(layoutAfterModal.scrollWidth <= layoutAfterModal.innerWidth, "Viewport overflowed horizontally when #frpc-modal opened");

    await page.click("#frpc-modal-close");
    assert.equal(await page.locator("#frpc-modal").evaluate((el) => el.open), false);

    // Rotate token via #confirm-modal: Cancel aborts, Confirm rotates
    await rowCam.locator('button[hx-post$="/rotate"]').click();
    assert.equal(await page.locator("#confirm-modal").evaluate((el) => el.open), true);
    await page.click("#confirm-modal-cancel");
    assert.equal(await page.locator("#confirm-modal").evaluate((el) => el.open), false);
    assert.equal((await rowCam.locator("code.tok").textContent())?.trim(), tokenBefore, "Cancel must not rotate token");

    await rowCam.locator('button[hx-post$="/rotate"]').click();
    await page.click("#confirm-modal-ok");
    await page.waitForFunction(
      (prev) => {
        const el = document.querySelector('#frp-users-body tr[data-name="cam-01"] code.tok');
        return el && el.textContent && el.textContent.trim() !== prev;
      },
      tokenBefore
    );

    // 6) Create Manager on /accounts + assign Server 1 only -> separate browser context RBAC check
    console.log("E2E 6/8: Create Manager account and verify site-scoped RBAC in separate context...");
    await page.goto(`${baseUrl}/accounts`, { waitUntil: "networkidle" });
    await page.fill('.create-account-card input[name="username"]', "mgr-alpha");
    await page.fill('.create-account-card input[name="password"]', mgrTempPass);
    await page.check('.create-account-card input[name="servers"][value="1"]');
    await Promise.all([page.waitForLoadState("networkidle"), page.click('.create-account-card button[type="submit"]')]);
    const acctNotice = await page.locator(".notice.success").textContent();
    assert.ok(acctNotice && acctNotice.includes("mgr-alpha"), `Expected manager creation notice, got: ${acctNotice}`);

    const mgrCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const mgrPage = await mgrCtx.newPage();
    const mgrMon = attachMonitors(mgrPage, "manager");
    await mgrMon.installInitScript();

    await mgrPage.goto(`${baseUrl}/login`, { waitUntil: "networkidle" });
    await mgrPage.fill('input[name="username"]', "mgr-alpha");
    await mgrPage.fill('input[name="password"]', mgrTempPass);
    await Promise.all([mgrPage.waitForURL(`${baseUrl}/change-password`), mgrPage.click('form[action="/login"] button[type="submit"]')]);
    await mgrPage.fill('input[name="password"]', mgrNewPass);
    await mgrPage.fill('input[name="confirm"]', mgrNewPass);
    await Promise.all([mgrPage.waitForURL(`${baseUrl}/login?changed=1`), mgrPage.click('form[action="/change-password"] button[type="submit"]')]);
    await mgrPage.fill('input[name="username"]', "mgr-alpha");
    await mgrPage.fill('input[name="password"]', mgrNewPass);
    await Promise.all([mgrPage.waitForURL(`${baseUrl}/`), mgrPage.click('form[action="/login"] button[type="submit"]')]);

    assert.equal(await mgrPage.locator("#servers-body tr[data-server-id]").count(), 1, "Manager must only see Server 1");
    assert.ok(await mgrPage.locator('#servers-body tr[data-server-id="1"]').isVisible());
    assert.equal(await mgrPage.locator('#servers-body tr[data-server-id="2"]').count(), 0);

    await mgrMon.withExpectedHttpStatus([403], async () => {
      const respDeploy = await mgrPage.goto(`${baseUrl}/servers/1?tab=deploy`);
      assert.equal(respDeploy?.status(), 403, "Manager accessing ?tab=deploy must get 403");
    });
    await mgrMon.withExpectedHttpStatus([404], async () => {
      const respSrv2 = await mgrPage.goto(`${baseUrl}/servers/2`);
      assert.ok(respSrv2 && (respSrv2.status() === 404 || respSrv2.status() === 403), `Manager accessing unassigned /servers/2 must be denied (got ${respSrv2?.status()})`);
    });

    mgrMon.assertClean();
    await mgrCtx.close();

    // 7) Danger Zone Xóa máy chủ typed-name confirmation
    console.log("E2E 7/8: Danger Zone typed-name server deletion...");
    await page.goto(`${baseUrl}/servers/2?tab=deploy`, { waitUntil: "networkidle" });
    const delBtn = page.locator("button[data-typed-submit]");
    const delInput = page.locator('input[data-typed-confirm="srv-beta"]');
    assert.equal(await delBtn.isDisabled(), true, "Delete button must start disabled");
    await delInput.fill("srv-wrong");
    assert.equal(await delBtn.isDisabled(), true, "Delete button must stay disabled on wrong name");
    await delInput.fill("srv-beta");
    assert.equal(await delBtn.isDisabled(), false, "Delete button must enable when exact server name is typed");
    await Promise.all([page.waitForURL(`${baseUrl}/`), delBtn.click()]);
    assert.equal(await page.locator("#servers-body tr[data-server-id]").count(), 1, "Server 2 must be deleted");

    // 8) Mobile viewport (390x844): open drawer -> Escape -> re-open -> Logout inside drawer
    console.log("E2E 8/8: Mobile drawer Escape focus-return and logout...");
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`${baseUrl}/`, { waitUntil: "networkidle" });
    await page.click("[data-nav-toggle]");
    await page.locator(".sidebar.open").waitFor({ state: "visible" });
    assert.equal(await page.locator("[data-nav-toggle]").getAttribute("aria-expanded"), "true");

    await page.keyboard.press("Escape");
    await page.locator(".sidebar.open").waitFor({ state: "detached" });
    const focusOnToggle = await page.evaluate(() => document.activeElement?.matches("[data-nav-toggle]") || false);
    assert.equal(focusOnToggle, true, "Closing mobile drawer with Escape must return focus to [data-nav-toggle]");

    await page.click("[data-nav-toggle]");
    await page.locator(".sidebar.open").waitFor({ state: "visible" });
    await Promise.all([
      page.waitForURL(`${baseUrl}/login`),
      page.click('.sidebar .drawer-logout-form button[type="submit"]'),
    ]);

    mon.assertClean();
    await adminCtx.close();
    console.log("All 8 Playwright E2E scenarios PASSED (0 pageerror, 0 console errors, 0 CSP violations).");
  } catch (err) {
    console.error("E2E FAILED:", err);
    if (serverLogs) {
      console.error("--- server logs ---\n" + serverLogs);
    }
    process.exitCode = 1;
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    if (!child.killed) {
      child.kill("SIGTERM");
      await new Promise((r) => {
        const t = setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch (_) {}
          r();
        }, 3000);
        child.once("exit", () => {
          clearTimeout(t);
          r();
        });
      });
    }
    fs.rmSync(tmpDataDir, { recursive: true, force: true });
  }
}

main();
