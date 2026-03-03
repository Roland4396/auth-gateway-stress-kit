#!/usr/bin/env node
"use strict";

const net = require("net");

const BASE = process.env.GATEWAY_BASE || "http://127.0.0.1:28100";
const USERNAME = process.env.AUTH_USERNAME || "portal";
const PASSWORD = process.env.AUTH_PASSWORD || "change_this_password_now";
const CONCURRENCY = Number(process.env.STRESS_CONCURRENCY || 20);
const REQUESTS = Number(process.env.STRESS_REQUESTS || 120);
const TIMEOUT_MS = Number(process.env.STRESS_TIMEOUT_MS || 30000);
const JITTER_MS = Number(process.env.STRESS_JITTER_MS || 120);
const OVERSIZE_BYTES = Number(process.env.STRESS_OVERSIZE_BYTES || 22 * 1024 * 1024);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function pct(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.floor(sorted.length * p)),
  );
  return sorted[idx];
}

function statusMap(results) {
  const out = new Map();
  for (const r of results) {
    out.set(r.status, (out.get(r.status) || 0) + 1);
  }
  return Object.fromEntries([...out.entries()].sort((a, b) => String(a[0]).localeCompare(String(b[0]))));
}

class GatewayClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.cookies = new Map();
    this.csrfToken = "";
  }

  cookieHeader() {
    if (!this.cookies.size) return "";
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
  }

  updateCookies(res) {
    const setCookies = typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [];
    for (const raw of setCookies) {
      const first = raw.split(";")[0];
      const eq = first.indexOf("=");
      if (eq <= 0) continue;
      this.cookies.set(first.slice(0, eq).trim(), first.slice(eq + 1).trim());
    }
  }

  async request(path, options = {}) {
    const headers = {
      "x-forwarded-proto": "https",
      ...(options.headers || {}),
    };
    const cookie = this.cookieHeader();
    if (cookie) headers.cookie = cookie;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs || TIMEOUT_MS);
    const started = Date.now();

    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method: options.method || "GET",
        headers,
        body: options.body,
        redirect: options.redirect || "manual",
        signal: controller.signal,
      });
      this.updateCookies(res);
      return { res, elapsedMs: Date.now() - started };
    } finally {
      clearTimeout(timer);
    }
  }

  async login(username, password) {
    const body = new URLSearchParams({
      username,
      password,
      next: "/",
    });
    const { res } = await this.request("/login", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
    });
    return res.status;
  }

  async fetchCsrf() {
    const { res } = await this.request("/csrf-token");
    const text = await res.text();
    let token = "";
    try {
      token = JSON.parse(text).token || "";
    } catch {
      token = "";
    }
    this.csrfToken = token;
    return { status: res.status, token };
  }

  async getSettings() {
    const { res } = await this.request("/api/settings/get", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-csrf-token": this.csrfToken,
      },
      body: "{}",
    });
    const text = await res.text();
    if (res.status !== 200) {
      return { status: res.status, payload: null, raw: text };
    }
    const data = JSON.parse(text);
    return { status: res.status, payload: JSON.parse(data.settings), raw: "" };
  }

  async saveSettings(payloadString) {
    const { res, elapsedMs } = await this.request("/api/settings/save", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-csrf-token": this.csrfToken,
      },
      body: payloadString,
    });
    const text = await res.text();
    return { status: res.status, elapsedMs, text };
  }
}

async function testWsUnauthorized() {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port: 28100 });
    let data = "";
    const timeout = setTimeout(() => {
      socket.destroy();
      reject(new Error("WS unauth check timed out"));
    }, 5000);

    socket.on("connect", () => {
      socket.write(
        [
          "GET /socket.io/?EIO=4&transport=websocket HTTP/1.1",
          "Host: 127.0.0.1:28100",
          "Connection: Upgrade",
          "Upgrade: websocket",
          "Sec-WebSocket-Key: SGVsbG8sV29ybGQhIQ==",
          "Sec-WebSocket-Version: 13",
          "",
          "",
        ].join("\r\n"),
      );
    });

    socket.on("data", (chunk) => {
      data += chunk.toString("utf8");
      if (data.includes("\r\n\r\n")) {
        clearTimeout(timeout);
        socket.destroy();
        resolve(data.split("\r\n")[0] || "");
      }
    });

    socket.on("error", (err) => {
      clearTimeout(timeout);
      reject(err);
    });
  });
}

async function main() {
  const report = [];
  const push = (name, ok, detail = "") => {
    report.push({ name, ok, detail });
    const marker = ok ? "PASS" : "FAIL";
    console.log(`[${marker}] ${name}${detail ? ` - ${detail}` : ""}`);
  };

  const unauthed = new GatewayClient(BASE);
  const unauthGet = await unauthed.request("/api/settings/get", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  push("Unauth API should be 401", unauthGet.res.status === 401, `status=${unauthGet.res.status}`);

  const wsFirstLine = await testWsUnauthorized();
  push("Unauth WebSocket upgrade should be 401", wsFirstLine.includes("401"), wsFirstLine);

  const client = new GatewayClient(BASE);
  const loginStatus = await client.login(USERNAME, PASSWORD);
  push("Login should redirect", loginStatus === 302, `status=${loginStatus}`);

  const csrf = await client.fetchCsrf();
  push("CSRF token should be available", csrf.status === 200 && Boolean(csrf.token), `status=${csrf.status}`);

  const entry = await client.request("/");
  const entryCache = entry.res.headers.get("cache-control") || "";
  push("Entry should be non-cacheable", entryCache.includes("no-store"), `cache-control=${entryCache || "none"}`);

  const csrfAgain = await client.request("/csrf-token");
  const csrfCache = csrfAgain.res.headers.get("cache-control") || "";
  push("CSRF endpoint should be non-cacheable", csrfCache.includes("no-store"), `cache-control=${csrfCache || "none"}`);

  const settings = await client.getSettings();
  push("Settings get should succeed", settings.status === 200 && settings.payload, `status=${settings.status}`);
  if (!settings.payload) {
    throw new Error("Cannot continue without settings payload");
  }

  const payloadString = JSON.stringify(settings.payload);
  const baselineSave = await client.saveSettings(payloadString);
  push("Baseline settings save should succeed", baselineSave.status === 200, `status=${baselineSave.status}, ${baselineSave.elapsedMs}ms`);

  const results = [];
  let cursor = 0;
  async function worker() {
    while (true) {
      const idx = cursor;
      cursor += 1;
      if (idx >= REQUESTS) return;
      if (JITTER_MS > 0) {
        await sleep(Math.floor(Math.random() * JITTER_MS));
      }
      try {
        const r = await client.saveSettings(payloadString);
        results.push({ index: idx, status: r.status, elapsedMs: r.elapsedMs });
      } catch (err) {
        results.push({ index: idx, status: "ERR", elapsedMs: -1, error: String(err.message || err) });
      }
    }
  }

  const startedAt = Date.now();
  await Promise.all(
    Array.from({ length: Math.max(1, CONCURRENCY) }, () => worker()),
  );
  const totalElapsedMs = Date.now() - startedAt;
  const okCount = results.filter((r) => r.status === 200).length;
  const failCount = results.length - okCount;
  const latencies = results.filter((r) => typeof r.elapsedMs === "number" && r.elapsedMs >= 0).map((r) => r.elapsedMs).sort((a, b) => a - b);
  push(
    "Concurrent settings save stress",
    failCount === 0,
    `requests=${results.length}, concurrency=${CONCURRENCY}, ok=${okCount}, fail=${failCount}, p50=${pct(latencies, 0.5)}ms, p95=${pct(latencies, 0.95)}ms, max=${latencies[latencies.length - 1] || 0}ms, total=${totalElapsedMs}ms, statuses=${JSON.stringify(statusMap(results))}`,
  );

  const oversizePayload = JSON.stringify({ probe: "x".repeat(OVERSIZE_BYTES) });
  const oversize = await client.saveSettings(oversizePayload);
  push("Oversize payload should be rejected", oversize.status === 413, `status=${oversize.status}`);

  const logoutGet = await client.request("/logout");
  push("GET /logout should redirect", logoutGet.res.status === 302, `status=${logoutGet.res.status}`);

  const afterLogoutGet = await client.request("/api/settings/get", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  push("After logout, API should return 401", afterLogoutGet.res.status === 401, `status=${afterLogoutGet.res.status}`);

  const reloginStatus = await client.login(USERNAME, PASSWORD);
  push("Re-login should redirect", reloginStatus === 302, `status=${reloginStatus}`);
  const csrf2 = await client.fetchCsrf();
  push("Re-login CSRF should work", csrf2.status === 200 && Boolean(csrf2.token), `status=${csrf2.status}`);

  const logoutPost = await client.request("/logout", { method: "POST" });
  push("POST /logout should redirect", logoutPost.res.status === 302, `status=${logoutPost.res.status}`);

  const failed = report.filter((x) => !x.ok);
  console.log("\n=== SUMMARY ===");
  console.log(`base=${BASE}`);
  console.log(`failed=${failed.length}/${report.length}`);
  if (failed.length > 0) {
    for (const item of failed) {
      console.log(`- ${item.name}: ${item.detail}`);
    }
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("stress-auth fatal:", err);
  process.exit(1);
});
