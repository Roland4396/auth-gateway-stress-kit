const http = require("http");
const path = require("path");
const crypto = require("crypto");
const { Readable } = require("stream");
const httpProxy = require("http-proxy");

const express = require("express");
const helmet = require("helmet");
const session = require("express-session");
const rateLimit = require("express-rate-limit");
const { createProxyMiddleware } = require("http-proxy-middleware");

const PORT = Number(process.env.PORT || 28100);
const TARGET_URL = process.env.TARGET_URL || "https://sillytavern:28000";
const AUTH_USERNAME = process.env.AUTH_USERNAME || "";
const AUTH_PASSWORD = process.env.AUTH_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const SESSION_COOKIE_SECURE = (process.env.SESSION_COOKIE_SECURE || "auto")
  .toLowerCase()
  .trim();
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS || 8 * 60 * 60 * 1000);
const REMEMBER_TTL_MS = Number(
  process.env.REMEMBER_TTL_MS || 30 * 24 * 60 * 60 * 1000,
);
const RATE_LIMIT_WINDOW_MS = Number(
  process.env.RATE_LIMIT_WINDOW_MS || 15 * 60 * 1000,
);
const RATE_LIMIT_MAX = Number(process.env.RATE_LIMIT_MAX || 10);
const PROXY_TIMEOUT_MS = Number(
  process.env.PROXY_TIMEOUT_MS || 60 * 60 * 1000,
);
const CHATU8_STORAGE_MAX_BYTES = Number(
  process.env.CHATU8_STORAGE_MAX_BYTES || 256 * 1024,
);
const CHATU8_STORAGE_MAX_ITEMS = Number(
  process.env.CHATU8_STORAGE_MAX_ITEMS || 800,
);
const CHATU8_LOG_MAX_BYTES = Number(
  process.env.CHATU8_LOG_MAX_BYTES || 64 * 1024,
);
const SETTINGS_SAVE_BODY_LIMIT_BYTES = Number(
  process.env.SETTINGS_SAVE_BODY_LIMIT_BYTES || 20 * 1024 * 1024,
);

if (!AUTH_USERNAME || !AUTH_PASSWORD || !SESSION_SECRET) {
  console.error(
    "Missing required envs: AUTH_USERNAME, AUTH_PASSWORD, SESSION_SECRET",
  );
  process.exit(1);
}

function safeEquals(a, b) {
  const left = Buffer.from(String(a), "utf8");
  const right = Buffer.from(String(b), "utf8");
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

function isAuthenticated(req) {
  return Boolean(req.session && req.session.authenticated === true);
}

function sanitizeNext(nextValue) {
  if (typeof nextValue !== "string") return "/";
  if (!nextValue.startsWith("/") || nextValue.startsWith("//")) return "/";
  if (nextValue.startsWith("/login") || nextValue.startsWith("/logout")) {
    return "/";
  }
  return nextValue;
}

function escapeHtmlAttr(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("\"", "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function isApiRequest(req) {
  if (req.path.startsWith("/api/")) return true;
  const accept = String(req.headers.accept || "").toLowerCase();
  return accept.includes("application/json");
}

function shouldLogRequest(pathname, statusCode) {
  if (statusCode >= 400) return true;
  return (
    pathname === "/login" ||
    pathname === "/logout" ||
    pathname === "/api/backends/chat-completions/generate" ||
    pathname === "/api/chats/save" ||
    pathname === "/api/settings/save" ||
    pathname.startsWith("/api/tokenizers/openai/count")
  );
}

function jsonBytes(value) {
  return Buffer.byteLength(JSON.stringify(value ?? null), "utf8");
}

function tailUtf8(value, maxBytes) {
  if (typeof value !== "string") return "";
  const buf = Buffer.from(value, "utf8");
  if (buf.length <= maxBytes) return value;
  return buf.slice(buf.length - maxBytes).toString("utf8");
}

function compactObjectBySize(value, maxBytes, maxItems) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return {};
  }

  const entries = Object.entries(value);
  const kept = [];
  let usedBytes = 2; // "{}"

  for (let i = entries.length - 1; i >= 0; i -= 1) {
    if (kept.length >= maxItems) break;
    const [key, item] = entries[i];
    const pairBytes = Buffer.byteLength(JSON.stringify({ [key]: item }), "utf8") - 2;
    const commaBytes = kept.length > 0 ? 1 : 0;
    if (usedBytes + commaBytes + pairBytes > maxBytes) {
      continue;
    }
    kept.push([key, item]);
    usedBytes += commaBytes + pairBytes;
  }

  kept.reverse();
  return Object.fromEntries(kept);
}

function sanitizeStChatu8Settings(payload) {
  const ext = payload?.extension_settings;
  if (!ext || typeof ext !== "object") return { changed: false, details: [] };

  const settings = ext["st-chatu8"];
  if (!settings || typeof settings !== "object") return { changed: false, details: [] };

  const details = [];

  if (
    settings.jiuguanStorage &&
    typeof settings.jiuguanStorage === "object" &&
    !Array.isArray(settings.jiuguanStorage)
  ) {
    const beforeBytes = jsonBytes(settings.jiuguanStorage);
    const beforeItems = Object.keys(settings.jiuguanStorage).length;
    if (beforeBytes > CHATU8_STORAGE_MAX_BYTES || beforeItems > CHATU8_STORAGE_MAX_ITEMS) {
      settings.jiuguanStorage = compactObjectBySize(
        settings.jiuguanStorage,
        CHATU8_STORAGE_MAX_BYTES,
        CHATU8_STORAGE_MAX_ITEMS,
      );
      const afterBytes = jsonBytes(settings.jiuguanStorage);
      const afterItems = Object.keys(settings.jiuguanStorage).length;
      details.push(
        `jiuguanStorage ${beforeBytes}B/${beforeItems} -> ${afterBytes}B/${afterItems}`,
      );
    }
  }

  if (typeof settings.log === "string") {
    const beforeBytes = Buffer.byteLength(settings.log, "utf8");
    if (beforeBytes > CHATU8_LOG_MAX_BYTES) {
      settings.log = tailUtf8(settings.log, CHATU8_LOG_MAX_BYTES);
      const afterBytes = Buffer.byteLength(settings.log, "utf8");
      details.push(`log ${beforeBytes}B -> ${afterBytes}B`);
    }
  }

  return { changed: details.length > 0, details };
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;

    function done(err, buf) {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(buf);
    }

    req.on("data", (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        const err = new Error("Payload too large");
        err.statusCode = 413;
        done(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => done(null, Buffer.concat(chunks)));
    req.on("aborted", () => {
      const err = new Error("Client aborted request");
      err.code = "CLIENT_ABORT";
      done(err);
    });
    req.on("error", (err) => done(err));
  });
}

function loginPageHtml(error, nextPath) {
  const errorBlock = error
    ? '<p class="notice notice-error">账号或密码错误，请重试。</p>'
    : "";

  return `<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>访问入口</title>
    <link rel="stylesheet" href="/static/style.css" />
  </head>
  <body>
    <main class="card">
      <h1>访问入口</h1>
      <p class="desc">请输入凭据以继续访问。</p>
      ${errorBlock}
      <form action="/login" method="post" autocomplete="on">
        <input type="hidden" name="next" value="${escapeHtmlAttr(nextPath)}" />
        <label for="username">账号</label>
        <input id="username" name="username" type="text" autocomplete="username" required />
        <label for="password">密码</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required />
        <label class="remember">
          <input type="checkbox" name="remember" />
          <span>记住登录状态（30 天）</span>
        </label>
        <button type="submit">登录</button>
      </form>
    </main>
  </body>
</html>`;
}

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);

let cookieSecure = "auto";
if (SESSION_COOKIE_SECURE === "true") {
  cookieSecure = true;
} else if (SESSION_COOKIE_SECURE === "false") {
  cookieSecure = false;
}

app.use(
  helmet({
    // SillyTavern and several extensions rely on inline/eval in runtime templates.
    // A strict gateway-level CSP breaks core rendering and extension loading.
    contentSecurityPolicy: false,
  }),
);

app.use(
  "/static",
  express.static(path.join(__dirname, "public"), {
    maxAge: "7d",
    etag: true,
    fallthrough: false,
  }),
);

const sessionParser = session({
  name: "gateway.sid",
  secret: SESSION_SECRET,
  proxy: true,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: cookieSecure,
    maxAge: SESSION_TTL_MS,
  },
});

app.use(sessionParser);

app.use((req, res, next) => {
  const startedAt = Date.now();
  res.on("finish", () => {
    if (!shouldLogRequest(req.path, res.statusCode)) return;
    const elapsedMs = Date.now() - startedAt;
    const authed = isAuthenticated(req) ? "yes" : "no";
    console.log(
      `[gateway] ${req.ip} ${req.method} ${req.originalUrl} -> ${res.statusCode} ${elapsedMs}ms auth=${authed}`,
    );
  });
  next();
});

const loginLimiter = rateLimit({
  windowMs: RATE_LIMIT_WINDOW_MS,
  max: RATE_LIMIT_MAX,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  message: "Too many login attempts. Try again later.",
});

app.get("/__health", (_req, res) => {
  res.status(200).json({ ok: true });
});

app.get("/login", (req, res) => {
  if (isAuthenticated(req)) {
    res.redirect("/");
    return;
  }

  const error = req.query.error === "1";
  const nextPath = sanitizeNext(req.query.next);
  res.status(200).type("html").send(loginPageHtml(error, nextPath));
});

app.post(
  "/login",
  loginLimiter,
  express.urlencoded({ extended: false }),
  (req, res) => {
    const username = req.body?.username || "";
    const password = req.body?.password || "";
    const remember = req.body?.remember === "on";
    const nextPath = sanitizeNext(req.body?.next);

    if (!safeEquals(username, AUTH_USERNAME) || !safeEquals(password, AUTH_PASSWORD)) {
      res.redirect("/login?error=1");
      return;
    }

    req.session.regenerate((regenErr) => {
      if (regenErr) {
        res.status(500).send("Login failed");
        return;
      }

      req.session.authenticated = true;
      req.session.cookie.maxAge = remember ? REMEMBER_TTL_MS : SESSION_TTL_MS;
      req.session.save((saveErr) => {
        if (saveErr) {
          res.status(500).send("Login failed");
          return;
        }
        res.redirect(nextPath);
      });
    });
  },
);

function handleLogout(req, res) {
  if (!req.session) {
    res.redirect("/login");
    return;
  }

  req.session.destroy(() => {
    res.clearCookie("gateway.sid");
    res.redirect("/login");
  });
}

app.post("/logout", handleLogout);
app.get("/logout", handleLogout);

function requireAuth(req, res, next) {
  if (
    req.path === "/login" ||
    req.path === "/logout" ||
    req.path === "/__health" ||
    req.path.startsWith("/static/")
  ) {
    next();
    return;
  }

  if (isAuthenticated(req)) {
    next();
    return;
  }

  if (isApiRequest(req)) {
    res.status(401).json({
      error: "AUTH_REQUIRED",
      login: "/login",
    });
    return;
  }

  const nextPath = encodeURIComponent(req.originalUrl || "/");
  res.redirect(`/login?next=${nextPath}`);
}

app.use(requireAuth);

const settingsSaveProxy = httpProxy.createProxyServer({
  target: TARGET_URL,
  changeOrigin: true,
  secure: false,
  xfwd: true,
  proxyTimeout: PROXY_TIMEOUT_MS,
  timeout: PROXY_TIMEOUT_MS,
});

settingsSaveProxy.on("proxyReq", (proxyReq, req) => {
  const cl = req.headers["content-length"];
  if (cl) proxyReq.setHeader("Content-Length", cl);
  if (req.headers["content-type"]) {
    proxyReq.setHeader("Content-Type", req.headers["content-type"]);
  }
});

settingsSaveProxy.on("error", (err, _req, res) => {
  console.error("Proxy error (/api/settings/save):", err.message);
  if (res && !res.headersSent) {
    res.statusCode = 502;
    res.end("Upstream unavailable");
  }
});

app.post("/api/settings/save", (req, res) => {
  readRequestBody(req, SETTINGS_SAVE_BODY_LIMIT_BYTES)
    .then((rawBody) => {
      let sanitized = rawBody;
      try {
        const body = JSON.parse(rawBody.toString("utf8"));
        const result = sanitizeStChatu8Settings(body);
        if (result.changed) {
          console.log(`[gateway] sanitized st-chatu8 settings: ${result.details.join(", ")}`);
        }
        sanitized = Buffer.from(JSON.stringify(body), "utf8");
      } catch {
        // Non-JSON payload: passthrough unchanged
      }

      req.headers["content-length"] = String(sanitized.length);
      delete req.headers["transfer-encoding"];

      settingsSaveProxy.web(
        req,
        res,
        {
          buffer: Readable.from([sanitized]),
        },
        (err) => {
          if (err && !res.headersSent) {
            res.status(502).json({ error: "Upstream unavailable" });
          }
        },
      );
    })
    .catch((err) => {
      if (res.headersSent) return;
      if (err && err.statusCode === 413) {
        res.status(413).json({ error: "Payload too large" });
        return;
      }
      if (err && err.code === "CLIENT_ABORT") {
        res.status(499).end();
        return;
      }
      res.status(400).json({ error: err.message || "Invalid request body" });
    });
});

const proxy = createProxyMiddleware({
  target: TARGET_URL,
  changeOrigin: true,
  secure: false,
  ws: true,
  xfwd: true,
  proxyTimeout: PROXY_TIMEOUT_MS,
  timeout: PROXY_TIMEOUT_MS,
  on: {
    proxyReq(proxyReq, req) {
      // Content-Length may have been updated by sanitization middleware
      const cl = req.headers["content-length"];
      if (cl) proxyReq.setHeader("Content-Length", cl);
    },
    proxyRes(proxyRes, req) {
      // iOS/Safari can keep stale cached bootstrap/token responses and get stuck on loading.
      // Force fresh fetch for entry HTML and CSRF token endpoint.
      const url = String(req.url || "");
      const isEntry = url === "/" || url.startsWith("/?");
      const isCsrf = url === "/csrf-token";
      if (!isEntry && !isCsrf) return;

      proxyRes.headers["cache-control"] =
        "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0";
      proxyRes.headers.pragma = "no-cache";
      proxyRes.headers.expires = "0";
      delete proxyRes.headers.etag;
      delete proxyRes.headers["last-modified"];
    },
    error(err, req, res) {
      console.error("Proxy error:", err.message);
      if (res && !res.headersSent) {
        res.status(502).send("Upstream unavailable");
      }
    },
  },
});

app.use("/", proxy);

const server = http.createServer(app);
server.requestTimeout = PROXY_TIMEOUT_MS;
server.timeout = PROXY_TIMEOUT_MS;
server.keepAliveTimeout = 65 * 1000;
server.headersTimeout = Math.max(PROXY_TIMEOUT_MS + 1000, server.keepAliveTimeout + 1000);

server.on("upgrade", (req, socket, head) => {
  const fakeRes = {
    getHeader: () => undefined,
    setHeader: () => undefined,
    end: () => undefined,
    writeHead: () => undefined,
  };

  sessionParser(req, fakeRes, () => {
    if (!isAuthenticated(req)) {
      socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    proxy.upgrade(req, socket, head);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`auth-gateway listening on ${PORT}, upstream ${TARGET_URL}`);
});
