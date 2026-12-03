/**
 * HTTP 安全標頭檢測工具 - Cloudflare Worker 代理
 *
 * 用途：搭配 GitHub Pages 靜態前端使用，負責發送 HTTP 請求、
 * 逐跳收集導頁前／導頁後的完整回應標頭（含多個 Set-Cookie），
 * 並對最終頁面執行 CORS Origin 探測。
 *
 * 部署方式：
 * 1. 登入 Cloudflare Dashboard -> Workers & Pages -> Create Worker
 * 2. 點 Edit code，將此檔案完整貼上並 Deploy
 * 3. 將產生的 *.workers.dev 網址填入 web/config.js (與 docs/config.js) 的 workerUrl
 */

const DEFAULT_TIMEOUT_MS = 10000;
const MAX_TIMEOUT_MS = 30000;
const DEFAULT_MAX_REDIRECTS = 10;
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);
const CORS_PROBE_ORIGIN = "https://evil.example";

// 若要限制只有特定 GitHub Pages 網域能呼叫此 Worker，可將 "*" 改為你的網域陣列，例如：
// const ALLOWED_ORIGINS = ["https://your-username.github.io"];
const ALLOWED_ORIGINS = ["*"];

const USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 HeaderScan/1.0";

function corsHeaders(request) {
  const origin = request.headers.get("Origin") || "";
  let allowOrigin = "*";
  if (!ALLOWED_ORIGINS.includes("*")) {
    allowOrigin = ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0] || "";
  }
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}

function jsonResponse(request, status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders(request),
    },
  });
}

function isOriginAllowed(request) {
  if (ALLOWED_ORIGINS.includes("*")) return true;
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  return ALLOWED_ORIGINS.includes(origin);
}

function isPrivateOrBlockedHost(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return true;
  }

  // IPv4 私有／保留網段檢查
  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [a, b, c, d] = ipv4Match.slice(1).map(Number);
    if ([a, b, c, d].some((n) => n < 0 || n > 255)) return true;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }

  // IPv6 迴環／私有網段檢查
  if (host.includes(":")) {
    if (host === "::" || host === "::1") return true;
    if (host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd")) return true;
    if (host.startsWith("::ffff:")) return true;
  }

  return false;
}

function normalizeUrl(raw) {
  let value = String(raw || "").trim();
  if (!value) {
    throw new Error("請輸入要檢測的網址。");
  }
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(value)) {
    value = "https://" + value;
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("網址格式不正確，請確認後再試。");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("只支援 http:// 或 https:// 網址。");
  }
  if (parsed.username || parsed.password) {
    throw new Error("網址不可包含帳號或密碼。");
  }
  if (isPrivateOrBlockedHost(parsed.hostname)) {
    throw new Error("基於安全限制，雲端代理不允許掃描 localhost 或內網位址。");
  }
  return parsed.toString();
}

function extractHeaders(headers) {
  const pairs = [];
  for (const [key, value] of headers.entries()) {
    if (key.toLowerCase() === "set-cookie") continue;
    pairs.push([key, value]);
  }
  let cookies = [];
  if (typeof headers.getSetCookie === "function") {
    cookies = headers.getSetCookie();
  } else if (typeof headers.getAll === "function") {
    cookies = headers.getAll("set-cookie");
  } else {
    const single = headers.get("set-cookie");
    if (single) cookies = [single];
  }
  for (const cookie of cookies) {
    pairs.push(["set-cookie", cookie]);
  }
  return pairs;
}

function updateCookieJar(jar, headers) {
  for (const [key, value] of headers) {
    if (key.toLowerCase() !== "set-cookie") continue;
    const firstPart = value.split(";")[0] || "";
    const eqIndex = firstPart.indexOf("=");
    if (eqIndex <= 0) continue;
    const name = firstPart.slice(0, eqIndex).trim();
    const val = firstPart.slice(eqIndex + 1).trim();
    if (name) jar.set(name, val);
  }
}

function buildCookieHeader(jar) {
  if (!jar.size) return "";
  return Array.from(jar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

async function fetchOnce(url, timeoutMs, cookieHeader, extraHeaders = {}) {
  const started = Date.now();
  const reqHeaders = {
    "User-Agent": USER_AGENT,
    "Accept":
      "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    ...extraHeaders,
  };
  if (cookieHeader) {
    reqHeaders["Cookie"] = cookieHeader;
  }

  let response;
  try {
    response = await fetch(url, {
      method: "GET",
      redirect: "manual",
      headers: reqHeaders,
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const msg = err && err.message ? err.message : String(err);
    if (err && (err.name === "TimeoutError" || /abort|timeout/i.test(msg))) {
      throw new Error(`連線逾時（超過 ${Math.round(timeoutMs / 1000)} 秒）：${url}`);
    }
    throw new Error(`無法連線至 ${url}：${msg}`);
  }

  // 消耗或取消 body，避免 Worker 資源警告
  try {
    if (response.body) {
      await response.body.cancel();
    }
  } catch {
    // ignore
  }

  return {
    status: response.status,
    reason: response.statusText || "",
    headers: extractHeaders(response.headers),
    elapsed_ms: Date.now() - started,
  };
}

async function handleScan(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse(request, 400, { error: "請求格式不是有效的 JSON。" });
  }

  if (!body || typeof body.url !== "string" || !body.url.trim()) {
    return jsonResponse(request, 400, { error: "請輸入要檢測的網址。" });
  }

  const inputUrl = body.url.trim();
  let targetUrl;
  try {
    targetUrl = normalizeUrl(inputUrl);
  } catch (err) {
    return jsonResponse(request, 400, { error: err.message });
  }

  const timeoutSec = Math.min(30, Math.max(3, Number(body.timeout) || 10));
  const timeoutMs = Math.min(MAX_TIMEOUT_MS, timeoutSec * 1000);
  const maxRedirects = Math.min(15, Math.max(1, Number(body.max_redirects) || DEFAULT_MAX_REDIRECTS));

  const scanStarted = Date.now();
  const startedAt = new Date().toISOString();
  const hops = [];
  const warnings = [];
  const cookieJar = new Map();
  const visited = new Set();

  let currentUrl = targetUrl;
  try {
    for (let index = 0; index <= maxRedirects; index++) {
      if (visited.has(currentUrl)) {
        warnings.push(`偵測到導頁循環，已於 ${currentUrl} 停止。`);
        break;
      }
      visited.add(currentUrl);

      const resp = await fetchOnce(currentUrl, timeoutMs, buildCookieHeader(cookieJar));
      updateCookieJar(cookieJar, resp.headers);

      let location = null;
      const locPair = resp.headers.find(([k]) => k.toLowerCase() === "location");
      if (REDIRECT_CODES.has(resp.status) && locPair && locPair[1]) {
        try {
          const resolved = new URL(locPair[1].trim(), currentUrl);
          if (resolved.protocol === "http:" || resolved.protocol === "https:") {
            location = resolved.toString();
          }
        } catch {
          location = null;
        }
      }

      let note = "";
      if (index === 0) {
        note = location ? "原始請求（導頁前）" : "原始請求（無導頁）";
      } else if (location) {
        note = `導頁中第 ${index} 跳`;
      } else {
        note = `導頁後最終頁面（第 ${index} 跳）`;
      }

      hops.push({
        index,
        url: currentUrl,
        status: resp.status,
        reason: resp.reason,
        elapsed_ms: resp.elapsed_ms,
        location,
        note,
        headers: resp.headers,
      });

      if (!location) break;

      if (isPrivateOrBlockedHost(new URL(location).hostname)) {
        warnings.push(`導頁目標 ${location} 屬於內網或受限制位址，已停止追蹤。`);
        break;
      }

      if (index === maxRedirects) {
        warnings.push(`已達最大導頁次數上限（${maxRedirects} 跳），後續導頁未繼續追蹤。`);
        break;
      }

      currentUrl = location;
    }
  } catch (err) {
    return jsonResponse(request, 400, {
      error: err && err.message ? err.message : "掃描失敗。",
    });
  }

  const finalUrl = hops.length ? hops[hops.length - 1].url : targetUrl;
  let corsProbe = {};
  try {
    const probeResp = await fetchOnce(finalUrl, timeoutMs, buildCookieHeader(cookieJar), {
      Origin: CORS_PROBE_ORIGIN,
    });
    corsProbe = { url: finalUrl, headers: probeResp.headers };
  } catch (err) {
    corsProbe = { url: finalUrl, error: err && err.message ? err.message : String(err) };
  }

  return jsonResponse(request, 200, {
    input_url: inputUrl,
    target_url: targetUrl,
    final_url: finalUrl,
    started_at: startedAt,
    duration_ms: Date.now() - scanStarted,
    hops,
    warnings,
    cors_probe: corsProbe,
  });
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    if (!isOriginAllowed(request)) {
      return jsonResponse(request, 403, { error: "Origin 未被允許存取此掃描代理。" });
    }

    const { pathname } = new URL(request.url);
    if (request.method === "GET" && pathname === "/api/health") {
      return jsonResponse(request, 200, {
        ok: true,
        app: "HTTP 安全標頭檢測工具 (Cloudflare Worker)",
        version: "1.0.0",
      });
    }

    if (request.method === "POST" && (pathname === "/api/scan" || pathname === "/")) {
      return handleScan(request);
    }

    // Let this same Worker serve the static frontend after checking API routes.
    // Configure the Cloudflare Static Assets binding as "ASSETS".
    if (env && env.ASSETS && (request.method === "GET" || request.method === "HEAD")) {
      return env.ASSETS.fetch(request);
    }

    // Keep a useful root response for an API-only deployment without assets.
    if (request.method === "GET" && pathname === "/") {
      return jsonResponse(request, 200, {
        ok: true,
        app: "HTTP 安全標頭檢測工具 (Cloudflare Worker)",
        version: "1.0.0",
      });
    }

    return jsonResponse(request, 404, { error: "找不到 API 路徑。" });
  },
};
