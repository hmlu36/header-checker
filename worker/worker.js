/**
 * Cloudflare Worker: allow-listed HTTP response-header scanner proxy.
 *
 * Required environment variables:
 *   ALLOWED_ORIGINS  Exact browser origins, comma-separated.
 *                    Example: https://ACCOUNT.github.io,http://127.0.0.1:8765
 *   ALLOWED_HOSTS    Exact target hostnames, comma-separated.
 *                    Example: cems.moenv.gov.tw,example.com
 *
 * Redirect targets must also be in ALLOWED_HOSTS. This deliberately is not an
 * unrestricted URL proxy: keep the allow-list limited to sites you own or are
 * authorized to assess.
 */

const MAX_BODY_BYTES = 4096;
const MAX_REDIRECTS = 10;
const MAX_TIMEOUT_MS = 15000;
const USER_AGENT =
  "Mozilla/5.0 (compatible; HeaderCheck/1.0; +https://github.com/)";
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function splitList(value) {
  return String(value || "")
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function originHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = splitList(env.ALLOWED_ORIGINS);
  if (!origin || !allowed.includes(origin.toLowerCase())) return null;
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function jsonResponse(request, env, payload, status = 200) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  const cors = originHeaders(request, env);
  if (cors) {
    for (const [name, value] of Object.entries(cors)) headers.set(name, value);
  }
  return new Response(JSON.stringify(payload), { status, headers });
}

function normalizeTarget(input) {
  if (typeof input !== "string" || !input.trim()) {
    throw new Error("請輸入要檢測的網址。");
  }
  let value = input.replace(/\s+/g, "");
  if (value.length > 2048) throw new Error("網址過長（上限 2048 字元）。");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = `https://${value}`;

  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("網址格式不正確。");
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("只支援 http:// 或 https:// 網址。");
  }
  if (url.username || url.password) {
    throw new Error("網址不可包含帳號或密碼。");
  }
  if (!url.hostname || url.hostname.endsWith(".")) {
    throw new Error("網址缺少有效的主機名稱。");
  }
  if (url.port && !["80", "443"].includes(url.port)) {
    throw new Error("Cloudflare Worker 版只允許 HTTP/HTTPS 標準連接埠（80/443）。");
  }
  url.hash = "";
  return url;
}

function validateTargetHost(url, env) {
  const host = url.hostname.toLowerCase();
  const allowedHosts = splitList(env.ALLOWED_HOSTS);
  if (!allowedHosts.length) {
    throw new Error("Worker 尚未設定 ALLOWED_HOSTS，請先完成 Cloudflare Worker 設定。");
  }
  if (!allowedHosts.includes(host)) {
    throw new Error(
      `不允許掃描此網域：${host}。請只掃描你有權限測試的網域，並由管理者將網域加入 Worker 的 ALLOWED_HOSTS。`,
    );
  }
  // Extra guard: don't permit loopback, private, link-local, or metadata targets.
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ||
    host.includes(":") ||
    host === "metadata.google.internal"
  ) {
    throw new Error("Worker 不允許掃描 localhost 或 IP 位址。");
  }
}

function responseHeaders(response) {
  const pairs = [];
  const cookies =
    typeof response.headers.getSetCookie === "function"
      ? response.headers.getSetCookie()
      : [];
  response.headers.forEach((value, name) => {
    if (name.toLowerCase() !== "set-cookie") pairs.push([name, value]);
  });
  for (const value of cookies) pairs.push(["Set-Cookie", value]);
  return pairs;
}

async function fetchHeaders(url, timeoutMs, origin = null) {
  const headers = new Headers({
    "User-Agent": USER_AGENT,
    Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
    "Cache-Control": "no-cache",
  });
  if (origin) headers.set("Origin", origin);

  const response = await fetch(url.toString(), {
    method: "GET",
    headers,
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
  });
  const result = {
    status: response.status,
    reason: response.statusText || "",
    headers: responseHeaders(response),
  };
  try {
    await response.body?.cancel();
  } catch {
    // The response body is intentionally not read; only response headers matter.
  }
  return result;
}

async function readJsonBody(request) {
  const reader = request.body?.getReader();
  if (!reader) throw new Error("請求內容為空。");
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel();
      throw new Error("請求內容過大。");
    }
    chunks.push(value);
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder().decode(joined));
  } catch {
    throw new Error("請求格式不是有效的 JSON。");
  }
}

async function scan(request, env) {
  const input = await readJsonBody(request);
  const initialUrl = normalizeTarget(input.url);
  const targetUrl = initialUrl.toString();
  const timeoutMs = Math.max(
    3000,
    Math.min(MAX_TIMEOUT_MS, Number(input.timeout || 10000)),
  );
  const allowedOrigins = splitList(env.ALLOWED_ORIGINS);
  if (!allowedOrigins.length) {
    throw new Error("Worker 尚未設定 ALLOWED_ORIGINS，請先完成 Cloudflare Worker 設定。");
  }

  const startedAt = new Date().toISOString();
  const started = Date.now();
  const hops = [];
  const warnings = [];
  const visited = new Set();
  let current = initialUrl;

  for (let index = 0; index <= MAX_REDIRECTS; index += 1) {
    validateTargetHost(current, env);
    const currentKey = current.toString();
    if (visited.has(currentKey)) {
      warnings.push(`偵測到重新導向循環：${currentKey}`);
      break;
    }
    visited.add(currentKey);

    let response;
    const hopStarted = Date.now();
    try {
      response = await fetchHeaders(current, timeoutMs);
    } catch (error) {
      const message =
        error?.name === "TimeoutError" || error?.name === "AbortError"
          ? `連線逾時（${Math.round(timeoutMs / 1000)} 秒）：${current}`
          : `無法取得回應：${error?.message || String(error)}`;
      if (!hops.length) throw new Error(message);
      hops[hops.length - 1].note = message;
      warnings.push(message);
      break;
    }

    const locationValue =
      response.headers.find(
        ([name]) => name.toLowerCase() === "location",
      )?.[1] || null;
    const location = locationValue
      ? new URL(locationValue, current).toString()
      : null;
    const hop = {
      index: hops.length,
      url: current.toString(),
      status: response.status,
      reason: response.reason,
      elapsed_ms: Date.now() - hopStarted,
      headers: response.headers,
      location,
      note: null,
    };
    hops.push(hop);

    if (!REDIRECT_STATUSES.has(response.status)) break;
    if (!location) {
      hop.note = "重新導向回應缺少 Location 標頭，無法繼續。";
      warnings.push(hop.note);
      break;
    }
    let next;
    try {
      next = normalizeTarget(location);
    } catch (error) {
      hop.note = `重新導向目標無效：${error.message}`;
      warnings.push(hop.note);
      break;
    }
    try {
      validateTargetHost(next, env);
    } catch (error) {
      hop.note = `已停止追蹤未授權的導頁目標：${next.hostname}`;
      warnings.push(hop.note);
      break;
    }
    if (visited.has(next.toString())) {
      hop.note = `重新導向循環：${next.toString()}`;
      warnings.push(hop.note);
      break;
    }
    if (index === MAX_REDIRECTS) {
      hop.note = `已達最大導頁次數（${MAX_REDIRECTS}），停止追蹤。`;
      warnings.push(hop.note);
      break;
    }
    current = next;
  }

  if (!hops.length) throw new Error("未取得任何回應。");

  let corsProbe = null;
  if (hops[hops.length - 1].status >= 200) {
    try {
      const finalUrl = new URL(hops[hops.length - 1].url);
      validateTargetHost(finalUrl, env);
      const result = await fetchHeaders(
        finalUrl,
        timeoutMs,
        "https://evil.example",
      );
      corsProbe = { status: result.status, headers: result.headers, error: null };
    } catch (error) {
      corsProbe = {
        status: null,
        headers: [],
        error: error?.message || String(error),
      };
    }
  }

  return {
    input_url: String(input.url),
    target_url: targetUrl,
    final_url: hops[hops.length - 1].url,
    started_at: startedAt,
    duration_ms: Date.now() - started,
    hops,
    cors_probe: corsProbe,
    warnings,
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = originHeaders(request, env);

    if (request.method === "OPTIONS") {
      if (!cors) return new Response("Origin not allowed", { status: 403 });
      return new Response(null, {
        status: 204,
        headers: {
          ...cors,
          "Access-Control-Allow-Private-Network": "false",
        },
      });
    }

    if (url.pathname === "/api/health" && request.method === "GET") {
      return jsonResponse(request, env, { ok: true, service: "header-checker-worker" });
    }
    if (url.pathname !== "/api/scan") {
      return jsonResponse(request, env, { error: "找不到 API 路徑。" }, 404);
    }
    if (request.method !== "POST") {
      return jsonResponse(request, env, { error: "只支援 POST。" }, 405);
    }
    if (!cors) {
      return new Response("Origin not allowed", { status: 403 });
    }
    const contentLength = Number(request.headers.get("Content-Length") || 0);
    if (contentLength > MAX_BODY_BYTES) {
      return jsonResponse(request, env, { error: "請求內容過大。" }, 413);
    }
    if (!request.headers.get("Content-Type")?.toLowerCase().includes("application/json")) {
      return jsonResponse(request, env, { error: "Content-Type 必須是 application/json。" }, 415);
    }

    try {
      const result = await scan(request, env);
      return jsonResponse(request, env, result);
    } catch (error) {
      return jsonResponse(
        request,
        env,
        { error: error?.message || "掃描失敗。" },
        400,
      );
    }
  },
};
