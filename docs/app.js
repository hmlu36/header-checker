(function () {
  "use strict";

  const state = {
    result: null,
    appscanOnly: false,
    diffOnly: false,
    securityOnly: false,
    severityFilter: "",
    loadingTimer: null,
  };

  const STORAGE_WORKER_KEY = "headerScanWorkerUrl";
  function getWorkerUrl() {
    const fromConfig = String((window.HEADER_SCAN_CONFIG || {}).workerUrl || "").trim();
    if (fromConfig) return fromConfig;
    try {
      return String(window.localStorage.getItem(STORAGE_WORKER_KEY) || "").trim();
    } catch (error) {
      return "";
    }
  }
  let WORKER_URL = getWorkerUrl();
  let USING_WORKER = Boolean(WORKER_URL);

  const SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "content-security-policy-report-only",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "set-cookie",
    "cache-control",
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
  ];

  const els = {
    form: document.getElementById("scan-form"),
    input: document.getElementById("url-input"),
    button: document.getElementById("scan-btn"),
    buttonLabel: document.querySelector("#scan-btn .btn-label"),
    insecure: document.getElementById("opt-insecure"),
    timeout: document.getElementById("opt-timeout"),
    engine: document.getElementById("opt-engine"),
    appscan: document.getElementById("opt-appscan"),
    error: document.getElementById("error-box"),
    loading: document.getElementById("loading"),
    loadingTime: document.getElementById("loading-time"),
    results: document.getElementById("results"),
    overview: document.getElementById("overview"),
    headerDiff: document.getElementById("headerdiff"),
    diffCaption: document.getElementById("diff-caption"),
    diffOnly: document.getElementById("diff-only"),
    securityOnly: document.getElementById("security-only"),
    pdf: document.getElementById("pdf"),
    pdfSummary: document.getElementById("pdf-summary"),
    chain: document.getElementById("chain"),
    matrix: document.getElementById("matrix"),
    hops: document.getElementById("hops"),
    resultTitle: document.getElementById("result-title"),
    downloadMd: document.getElementById("download-md"),
    downloadJson: document.getElementById("download-json"),
  };

  const SEVERITY_LABELS = { high: "高", medium: "中", low: "低", info: "參考" };
  const SEVERITY_RANK = { high: 0, medium: 1, low: 2, info: 3 };
  const STATUS_SYMBOLS = { pass: "✓", fail: "✗", warn: "!", na: "–" };
  const STATUS_LABELS = { pass: "通過", fail: "未通過", warn: "警告", na: "不適用" };

  function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (char) {
      return {
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      }[char];
    });
  }

  const escAttr = esc;

  function statusTone(code) {
    if (code >= 200 && code < 300) return "st-2";
    if (code >= 300 && code < 400) return "st-3";
    if (code >= 400 && code < 500) return "st-4";
    if (code >= 500) return "st-5";
    return "st-x";
  }

  function formatMs(ms) {
    const value = Number(ms) || 0;
    if (value < 1000) return Math.round(value) + " ms";
    return (value / 1000).toFixed(2) + " 秒";
  }

  function formatDate(iso) {
    try {
      return new Date(iso).toLocaleString("zh-TW", { hour12: false });
    } catch (error) {
      return iso || "";
    }
  }

  function hostOf(url) {
    try {
      return new URL(url).host;
    } catch (error) {
      return "";
    }
  }

  function severityLabel(severity) {
    return SEVERITY_LABELS[severity] || severity;
  }

  function findingBorderClass(severity) {
    return "sev-border-" + (severity || "info");
  }

  function statusPill(code, reason) {
    const text = reason ? code + " " + reason : String(code);
    return '<span class="status-pill ' + statusTone(code) + '">' + esc(text) + "</span>";
  }

  function sortIssues(issues) {
    return issues.slice().sort(function (a, b) {
      if (a.status !== b.status) return a.status === "fail" ? -1 : 1;
      return (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9);
    });
  }

  /* ------------------------------------------------------------------ */
  /* Loading / error                                                     */
  /* ------------------------------------------------------------------ */

  function setLoading(isLoading) {
    els.button.disabled = isLoading;
    els.buttonLabel.textContent = isLoading ? "檢測中…" : "開始檢測";
    els.loading.classList.toggle("hidden", !isLoading);
    if (isLoading) {
      const started = Date.now();
      els.loadingTime.textContent = "已等待 0 秒";
      window.clearInterval(state.loadingTimer);
      state.loadingTimer = window.setInterval(function () {
        const seconds = Math.floor((Date.now() - started) / 1000);
        els.loadingTime.textContent = "已等待 " + seconds + " 秒";
      }, 300);
    } else {
      window.clearInterval(state.loadingTimer);
      state.loadingTimer = null;
    }
  }

  function showError(message) {
    const isTls = !USING_WORKER && /憑證|certificate|TLS|SSL/i.test(message);
    els.error.classList.remove("hidden");
    els.error.innerHTML =
      '<div class="error-icon">!</div>' +
      '<div class="error-content">' +
      "<strong>掃描失敗</strong>" +
      "<p>" +
      esc(message) +
      "</p>" +
      (isTls
        ? '<div class="error-actions"><button type="button" class="retry-btn" id="retry-insecure">忽略 TLS 憑證錯誤並重試</button></div>'
        : "") +
      "</div>";
    const retry = document.getElementById("retry-insecure");
    if (retry) {
      retry.addEventListener("click", function () {
        els.insecure.checked = true;
        els.form.requestSubmit();
      });
    }
  }

  function hideError() {
    els.error.classList.add("hidden");
    els.error.innerHTML = "";
  }

  /* ------------------------------------------------------------------ */
  /* Scan                                                                */
  /* ------------------------------------------------------------------ */

  async function runScan(event) {
    if (event) event.preventDefault();
    const url = els.input.value.trim();
    if (!url) {
      showError("請輸入要檢測的網址。");
      els.input.focus();
      return;
    }
    if (!USING_WORKER && /\.github\.io$/i.test(window.location.hostname)) {
      els.error.classList.remove("hidden");
      els.error.innerHTML =
        '<div class="error-icon">!</div>' +
        '<div class="error-content">' +
        "<strong>尚未設定 Cloudflare Worker API</strong>" +
        "<p>請在 <code>docs/config.js</code> 的 <code>workerUrl</code> 填入 Worker 網址後重新部署，或在下方暫存於本機瀏覽器測試：</p>" +
        '<div class="error-actions" style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;">' +
        '<input type="url" id="worker-url-input" placeholder="https://header-scanner.your-subdomain.workers.dev" style="flex:1;min-width:240px;padding:6px 10px;border:1px solid #cbd5e1;border-radius:6px;">' +
        '<button type="button" class="retry-btn" id="save-worker-url">儲存並開始檢測</button>' +
        "</div>" +
        "</div>";
      const saveBtn = document.getElementById("save-worker-url");
      const workerInput = document.getElementById("worker-url-input");
      if (saveBtn && workerInput) {
        saveBtn.addEventListener("click", function () {
          const val = workerInput.value.trim().replace(/\/+$/, "");
          if (!/^https?:\/\//i.test(val)) {
            workerInput.focus();
            return;
          }
          try {
            window.localStorage.setItem(STORAGE_WORKER_KEY, val);
          } catch (error) {
            // ignore storage errors
          }
          WORKER_URL = val;
          USING_WORKER = true;
          document.querySelectorAll(".local-only").forEach(function (item) {
            item.classList.add("hidden");
          });
          hideError();
          els.form.requestSubmit();
        });
      }
      return;
    }
    hideError();
    els.results.classList.add("hidden");
    setLoading(true);
    try {
      const response = await fetch(
        USING_WORKER ? WORKER_URL.replace(/\/+$/, "") + "/api/scan" : "/api/scan",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            url: url,
            timeout: Number(els.timeout.value) || 10,
            ...(USING_WORKER
              ? {}
              : {
                  insecure: els.insecure.checked,
                  engine: els.engine ? els.engine.value : "auto",
                }),
          }),
        }
      );
      const responseText = await response.text();
      let data;
      try {
        data = responseText ? JSON.parse(responseText) : null;
      } catch (error) {
        const endpoint = USING_WORKER
          ? WORKER_URL.replace(/\/+$/, "") + "/api/scan"
          : window.location.origin + "/api/scan";
        if (response.status === 404 && USING_WORKER) {
          throw new Error(
            "Cloudflare Worker API 路徑不存在（HTTP 404）： " + endpoint +
            "。目前 workerUrl 可能指向靜態網站，而不是 API Worker。請將 worker/worker.js 部署成獨立 Worker，並把它的 workers.dev 網址填入部署所用的 web/config.js 或 docs/config.js。"
          );
        }
        if (response.status === 404) {
          throw new Error(
            "本機掃描 API 不存在（HTTP 404）： " + endpoint +
            "。請用 start.bat 啟動本機伺服器，不要直接開啟 index.html。"
          );
        }
        throw new Error(
          "伺服器回應不是有效 JSON（HTTP " + response.status + "，" +
          (response.headers.get("Content-Type") || "未提供 Content-Type") + "）。"
        );
      }
      if (!data) {
        if (response.status === 404 && USING_WORKER) {
          const endpoint = WORKER_URL.replace(/\/+$/, "") + "/api/scan";
          throw new Error(
            "Cloudflare Worker API 路徑不存在（HTTP 404）： " + endpoint +
            "。目前 workerUrl 可能指向靜態網站，而不是 API Worker。請將 worker/worker.js 部署成獨立 Worker，並把它的 workers.dev 網址填入部署所用的 web/config.js 或 docs/config.js。"
          );
        }
        if (response.status === 404) {
          throw new Error(
            "本機掃描 API 不存在（HTTP 404）： " + window.location.origin + "/api/scan" +
            "。請用 start.bat 啟動本機伺服器，不要直接開啟 index.html。"
          );
        }
        throw new Error("伺服器回傳空白回應（HTTP " + response.status + "）。");
      }
      if (!response.ok) {
        throw new Error(data && data.error ? data.error : "掃描失敗（HTTP " + response.status + "）。");
      }
      if (!data || !Array.isArray(data.hops)) {
        throw new Error("伺服器未回傳有效的掃描節點資料（缺少 hops）。");
      }
      const needsNormalize = !data.counts || !Array.isArray(data.checks) || !data.pdf;
      state.result = needsNormalize ? normalizeWorkerResult(data) : data;
      state.severityFilter = "";
      render();
    } catch (error) {
      showError(error && error.message ? error.message : String(error));
    } finally {
      setLoading(false);
    }
  }

  function normalizeWorkerResult(raw) {
    const meta = [
      ["https", "HTTPS 加密傳輸", "high", false],
      ["hsts", "Strict-Transport-Security（HSTS）", "medium", false],
      ["csp", "Content-Security-Policy（CSP）", "medium", false],
      ["xfo", "X-Frame-Options", "low", false],
      ["xcto", "X-Content-Type-Options", "low", false],
      ["referrer", "Referrer-Policy（查閱者原則）", "info", true],
      ["coep", "Cross-Origin-Embedder-Policy（COEP）", "medium", true],
      ["coop", "Cross-Origin-Opener-Policy（COOP）", "medium", true],
      ["corp", "Cross-Origin-Resource-Policy（CORP）", "medium", true],
      ["permissions", "Permissions-Policy", "info", false],
      ["cors", "CORS 跨來源資源共用", "high", false],
      ["cookies", "Cookie 安全屬性", "medium", false],
      ["server", "伺服器資訊揭露", "info", false],
      ["duplicates", "重複的安全標頭", "low", false],
      ["tls", "TLS 憑證與協定", "medium", false],
      ["cache", "敏感頁面快取設定", "medium", false],
      ["mixed-content", "HTTPS 混合內容", "medium", false],
    ];
    const safeReferrer = new Set([
      "no-referrer",
      "same-origin",
      "strict-origin",
      "origin",
      "strict-origin-when-cross-origin",
      "origin-when-cross-origin",
    ]);
    const checksPerHop = raw.hops.map(function (hop, index) {
      const hm = new Map();
      (hop.headers || []).forEach(function (pair) {
        const key = String(pair[0]).toLowerCase();
        if (!hm.has(key)) hm.set(key, []);
        hm.get(key).push(String(pair[1] == null ? "" : pair[1]));
      });
      const get = function (key) { return hm.get(key) || []; };
      const first = function (key) { return get(key)[0] || null; };
      const out = {};
      function put(id, status, message, value, recommendation, detail) {
        const item = meta.find(function (entry) { return entry[0] === id; });
        out[id] = {
          id: id,
          name: item[1],
          severity: item[2],
          status: status,
          message: message,
          value: value == null ? null : value,
          recommendation: recommendation || null,
          detail: detail || null,
          appscan: item[3],
          cwe: [],
          refs: [],
        };
      }

      const isHttps = new URL(hop.url).protocol === "https:";
      put("https", isHttps ? "pass" : "fail",
        isHttps ? "此節點使用 HTTPS 加密傳輸。" : "此節點使用未加密的 HTTP。",
        isHttps ? "HTTPS" : "HTTP",
        isHttps ? null : "將所有 HTTP 請求重新導向至 HTTPS。");

      const hsts = first("strict-transport-security");
      put("hsts", !isHttps ? "na" : hsts ? "pass" : "fail",
        !isHttps ? "HSTS 僅適用於 HTTPS 回應。" : hsts ? "已設定 HSTS。" : "缺少 Strict-Transport-Security 標頭。",
        hsts, !isHttps || hsts ? null : "Strict-Transport-Security: max-age=31536000; includeSubDomains");

      const csp = first("content-security-policy");
      const cspIssues = [];
      if (csp) {
        const directives = {};
        csp.split(";").forEach(function (rawPart) {
          const part = rawPart.trim();
          if (!part) return;
          const tokens = part.split(/\s+/);
          const name = tokens[0].toLowerCase();
          if (!(name in directives)) {
            directives[name] = tokens.slice(1);
          }
        });
        const scriptValues = ("script-src" in directives ? directives["script-src"] : directives["default-src"]) || [];
        const scriptSet = new Set(scriptValues.map(function (t) { return t.toLowerCase(); }));
        if (scriptSet.has("'unsafe-inline'")) cspIssues.push("script-src 允許 'unsafe-inline'");
        if (scriptSet.has("'unsafe-eval'")) cspIssues.push("script-src 允許 'unsafe-eval'");
        const hasWildcard = Object.keys(directives).some(function (key) {
          return directives[key].some(function (t) { return t === "*"; });
        });
        if (hasWildcard) cspIssues.push("directive 允許任意來源（*）");
        const objectValues = ("object-src" in directives ? directives["object-src"] : directives["default-src"]) || [];
        const hasObjectNone = objectValues.some(function (t) { return t.toLowerCase() === "'none'"; });
        if (!hasObjectNone) cspIssues.push("object-src 建議明確設為 'none'");
        if (!("base-uri" in directives)) cspIssues.push("缺少 base-uri 限制");
      }
      const cspWeak = csp && cspIssues.length > 0;
      put("csp", !csp ? "fail" : cspWeak ? "warn" : "pass",
        !csp ? "缺少 Content-Security-Policy。" : cspWeak ? "CSP 設定有可強化之處：" + cspIssues.join("；") + "。" : "已設定 Content-Security-Policy。",
        csp, !csp || cspWeak ? "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'" : null);

      const xfo = first("x-frame-options");
      const frameAncestors = csp && /(?:^|;)\s*frame-ancestors\b/i.test(csp);
      put("xfo", !xfo && !frameAncestors ? "fail" : "pass",
        !xfo && frameAncestors ? "未設定 X-Frame-Options，但 CSP 已包含 frame-ancestors。" :
          !xfo ? "缺少 X-Frame-Options。" : "已設定 X-Frame-Options。",
        xfo, !xfo && !frameAncestors ? "X-Frame-Options: DENY" : null);

      const xcto = first("x-content-type-options");
      put("xcto", !xcto ? "fail" : xcto.toLowerCase() === "nosniff" ? "pass" : "warn",
        !xcto ? "缺少 X-Content-Type-Options。" : xcto.toLowerCase() === "nosniff" ? "已設定 nosniff。" : "X-Content-Type-Options 值不是 nosniff。",
        xcto, !xcto ? "X-Content-Type-Options: nosniff" : null);

      const referrer = first("referrer-policy");
      const refValue = referrer ? referrer.split(",").pop().trim().toLowerCase() : "";
      put("referrer", !referrer ? "fail" : safeReferrer.has(refValue) ? "pass" : "warn",
        !referrer ? "缺少 Referrer-Policy，URL 可能透過 Referer 標頭洩漏。" :
          safeReferrer.has(refValue) ? "已設定 Referrer-Policy: " + refValue + "." : "Referrer-Policy 值較寬鬆或無法辨識。",
        referrer, !referrer || !safeReferrer.has(refValue) ? "Referrer-Policy: strict-origin-when-cross-origin" : null);

      const coep = first("cross-origin-embedder-policy");
      put("coep", !coep || coep.toLowerCase() === "unsafe-none" ? "fail" :
        ["require-corp", "credentialless"].includes(coep.toLowerCase()) ? "pass" : "warn",
        !coep ? "缺少 Cross-Origin-Embedder-Policy（COEP）。" :
          coep.toLowerCase() === "unsafe-none" ? "COEP 設為 unsafe-none，等同未啟用。" : "已設定 COEP: " + coep + ".",
        coep, !coep || coep.toLowerCase() === "unsafe-none" ? "Cross-Origin-Embedder-Policy: require-corp" : null);

      const coop = first("cross-origin-opener-policy");
      put("coop", !coop || coop.toLowerCase() === "unsafe-none" ? "fail" :
        ["same-origin", "noopener-allow-popups"].includes(coop.toLowerCase()) ? "pass" : "warn",
        !coop ? "缺少 Cross-Origin-Opener-Policy（COOP）。" :
          coop.toLowerCase() === "unsafe-none" ? "COOP 設為 unsafe-none，等同未啟用。" : "已設定 COOP: " + coop + ".",
        coop, !coop || coop.toLowerCase() === "unsafe-none" ? "Cross-Origin-Opener-Policy: same-origin" : null);

      const corp = first("cross-origin-resource-policy");
      put("corp", !corp ? "fail" : ["same-origin", "same-site"].includes(corp.toLowerCase()) ? "pass" :
        corp.toLowerCase() === "cross-origin" ? "warn" : "warn",
        !corp ? "缺少 Cross-Origin-Resource-Policy（CORP）。" :
          corp.toLowerCase() === "cross-origin" ? "CORP 允許任何網站嵌入此資源。" : "已設定 CORP: " + corp + ".",
        corp, !corp || corp.toLowerCase() === "cross-origin" ? "Cross-Origin-Resource-Policy: same-origin" : null);

      const permissions = first("permissions-policy");
      put("permissions", !permissions ? "fail" : "pass",
        permissions ? "已設定 Permissions-Policy。" : "缺少 Permissions-Policy。",
        permissions, !permissions ? "Permissions-Policy: camera=(), microphone=(), geolocation=()" : null);

      let corsStatus = "na";
      let corsMessage = "此節點未執行 CORS 探測。";
      let corsValue = null;
      if (index === raw.hops.length - 1 && raw.cors_probe) {
        const origin = raw.cors_probe.headers || [];
        const corsMap = new Map();
        origin.forEach(function (pair) {
          const key = String(pair[0]).toLowerCase();
          if (!corsMap.has(key)) corsMap.set(key, []);
          corsMap.get(key).push(String(pair[1]));
        });
        const acao = (corsMap.get("access-control-allow-origin") || [])[0];
        const acac = (corsMap.get("access-control-allow-credentials") || [])[0] || "";
        if (!acao) {
          corsMessage = "未開放跨來源讀取。";
        } else if (acao === "*" && acac.toLowerCase() === "true") {
          corsStatus = "fail";
          corsMessage = "Access-Control-Allow-Origin: * 與 Allow-Credentials: true 不安全且不符合瀏覽器規範，請限制來源。";
        } else if (acao === "*") {
          corsStatus = "pass";
          corsMessage = "CORS 允許任何來源讀取；若此為非公開資料，請限制來源。";
        } else if (acao === "https://evil.example") {
          corsStatus = acac.toLowerCase() === "true" ? "fail" : "warn";
          corsMessage = "CORS 回應反射了測試 Origin；請確認是否只允許可信來源。";
        } else {
          corsStatus = "pass";
          corsMessage = "CORS 僅允許指定來源：" + acao + "。";
        }
        corsValue = acao || null;
      }
      put("cors", corsStatus, corsMessage, corsValue,
        corsStatus === "fail" || corsStatus === "warn" ? "只允許明確列出的可信來源，切勿直接反射 Origin。" : null);

      const cookies = get("set-cookie");
      const parsedCookies = cookies.map(function (line) {
        const segments = line.split(";").map(function (part) { return part.trim(); });
        const name = (segments[0].split("=")[0] || "").trim();
        const attrs = segments.slice(1).map(function (part) { return part.split("=")[0].toLowerCase(); });
        const same = segments.find(function (part) { return /^samesite=/i.test(part); });
        return {
          name: name,
          secure: attrs.includes("secure"),
          httponly: attrs.includes("httponly"),
          samesite: same ? same.split("=").slice(1).join("=").trim() : null,
          domain: (segments.find(function (part) { return /^domain=/i.test(part); }) || "").split("=").slice(1).join("=") || null,
          path: (segments.find(function (part) { return /^path=/i.test(part); }) || "").split("=").slice(1).join("=") || null,
          expires: (segments.find(function (part) { return /^expires=/i.test(part); }) || "").split("=").slice(1).join("=") || null,
          max_age: (segments.find(function (part) { return /^max-age=/i.test(part); }) || "").split("=").slice(1).join("=") || null,
        };
      });
      const cookieIssues = parsedCookies.flatMap(function (cookie) {
        const issues = [];
        if (isHttps && !cookie.secure) issues.push(cookie.name + "：缺少 Secure");
        if (!cookie.httponly) issues.push(cookie.name + "：缺少 HttpOnly");
        if (!cookie.samesite) issues.push(cookie.name + "：未設定 SameSite");
        const host = new URL(hop.url).hostname.toLowerCase();
        const domain = String(cookie.domain || "").replace(/^\./, "").toLowerCase();
        if (domain && host !== domain && !host.endsWith("." + domain)) {
          issues.push(cookie.name + "：Domain 不涵蓋目前主機");
        } else if (domain && host !== domain) {
          issues.push(cookie.name + "：Domain 擴大至父網域 " + domain);
        }
        if (cookie.name.startsWith("__Host-") &&
            (!cookie.secure || domain || cookie.path !== "/")) {
          issues.push(cookie.name + "：__Host- 前綴需 Secure、Path=/ 且不可設定 Domain");
        }
        return issues;
      });
      put("cookies", !cookies.length ? "na" : cookieIssues.length ? "warn" : "pass",
        !cookies.length ? "此節點未設定 Cookie。" :
          cookieIssues.length ? "Cookie 安全屬性需確認：" + cookieIssues.join("；") + "。" :
            "Cookie 均具備 Secure、HttpOnly 與 SameSite。",
        cookies.length ? cookies.map(function (line) { return line.split(";")[0].split("=")[0]; }).join(", ") : null,
        cookieIssues.length ? "Set-Cookie: <name>=<value>; Secure; HttpOnly; SameSite=Lax" : null);

      const serverHeaders = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"];
      const disclosed = serverHeaders.flatMap(function (name) {
        return get(name).map(function (value) { return name + ": " + value; });
      });
      put("server", disclosed.length ? "warn" : "pass",
        disclosed.length ? "回應揭露伺服器資訊：" + disclosed.join("; ") : "未發現明顯的伺服器版本資訊。",
        disclosed.length ? disclosed.join("; ") : null,
        disclosed.length ? "移除或簡化 Server、X-Powered-By 等版本資訊標頭。" : null);

      const duplicateNames = [
        "strict-transport-security", "content-security-policy", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy",
        "cross-origin-embedder-policy", "cross-origin-opener-policy",
        "cross-origin-resource-policy", "access-control-allow-origin",
      ];
      const duplicates = duplicateNames.flatMap(function (name) {
        const values = get(name);
        if (values.length < 2) return [];
        const unique = Array.from(new Set(values));
        return [name + " 出現 " + values.length + " 次" +
          (unique.length > 1 ? "且值不同：" + unique.join(" | ") : "（值相同）")];
      });
      put("duplicates", duplicates.length ? "warn" : "pass",
        duplicates.length ? "同一回應有重複安全標頭：" + duplicates.join("；") : "未發現重複的安全標頭。",
        duplicates.length ? duplicates.join("；") : null,
        duplicates.length ? "只在一個層級設定標頭，避免 IIS 與應用程式重複加入。" : null);

      put("tls", "na",
        "Cloudflare Worker 未提供可驗證的憑證鏈與協商 TLS 版本；請用本機版檢查。",
        null, null, "HTTPS 連線可建立不等於憑證與 TLS 組態已完整通過檢查。");

      const path = new URL(hop.url).pathname;
      const sensitivePath = /\/(login|signin|account|profile|user|admin|checkout|payment)(?:\/|$)/i.test(path);
      const sensitiveCookie = parsedCookies.some(function (cookie) {
        return /session|auth|token|(?:^|[_-])sid(?:$|[_-])/i.test(cookie.name);
      });
      const cacheControl = get("cache-control").join(", ");
      if (sensitivePath || sensitiveCookie) {
        const cacheStatus = /(?:^|,)\s*no-store(?:\s*(?:,|$))/i.test(cacheControl) ? "pass" : "warn";
        put("cache", cacheStatus,
          cacheStatus === "pass"
            ? "疑似敏感頁面已設定 Cache-Control: no-store。"
            : "此頁面依 URL 或 Cookie 名稱被判定為可能含敏感資料，但未見 Cache-Control: no-store；請依實際內容確認。",
          cacheControl || null,
          cacheStatus === "pass" ? null : "對登入後或個人資料回應設定 Cache-Control: no-store。",
          "此為啟發式提示，無法僅由 URL／標頭確定頁面是否包含個人或登入資料。");
      } else {
        put("cache", "na",
          "未依 URL 或 Cookie 名稱辨識出明確的敏感頁面；請勿將此結果視為內容安全判定。",
          cacheControl || null);
      }

      put("mixed-content", "na",
        "Cloudflare Worker 版不讀取頁面 HTML；請用本機版檢查 HTTPS 頁面的 HTTP 資源參照。",
        null, null, "本機版只檢查 HTML 中常見資源標記，無法涵蓋 JavaScript 動態載入及外部 CSS。");

      const findings = meta.map(function (item) { return out[item[0]]; });
      return { findings: findings, cookies: parsedCookies };
    });

    raw.hops.forEach(function (hop, index) {
      const analysis = checksPerHop[index];
      hop.findings = analysis.findings;
      hop.cookies = analysis.cookies;
      hop.scheme = new URL(hop.url).protocol.replace(":", "");
      hop.host = new URL(hop.url).hostname;
      hop.headers_count = (hop.headers || []).length;
    });

    const checks = meta.map(function (item) {
      const cells = checksPerHop.map(function (analysis) {
        const finding = analysis.findings.find(function (entry) { return entry.id === item[0]; });
        return {
          status: finding.status,
          message: finding.message,
          severity: finding.severity,
          value: finding.value,
        };
      });
      const overall = ["fail", "warn", "pass"].find(function (status) {
        return cells.some(function (cell) { return cell.status === status; });
      }) || "na";
      return {
        id: item[0], name: item[1], severity: item[2],
        base_severity: item[2], appscan: item[3], overall: overall, cells: cells,
      };
    });

    const pdfSource = [
      ["coep", "缺少或不安全的 Cross-Origin-Embedder-Policy（COEP）標頭", "medium",
        "將「Cross-Origin-Embedder-Policy」（COEP）標頭新增或修改為「require-corp」"],
      ["coop", "缺少或不安全的 Cross-Origin-Opener-Policy（COOP）標頭", "medium",
        "添加或修改「Cross-Origin-Opener-Policy」（COOP）標頭為「same-origin」"],
      ["corp", "缺少或不安全的跨來源資源政策（CORP）標頭", "medium",
        "添加或修改「Cross-Origin-Resource-Policy」（CORP）標頭為「same-origin」或「same-site」"],
      ["referrer", "遺漏「查閱者原則」安全標頭", "info",
        "配置伺服器傳送 Referrer-Policy: strict-origin-when-cross-origin"],
    ];
    const pdfCounts = { fixed: 0, partial: 0, unfixed: 0, unknown: 0 };
    const pdfItems = pdfSource.map(function (item) {
      const nodes = raw.hops.map(function (hop) {
        const finding = hop.findings.find(function (entry) { return entry.id === item[0]; });
        return {
          index: hop.index, url: hop.url, status_code: hop.status,
          status: finding.status, fixed: finding.status === "pass",
          value: finding.value, message: finding.message,
        };
      });
      const evaluated = nodes.filter(function (node) { return ["pass", "fail", "warn"].includes(node.status); });
      const resolved = evaluated.filter(function (node) { return node.fixed; });
      const unresolved = evaluated.filter(function (node) { return !node.fixed; });
      let verdict, verdict_label;
      if (!evaluated.length) { verdict = "unknown"; verdict_label = "無法判定"; }
      else if (!unresolved.length) { verdict = "fixed"; verdict_label = "修復完成"; }
      else if (!resolved.length) { verdict = "unfixed"; verdict_label = "尚未修復"; }
      else { verdict = "partial"; verdict_label = "部分節點未修復"; }
      pdfCounts[verdict]++;
      return {
        check: item[0], title: item[1], severity: item[2], fix: item[3],
        report_url: "", verdict: verdict, verdict_label: verdict_label,
        nodes: nodes, unresolved_indexes: unresolved.map(function (node) { return node.index; }),
      };
    });

    let failed = 0, warned = 0;
    raw.hops.forEach(function (hop) {
      hop.findings.forEach(function (finding) {
        if (finding.status === "fail") failed++;
        if (finding.status === "warn") warned++;
      });
    });
    const risk = raw.hops.some(function (hop) {
      return hop.findings.some(function (finding) {
        return finding.status === "fail" && finding.severity === "high";
      });
    }) ? { level: "high", label: "高風險" } :
      raw.hops.some(function (hop) {
        return hop.findings.some(function (finding) {
          return finding.status === "fail" && finding.severity === "medium";
        });
      }) ? { level: "medium", label: "中風險" } :
      failed || warned ? { level: "info", label: "待改善" } :
      { level: "good", label: "良好" };
    const severityCounts = { high: 0, medium: 0, low: 0, info: 0 };
    raw.hops.forEach(function (hop) {
      hop.findings.forEach(function (finding) {
        if (finding.status === "fail" || finding.status === "warn") {
          severityCounts[finding.severity]++;
        }
      });
    });
    return {
      app: { name: "HTTP 安全標頭檢測工具", version: "1.0.0" },
      engine: { name: "cloudflare-worker", label: "Cloudflare Worker", attempts: [] },
      input_url: raw.input_url, target_url: raw.target_url, final_url: raw.final_url,
      started_at: raw.started_at, duration_ms: raw.duration_ms,
      hops: raw.hops, checks: checks,
      pdf: { source: "AppScan 標頭弱點檢查", items: pdfItems, summary: pdfCounts },
      counts: severityCounts, risk: risk, warnings: raw.warnings || [],
      cors_probe: raw.cors_probe || {},
    };
  }

  /* ------------------------------------------------------------------ */
  /* Render                                                              */
  /* ------------------------------------------------------------------ */

  function render() {
    if (!state.result) return;
    renderOverview(state.result);
    renderHeaderDiff(state.result);
    renderPdf(state.result);
    renderChain(state.result);
    renderMatrix(state.result);
    renderHops(state.result);
    els.resultTitle.textContent = "掃描結果 · " + hostOf(state.result.final_url);
    els.results.classList.remove("hidden");
    els.results.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function renderOverview(result) {
    const counts = result.counts || { high: 0, medium: 0, low: 0, info: 0 };
    const risk = result.risk || { level: "info", label: "待確認" };
    const engineLabel = (result.engine || {}).label || "Python urllib";
    const total = counts.high + counts.medium + counts.low + counts.info;
    const hopCount = result.hops.length;
    const redirectCount = Math.max(0, hopCount - 1);
    const warnings = result.warnings || [];

    const warningHtml = warnings.length
      ? '<div class="warning-box"><strong>掃描注意事項</strong><ul>' +
        warnings.map(function (item) { return "<li>" + esc(item) + "</li>"; }).join("") +
        "</ul></div>"
      : "";

    els.overview.innerHTML =
      '<div class="overview-grid">' +
      '<div class="stat-card risk-' + esc(risk.level) + '">' +
      '<div class="stat-label">風險等級</div>' +
      '<div class="risk-badge">' + esc(risk.label) + "</div>" +
      '<div class="stat-sub">' +
      (total ? "共 " + total + " 個待改善項目（含導頁各節點）" : "未發現需修正的標頭問題") +
      "</div></div>" +

      '<div class="stat-card">' +
      '<div class="stat-label">最終網址</div>' +
      '<a class="stat-link" href="' + escAttr(result.final_url) + '" target="_blank" rel="noopener noreferrer">' +
      esc(result.final_url) + "</a>" +
      '<div class="stat-sub">' + esc(hostOf(result.final_url)) + " · " + hopCount + " 個節點</div></div>" +

      '<div class="stat-card">' +
      '<div class="stat-label">導頁次數</div>' +
      '<div class="stat-value">' + redirectCount + " 次</div>" +
      '<div class="stat-sub">' + result.hops.map(function (hop) { return esc(hop.status); }).join(" → ") + "</div></div>" +

      '<div class="stat-card">' +
      '<div class="stat-label">問題統計</div>' +
      '<div class="count-row">' +
      [["high", "高"], ["medium", "中"], ["low", "低"], ["info", "參考"]].map(function (pair) {
        const key = pair[0];
        const value = counts[key] || 0;
        const active = state.severityFilter === key;
        return (
          '<button type="button" class="count-item count-link' + (active ? " is-active" : "") + '" ' +
          'data-severity="' + key + '" aria-pressed="' + active + '"' +
          (value ? "" : " disabled") +
          ' title="' + (value
            ? (key === "info" ? "查看參考項目" : "查看" + pair[1] + "風險項目")
            : (key === "info" ? "沒有參考項目" : "沒有" + pair[1] + "風險項目")) + '">' +
          '<i class="dot dot-' + key + '"></i>' + pair[1] + " " + value + "</button>"
        );
      }).join("") +
      "</div>" +
      '<div class="stat-sub">點選嚴重性可跳到對應項目 · 耗時 ' + formatMs(result.duration_ms) + " · " + esc(formatDate(result.started_at)) +
      " · 引擎：" + esc(engineLabel) + "</div></div>" +
      "</div>" + warningHtml;
  }

  function buildHeaderRows(result) {
    const hops = result.hops;
    const map = new Map();
    hops.forEach(function (hop, hopIndex) {
      (hop.headers || []).forEach(function (pair) {
        const key = String(pair[0]).toLowerCase();
        if (!map.has(key)) {
          map.set(key, {
            key: key,
            name: String(pair[0]),
            cells: hops.map(function () { return []; }),
          });
        }
        map.get(key).cells[hopIndex].push(String(pair[1] == null ? "" : pair[1]));
      });
    });

    const rows = Array.from(map.values()).map(function (row) {
      const present = row.cells.filter(function (cell) { return cell.length; }).length;
      row.isSecurity = SECURITY_HEADERS.indexOf(row.key) !== -1;
      row.split = present > 0 && present < hops.length;
      row.missingCount = hops.length - present;
      return row;
    });

    rows.sort(function (a, b) {
      const sa = SECURITY_HEADERS.indexOf(a.key);
      const sb = SECURITY_HEADERS.indexOf(b.key);
      if (a.isSecurity !== b.isSecurity) return a.isSecurity ? -1 : 1;
      if (a.isSecurity && b.isSecurity && sa !== sb) return sa - sb;
      if (a.split !== b.split) return a.split ? -1 : 1;
      return a.name.toLowerCase() < b.name.toLowerCase() ? -1 : 1;
    });
    return rows;
  }

  function pathOf(url) {
    try {
      const parsed = new URL(url);
      return parsed.pathname + parsed.search;
    } catch (error) {
      return url;
    }
  }

  function renderHeaderDiff(result) {
    const hops = result.hops;
    const allRows = buildHeaderRows(result);
    const rows = allRows.filter(function (row) {
      if (state.diffOnly && !row.split) return false;
      if (state.securityOnly && !row.isSecurity) return false;
      return true;
    });
    const splitTotal = allRows.filter(function (row) { return row.split; }).length;

    els.diffCaption.textContent =
      "共 " + allRows.length + " 種標頭 · " + splitTotal + " 種只在部分節點出現（以「不一致」標記）。" +
      (rows.length !== allRows.length ? " 目前顯示 " + rows.length + " 種。" : "") +
      "黃色底是安全相關標頭。";

    if (!rows.length) {
      els.headerDiff.innerHTML = '<p class="muted">沒有符合篩選條件的標頭。</p>';
      return;
    }

    const head =
      "<thead><tr>" +
      '<th class="sticky-col">標頭名稱</th>' +
      hops.map(function (hop, index) {
        return (
          "<th>" +
          '<span class="col-index">節點 ' + (index + 1) + (index === 0 ? "（原始）" : (index === hops.length - 1 ? "（最終）" : "")) + "</span>" +
          '<span class="col-status ' + statusTone(hop.status) + '">' + hop.status + "</span>" +
          '<span class="col-path">' + esc(pathOf(hop.url)) + "</span>" +
          "</th>"
        );
      }).join("") +
      "</tr></thead>";

    const body = rows.map(function (row) {
      const cells = row.cells.map(function (values) {
        if (!values.length) return '<td class="diff-cell missing">—</td>';
        return (
          '<td class="diff-cell">' +
          values.map(function (value) {
            return '<div class="hv">' + esc(value) + "</div>";
          }).join("") +
          "</td>"
        );
      }).join("");

      return (
        '<tr class="' + (row.split ? "row-split" : "") + (row.isSecurity ? " row-sec" : "") + '">' +
        '<th class="sticky-col"><div class="hdr-name">' +
        "<span>" + esc(row.name) + "</span>" +
        (row.isSecurity ? '<span class="sec-tag">安全</span>' : "") +
        (row.split ? '<span class="diff-flag">不一致</span>' : "") +
        "</div></th>" + cells + "</tr>"
      );
    }).join("");

    els.headerDiff.innerHTML =
      '<div class="matrix-scroll"><table class="matrix diff-table">' + head + body + "</table></div>";
  }

  const PDF_VERDICT_ICONS = {
    fixed: "✓",
    partial: "!",
    unfixed: "✗",
    unknown: "?",
  };

  function renderPdf(result) {
    const pdf = result.pdf;
    if (!pdf || !(pdf.items || []).length) {
      els.pdf.innerHTML = '<p class="muted">此掃描結果沒有 AppScan 追蹤項目。</p>';
      els.pdfSummary.innerHTML = "";
      return;
    }
    const summary = pdf.summary || {};
    els.pdfSummary.innerHTML =
      '<span class="pdf-chip chip-fixed">修復完成 ' + (summary.fixed || 0) + "</span>" +
      '<span class="pdf-chip chip-partial">部分節點未修復 ' + (summary.partial || 0) + "</span>" +
      '<span class="pdf-chip chip-unfixed">尚未修復 ' + (summary.unfixed || 0) + "</span>";

    els.pdf.innerHTML = pdf.items.map(function (item) {
      const nodes = item.nodes || [];
      const evaluated = nodes.filter(function (node) {
        return ["pass", "fail", "warn"].includes(node.status);
      });
      const fixedCount = evaluated.filter(function (node) { return node.fixed; }).length;
      const unresolved = item.unresolved_indexes || [];

      const nodeRows = nodes.map(function (node) {
        const cls = node.status === "na" ? "is-na" : node.fixed ? "is-fixed" : "is-unfixed";
        return (
          '<div class="pdf-node ' + cls + '" title="' + escAttr(node.url + (node.message ? "｜" + node.message : "")) + '">' +
          '<span class="node-tag">節點 ' + (node.index + 1) + "</span>" +
          '<span class="node-code ' + statusTone(node.status_code) + '">' + node.status_code + "</span>" +
          '<span class="node-value">' + esc(node.value == null || node.value === "" ? "未設定" : node.value) + "</span>" +
          '<span class="node-mark">' + (STATUS_SYMBOLS[node.status] || "?") + "</span>" +
          "</div>"
        );
      }).join("");

      const jump = unresolved.length
        ? '<a class="pdf-jump" href="#hop-' + unresolved[0] + '">查看節點 ' + (unresolved[0] + 1) + "</a>"
        : "";
      const countText = evaluated.length
        ? "已修復 " + fixedCount + " / " + evaluated.length + " 節點"
        : "無可用節點";

      return (
        '<details class="pdf-item verdict-' + esc(item.verdict) + '">' +
        '<summary class="pdf-item-head">' +
        '<span class="verdict-badge"><i>' + (PDF_VERDICT_ICONS[item.verdict] || "?") + "</i>" + esc(item.verdict_label) + "</span>" +
        '<span class="pdf-title">' + esc(item.title) + "</span>" +
        '<span class="pdf-count">' + countText + "</span>" +
        '<span class="pdf-chevron" aria-hidden="true"></span>' +
        "</summary>" +
        '<div class="pdf-detail">' +
        '<div class="pdf-nodes">' + nodeRows + "</div>" +
        (jump ? '<div class="pdf-detail-foot">' + jump + "</div>" : "") +
        '<div class="pdf-fix"><span class="pdf-fix-label">修正建議</span>' +
        '<code>' + esc(item.fix) + "</code>" +
        '<button type="button" class="copy-btn" data-copy="' + escAttr(item.fix) + '">複製</button>' +
        "</div>" +
        "</div></details>"
      );
    }).join("");
  }

  function renderChain(result) {    els.chain.innerHTML =
      '<ol class="chain">' +
      result.hops.map(function (hop, index) {
        return (
          '<li class="chain-item">' +
          '<div class="chain-marker">' + (index + 1) + "</div>" +
          '<div class="chain-body">' +
          '<div class="chain-top">' +
          statusPill(hop.status, hop.reason) +
          '<a class="chain-url" href="' + escAttr(hop.url) + '" target="_blank" rel="noopener noreferrer">' + esc(hop.url) + "</a>" +
          '<span class="chain-time">' + formatMs(hop.elapsed_ms) + "</span>" +
          '<a class="chain-jump" href="#hop-' + index + '">查看節點</a>' +
          "</div>" +
          (hop.location
            ? '<div class="chain-location">Location → <span>' + esc(hop.location) + "</span></div>"
            : "") +
          (hop.note ? '<div class="chain-note">' + esc(hop.note) + "</div>" : "") +
          "</div></li>"
        );
      }).join("") +
      "</ol>";
  }

  function renderMatrix(result) {
    const checks = result.checks.filter(function (check) {
      return !state.appscanOnly || check.appscan;
    });

    const head =
      "<thead><tr>" +
      '<th class="sticky-col">檢查項目</th>' +
      result.hops.map(function (hop, index) {
        return (
          "<th>" +
          '<span class="col-index">節點 ' + (index + 1) + "</span>" +
          '<span class="col-status ' + statusTone(hop.status) + '">' + hop.status + "</span>" +
          "</th>"
        );
      }).join("") +
      "</tr></thead>";

    const body =
      "<tbody>" +
      checks.map(function (check) {
        return (
          "<tr>" +
          '<th class="sticky-col"><div class="check-name">' +
          '<span class="sev sev-' + esc(check.severity) + '">' + esc(severityLabel(check.severity)) + "</span>" +
          "<span>" + esc(check.name) + "</span>" +
          (check.appscan ? '<span class="appscan-tag">PDF</span>' : "") +
          "</div></th>" +
          check.cells.map(function (cell, hopIndex) {
            return (
              "<td>" +
              '<button type="button" class="cell-btn cell-' + esc(cell.status) + '" ' +
              'data-hop="' + hopIndex + '" data-check="' + escAttr(check.id) + '" ' +
              'title="' + escAttr(cell.message || STATUS_LABELS[cell.status] || "") + '">' +
              STATUS_SYMBOLS[cell.status] +
              "</button></td>"
            );
          }).join("") +
          "</tr>"
        );
      }).join("") +
      "</tbody>";

    els.matrix.innerHTML =
      '<div class="matrix-scroll"><table class="matrix">' + head + body + "</table></div>" +
      '<div class="matrix-footnote">CORS 檢查會以 <code>Origin: https://evil.example</code> 額外請求最終頁面；Cookie 值不會顯示。' +
      (state.appscanOnly ? " 目前只顯示 AppScan 報告對應的 4 個項目。" : "") +
      "</div>";
  }

  function renderHops(result) {
    const severityFilter = state.severityFilter;
    const filteredCount = severityFilter
      ? result.hops.reduce(function (sum, hop) {
          return sum + (hop.findings || []).filter(function (finding) {
            return (!state.appscanOnly || finding.appscan) &&
              finding.severity === severityFilter &&
              (finding.status === "fail" || finding.status === "warn");
          }).length;
        }, 0)
      : 0;
    const filterBar = severityFilter
      ? '<div class="filter-bar"><span>目前只顯示 <b>' + esc(severityLabel(severityFilter)) +
        "風險</b>項目（" + filteredCount + " 項，含各節點）</span>" +
        '<button type="button" class="filter-clear" data-clear-severity>清除篩選</button></div>'
      : "";

    const html = result.hops.map(function (hop, index) {
      const allFindings = hop.findings || [];
      const visible = allFindings.filter(function (finding) {
        return (!state.appscanOnly || finding.appscan) &&
          (!severityFilter ||
            (finding.severity === severityFilter &&
              (finding.status === "fail" || finding.status === "warn")));
      });
      const issues = sortIssues(
        visible.filter(function (finding) {
          return finding.status === "fail" || finding.status === "warn" ||
            (finding.status === "na" && ["tls", "mixed-content"].includes(finding.id));
        })
      );
      const passCount = visible.filter(function (finding) {
        return finding.status === "pass";
      }).length;
      const issuesHtml = issues.length
        ? issues.map(function (finding) {
            return renderFinding(finding, index);
          }).join("")
        : severityFilter
          ? '<div class="hop-ok hop-filtered"><span>此節點沒有' +
            esc(severityFilter === "info" ? "參考" : severityLabel(severityFilter) + "風險") +
            "的項目。</span></div>"
          : '<div class="hop-ok"><span class="ok-icon">✓</span><span>此節點未發現需修正的項目' +
            (passCount ? "，另有 " + passCount + " 項通過" : "") +
            "。</span></div>";

      const cookies = hop.cookies || [];
      const cookieHtml = cookies.length ? renderCookies(cookies) : "";

      return (
        '<article class="hop-card" id="hop-' + index + '">' +
        '<header class="hop-head">' +
        '<span class="hop-index">節點 ' + (index + 1) + "</span>" +
        '<span class="hop-url">' + esc(hop.url) + "</span>" +
        statusPill(hop.status, hop.reason) +
        '<span class="hop-time">' + formatMs(hop.elapsed_ms) + "</span>" +
        "</header>" +
        '<div class="hop-meta">' +
        "<span><b>Scheme</b> " + esc((hop.scheme || "").toUpperCase()) + "</span>" +
        "<span><b>回應標頭</b> " + (hop.headers_count || 0) + " 個</span>" +
        (hop.location ? "<span><b>Location</b> " + esc(hop.location) + "</span>" : "") +
        (hop.note ? "<span><b>注意</b> " + esc(hop.note) + "</span>" : "") +
        "</div>" +
        '<div class="hop-body">' +
        issuesHtml +
        cookieHtml +
        renderRawHeaders(hop, index) +
        "</div>" +
        "</article>"
      );
    }).join("");

    els.hops.innerHTML = filterBar + html;
  }

  function renderFinding(finding, hopIndex) {
    const open = finding.status === "fail" ? " open" : "";
    const valueText = finding.value == null || finding.value === "" ? "未設定" : String(finding.value);
    const cwe = (finding.cwe || []).length
      ? finding.cwe.map(function (id) { return "CWE-" + id; }).join("、")
      : "";
    const refs = (finding.refs || []).map(function (ref) {
      return '<a href="' + escAttr(ref.url) + '" target="_blank" rel="noopener noreferrer">' + esc(ref.label) + "</a>";
    }).join("");

    const recommendation = finding.recommendation
      ? '<div class="rec">' +
        '<div class="rec-head"><span>修正建議</span>' +
        '<button type="button" class="copy-btn" data-copy="' + escAttr(finding.recommendation) + '">複製</button></div>' +
        "<pre>" + esc(finding.recommendation) + "</pre>" +
        "</div>"
      : "";

    return (
      '<details class="finding ' + findingBorderClass(finding.severity) + '" data-finding="' + escAttr(finding.id) + '"' + open + ">" +
      "<summary>" +
      '<span class="sev sev-' + esc(finding.severity) + '">' + esc(severityLabel(finding.severity)) + "</span>" +
      '<span class="finding-title">' + esc(finding.name) + "</span>" +
      (finding.appscan ? '<span class="appscan-tag">PDF</span>' : "") +
      '<span class="finding-status fs-' + esc(finding.status) + '">' + esc(STATUS_LABELS[finding.status]) + "</span>" +
      "</summary>" +
      '<div class="finding-body">' +
      '<p class="finding-message">' + esc(finding.message) + "</p>" +
      '<div class="kv"><span class="kv-label">目前值</span><span class="kv-value">' + esc(valueText) + "</span></div>" +
      (finding.detail ? '<div class="finding-detail">' + esc(finding.detail) + "</div>" : "") +
      recommendation +
      ((cwe || refs || finding.appscan)
        ? '<div class="finding-meta">' +
          (finding.appscan ? "<span>AppScan 報告項目</span>" : "") +
          (cwe ? "<span>" + esc(cwe) + "</span>" : "") +
          refs +
          "</div>"
        : "") +
      "</div></details>"
    );
  }

  function renderCookies(cookies) {
    return (
      '<div class="cookie-block"><h3>Cookie 安全屬性</h3>' +
      '<div class="header-table-wrap"><table class="cookie-table"><thead><tr>' +
      "<th>Cookie</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Domain</th><th>Path</th><th>Expires</th>" +
      "</tr></thead><tbody>" +
      cookies.map(function (cookie) {
        return (
          "<tr><td>" + esc(cookie.name) + "</td>" +
          "<td>" + (cookie.secure ? '<span class="flag-yes">✓</span>' : '<span class="flag-no">✗</span>') + "</td>" +
          "<td>" + (cookie.httponly ? '<span class="flag-yes">✓</span>' : '<span class="flag-no">✗</span>') + "</td>" +
          "<td>" + esc(cookie.samesite || "—") + "</td>" +
          "<td>" + esc(cookie.domain || "—") + "</td>" +
          "<td>" + esc(cookie.path || "—") + "</td>" +
          "<td>" + esc(cookie.expires || cookie.max_age || "—") + "</td></tr>"
        );
      }).join("") +
      "</tbody></table></div></div>"
    );
  }

  function renderRawHeaders(hop, index) {
    const rows = (hop.headers || []).map(function (pair) {
      return "<tr><th>" + esc(pair[0]) + "</th><td>" + esc(pair[1]) + "</td></tr>";
    }).join("");

    return (
      '<details class="raw-headers">' +
      "<summary><span>原始回應標頭</span>" +
      '<span class="count">' + (hop.headers || []).length + "</span>" +
      '<button type="button" class="copy-btn" data-copy-headers="' + index + '">複製全部</button>' +
      "</summary>" +
      '<div class="header-table-wrap"><table class="header-table"><tbody>' +
      (rows || '<tr><td class="muted">沒有回應標頭。</td></tr>') +
      "</tbody></table></div>" +
      "</details>"
    );
  }

  /* ------------------------------------------------------------------ */
  /* Copy / export                                                       */
  /* ------------------------------------------------------------------ */

  async function copyText(text, button) {
    let ok = false;
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch (error) {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try {
        ok = document.execCommand("copy");
      } catch (err) {
        ok = false;
      }
      area.remove();
    }
    if (button && ok) {
      const original = button.textContent;
      button.textContent = "已複製";
      window.setTimeout(function () {
        button.textContent = original;
      }, 1200);
    }
  }

  function download(filename, content, mime) {
    const blob = new Blob([content], { type: mime + ";charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  }

  function baseFilename(result, extension) {
    const host = hostOf(result.final_url).replace(/[^\w.-]+/g, "_") || "scan";
    const now = new Date();
    const pad = function (value) { return String(value).padStart(2, "0"); };
    const stamp =
      now.getFullYear() + pad(now.getMonth() + 1) + pad(now.getDate()) + "-" +
      pad(now.getHours()) + pad(now.getMinutes()) + pad(now.getSeconds());
    return "header-report-" + host + "-" + stamp + "." + extension;
  }

  function mdCell(text, limit) {
    const flat = String(text == null ? "" : text).replace(/\|/g, "\\|").replace(/\s+/g, " ").trim();
    const max = limit || 160;
    return flat.length > max ? flat.slice(0, max) + "…" : flat;
  }

  function buildMarkdown(result) {
    const lines = [];
    const counts = result.counts || { high: 0, medium: 0, low: 0, info: 0 };
    lines.push("# HTTP 安全標頭檢測報告");
    lines.push("");
    lines.push("- 目標網址：" + result.target_url);
    lines.push("- 最終網址：" + result.final_url);
    lines.push("- 掃描時間：" + formatDate(result.started_at));
    lines.push("- 導頁節點：" + result.hops.length + " 個");
    lines.push("- 風險等級：" + result.risk.label);
    lines.push(
      "- 問題統計：高 " + counts.high + " / 中 " + counts.medium +
      " / 低 " + counts.low + " / 參考 " + counts.info
    );
    lines.push("");

    lines.push("## 導頁鏈");
    lines.push("");
    result.hops.forEach(function (hop, index) {
      lines.push((index + 1) + ". `" + hop.status + " " + (hop.reason || "") + "` " + hop.url);
      if (hop.location) lines.push("   - Location: " + hop.location);
      if (hop.note) lines.push("   - 注意：" + hop.note);
    });
    lines.push("");

    const diffRows = buildHeaderRows(result);
    lines.push("## 標頭對照表（導頁前 / 導頁後）");
    lines.push("");
    lines.push("| 標頭 | " + result.hops.map(function (hop, index) {
      return "節點 " + (index + 1) + "（" + hop.status + "）";
    }).join(" | ") + " |");
    lines.push("| --- | " + result.hops.map(function () { return ":--- |"; }).join(""));
    diffRows.forEach(function (row) {
      const cells = row.cells.map(function (values) {
        if (!values.length) return "**缺少**";
        return values.map(function (value) { return mdCell(value); }).join("<br>");
      });
      lines.push("| " + row.name + (row.split ? " ⚠" : "") + " | " + cells.join(" | ") + " |");
    });
    lines.push("");
    lines.push("⚠ = 只在部分節點出現；**缺少** = 該節點沒有這個標頭。");
    lines.push("");

    const pdfData = result.pdf || {};
    if ((pdfData.items || []).length) {
      lines.push("## AppScan 報告弱點修復追蹤");
      lines.push("");
      lines.push("來源：" + (pdfData.source || "AppScan 報告"));
      lines.push("");
      lines.push("| 報告問題 | 嚴重性 | 判定 | " + result.hops.map(function (hop, index) {
        return "節點 " + (index + 1);
      }).join(" | ") + " |");
      lines.push("| --- | :---: | :---: | " + result.hops.map(function () { return ":---: |"; }).join(""));
      pdfData.items.forEach(function (item) {
        const cells = item.nodes.map(function (node) {
          if (node.status === "na") return "➖";
          return node.fixed ? "✅ " + (node.value || "") : "❌ " + (node.value || "未設定");
        }).join(" | ");
        lines.push("| " + item.title + " | " + severityLabel(item.severity) + " | " + item.verdict_label + " | " + cells + " |");
      });
      lines.push("");
      pdfData.items.forEach(function (item) {
        lines.push("- **" + item.title + "**：" + item.verdict_label + "；" + item.fix);
        if ((item.unresolved_indexes || []).length) {
          const targets = item.unresolved_indexes.map(function (index) {
            const node = item.nodes.find(function (n) { return n.index === index; });
            return "節點 " + (index + 1) + "（" + (node ? node.url : "") + "）";
          }).join("、");
          lines.push("  - 待處理：" + targets);
        }
      });
      lines.push("");
    }

    lines.push("## 檢查結果矩陣");
    lines.push("");
    lines.push("| 檢查項目 | 嚴重性 | " + result.hops.map(function (hop, index) {
      return "節點 " + (index + 1);
    }).join(" | ") + " |");
    lines.push("| --- | :---: | " + result.hops.map(function () { return ":---: |"; }).join(""));
    result.checks.forEach(function (check) {
      const cells = check.cells.map(function (cell) {
        return cell.status === "pass" ? "✅" : cell.status === "fail" ? "❌" : cell.status === "warn" ? "⚠️" : "➖";
      }).join(" | ");
      lines.push("| " + check.name + (check.appscan ? "（PDF）" : "") + " | " + severityLabel(check.severity) + " | " + cells + " |");
    });
    lines.push("");

    result.hops.forEach(function (hop, index) {
      lines.push("## 節點 " + (index + 1) + "：" + hop.url);
      lines.push("");
      lines.push("- 狀態：" + hop.status + " " + (hop.reason || ""));
      lines.push("- 耗時：" + formatMs(hop.elapsed_ms));
      if (hop.location) lines.push("- Location：" + hop.location);
      if (hop.note) lines.push("- 注意：" + hop.note);
      lines.push("");

      const issues = sortIssues(hop.findings.filter(function (finding) {
        return finding.status === "fail" || finding.status === "warn";
      }));
      if (issues.length) {
        issues.forEach(function (finding) {
          lines.push("### [" + severityLabel(finding.severity) + "] " + finding.name + "（" + STATUS_LABELS[finding.status] + "）");
          lines.push("");
          lines.push(finding.message);
          lines.push("");
          if (finding.value != null && finding.value !== "") {
            lines.push("- 目前值：`" + String(finding.value).replace(/`/g, "'") + "`");
          }
          if (finding.detail) lines.push("- 說明：" + finding.detail);
          if (finding.recommendation) {
            lines.push("- 修正建議：`" + finding.recommendation.replace(/`/g, "'") + "`");
          }
          lines.push("");
        });
      } else {
        lines.push("未發現需修正的項目。");
        lines.push("");
      }

      if ((hop.cookies || []).length) {
        lines.push("### Cookie");
        lines.push("");
        lines.push("| Cookie | Secure | HttpOnly | SameSite | Domain | Path |");
        lines.push("| --- | :---: | :---: | --- | --- | --- |");
        hop.cookies.forEach(function (cookie) {
          lines.push(
            "| " + cookie.name + " | " + (cookie.secure ? "✓" : "✗") +
            " | " + (cookie.httponly ? "✓" : "✗") +
            " | " + (cookie.samesite || "—") +
            " | " + (cookie.domain || "—") +
            " | " + (cookie.path || "—") + " |"
          );
        });
        lines.push("");
      }

      lines.push("### 原始回應標頭");
      lines.push("");
      lines.push("```http");
      hop.headers.forEach(function (pair) {
        lines.push(pair[0] + ": " + pair[1]);
      });
      lines.push("```");
      lines.push("");
    });

    if ((result.warnings || []).length) {
      lines.push("## 注意事項");
      lines.push("");
      result.warnings.forEach(function (warning) {
        lines.push("- " + warning);
      });
      lines.push("");
    }

    lines.push("---");
    lines.push("由 " + result.app.name + " v" + result.app.version + " 產生。");
    return lines.join("\n");
  }

  /* ------------------------------------------------------------------ */
  /* Events                                                              */
  /* ------------------------------------------------------------------ */

  els.form.addEventListener("submit", runScan);

  els.appscan.addEventListener("change", function () {
    state.appscanOnly = els.appscan.checked;
    if (state.result) {
      renderMatrix(state.result);
      renderHops(state.result);
    }
  });

  els.diffOnly.addEventListener("change", function () {
    state.diffOnly = els.diffOnly.checked;
    if (state.result) renderHeaderDiff(state.result);
  });

  els.securityOnly.addEventListener("change", function () {
    state.securityOnly = els.securityOnly.checked;
    if (state.result) renderHeaderDiff(state.result);
  });

  // 貼上網址後自動檢測
  els.input.addEventListener("paste", function () {
    window.setTimeout(function () {
      const value = els.input.value.trim();
      const looksLikeUrl =
        /^https?:\/\//i.test(value) ||
        /^[a-z0-9][a-z0-9._-]*\.[a-z]{2,}(:\d+)?(\/|$)/i.test(value);
      if (!value || !looksLikeUrl) return;
      if (!els.button.disabled) els.form.requestSubmit();
    }, 200);
  });

  els.downloadJson.addEventListener("click", function () {
    if (!state.result) return;
    download(
      baseFilename(state.result, "json"),
      JSON.stringify(state.result, null, 2),
      "application/json"
    );
  });

  els.downloadMd.addEventListener("click", function () {
    if (!state.result) return;
    download(baseFilename(state.result, "md"), buildMarkdown(state.result), "text/markdown");
  });

  document.addEventListener("click", function (event) {
    const copyButton = event.target.closest(".copy-btn");
    if (copyButton) {
      event.preventDefault();
      event.stopPropagation();
      if (copyButton.hasAttribute("data-copy-headers")) {
        const index = Number(copyButton.getAttribute("data-copy-headers"));
        const hop = state.result && state.result.hops[index];
        if (hop) {
          copyText(
            hop.headers.map(function (pair) { return pair[0] + ": " + pair[1]; }).join("\r\n"),
            copyButton
          );
        }
      } else if (copyButton.hasAttribute("data-copy")) {
        copyText(copyButton.getAttribute("data-copy"), copyButton);
      }
      return;
    }

    const severityButton = event.target.closest(".count-link[data-severity]");
    if (severityButton) {
      const value = severityButton.getAttribute("data-severity");
      state.severityFilter = state.severityFilter === value ? "" : value;
      if (state.result) {
        renderOverview(state.result);
        renderHops(state.result);
        if (state.severityFilter) {
          const title = document.getElementById("hops-title");
          if (title) title.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      }
      return;
    }

    const clearSeverity = event.target.closest("[data-clear-severity]");
    if (clearSeverity) {
      state.severityFilter = "";
      if (state.result) {
        renderOverview(state.result);
        renderHops(state.result);
      }
      return;
    }

    const cell = event.target.closest(".cell-btn");
    if (cell) {
      const hopIndex = Number(cell.getAttribute("data-hop"));
      const checkId = cell.getAttribute("data-check");
      const card = document.getElementById("hop-" + hopIndex);
      if (!card) return;
      card.scrollIntoView({ behavior: "smooth", block: "center" });
      const finding = card.querySelector('[data-finding="' + checkId + '"]');
      if (finding) {
        finding.open = true;
        finding.scrollIntoView({ behavior: "smooth", block: "center" });
      }
      card.classList.remove("flash");
      window.requestAnimationFrame(function () {
        card.classList.add("flash");
      });
      window.setTimeout(function () {
        card.classList.remove("flash");
      }, 1300);
    }
  });

  /* ------------------------------------------------------------------ */
  /* Init                                                                */
  /* ------------------------------------------------------------------ */

  (function init() {
    if (USING_WORKER) {
      document.querySelectorAll(".local-only").forEach(function (item) {
        item.classList.add("hidden");
      });
    }
    const params = new URLSearchParams(window.location.search);
    const preset = params.get("url");
    if (preset) {
      els.input.value = preset;
      window.setTimeout(function () {
        els.form.requestSubmit();
      }, 150);
    } else {
      els.input.focus();
    }
  })();
})();
