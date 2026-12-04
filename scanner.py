#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP 安全標頭掃描引擎（僅使用 Python 標準函式庫）。

特色：
- 逐跳追蹤重新導向，保留原始與導頁後每一個節點的狀態碼、回應標頭。
- 檢查 AppScan 報告中的 COEP / COOP / CORP / Referrer-Policy，
  並涵蓋 HSTS、CSP、X-Frame-Options 等常見安全標頭。
- 可作為 CLI 使用，也可由 server.py 提供網頁介面。
"""

from __future__ import annotations

import argparse
import html.parser
import http.cookiejar
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

APP_NAME = "HTTP 安全標頭檢測工具"
APP_VERSION = "1.0.0"
DEFAULT_TIMEOUT = 10
DEFAULT_MAX_REDIRECTS = 10
REDIRECT_CODES = {301, 302, 303, 307, 308}
CORS_PROBE_ORIGIN = "https://evil.example"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 HeaderScan/1.0"
)

SEVERITY_LABELS = {"high": "高", "medium": "中", "low": "低", "info": "參考"}
SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}
STATUS_RANK = {"fail": 0, "warn": 1, "pass": 2, "na": 3}
STATUS_SYMBOLS = {"pass": "✓", "fail": "✗", "warn": "!", "na": "–"}
STATUS_LABELS = {"pass": "通過", "fail": "未通過", "warn": "警告", "na": "不適用"}

CHECK_META: dict[str, dict[str, Any]] = {
    "https": {
        "name": "HTTPS 加密傳輸",
        "severity": "high",
        "appscan": False,
        "cwe": [],
        "refs": [],
    },
    "hsts": {
        "name": "Strict-Transport-Security（HSTS）",
        "severity": "medium",
        "appscan": False,
        "cwe": [319],
        "refs": [
            {
                "label": "MDN：Strict-Transport-Security",
                "url": "https://developer.mozilla.org/zh-TW/docs/Web/HTTP/Headers/Strict-Transport-Security",
            }
        ],
    },
    "csp": {
        "name": "Content-Security-Policy（CSP）",
        "severity": "medium",
        "appscan": False,
        "cwe": [693],
        "refs": [
            {
                "label": "OWASP：Content Security Policy",
                "url": "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
            }
        ],
    },
    "xfo": {
        "name": "X-Frame-Options",
        "severity": "low",
        "appscan": False,
        "cwe": [1021],
        "refs": [
            {
                "label": "MDN：X-Frame-Options",
                "url": "https://developer.mozilla.org/zh-TW/docs/Web/HTTP/Headers/X-Frame-Options",
            }
        ],
    },
    "xcto": {
        "name": "X-Content-Type-Options",
        "severity": "low",
        "appscan": False,
        "cwe": [436],
        "refs": [
            {
                "label": "MDN：X-Content-Type-Options",
                "url": "https://developer.mozilla.org/zh-TW/docs/Web/HTTP/Headers/X-Content-Type-Options",
            }
        ],
    },
    "referrer": {
        "name": "Referrer-Policy（查閱者原則）",
        "severity": "info",
        "appscan": True,
        "cwe": [200, 664, 668],
        "refs": [
            {
                "label": "MDN：Referrer-Policy",
                "url": "https://developer.mozilla.org/zh-TW/docs/Web/HTTP/Headers/Referrer-Policy",
            }
        ],
    },
    "coep": {
        "name": "Cross-Origin-Embedder-Policy（COEP）",
        "severity": "medium",
        "appscan": True,
        "cwe": [200],
        "refs": [
            {
                "label": "OWASP：COEP",
                "url": "https://owasp.org/www-project-secure-headers/",
            }
        ],
    },
    "coop": {
        "name": "Cross-Origin-Opener-Policy（COOP）",
        "severity": "medium",
        "appscan": True,
        "cwe": [200],
        "refs": [
            {
                "label": "OWASP：COOP",
                "url": "https://owasp.org/www-project-secure-headers/",
            }
        ],
    },
    "corp": {
        "name": "Cross-Origin-Resource-Policy（CORP）",
        "severity": "medium",
        "appscan": True,
        "cwe": [200],
        "refs": [
            {
                "label": "OWASP：CORP",
                "url": "https://owasp.org/www-project-secure-headers/",
            }
        ],
    },
    "permissions": {
        "name": "Permissions-Policy",
        "severity": "info",
        "appscan": False,
        "cwe": [],
        "refs": [
            {
                "label": "MDN：Permissions-Policy",
                "url": "https://developer.mozilla.org/zh-TW/docs/Web/HTTP/Headers/Permissions-Policy",
            }
        ],
    },
    "cors": {
        "name": "CORS 跨來源資源共用",
        "severity": "high",
        "appscan": False,
        "cwe": [942],
        "refs": [
            {
                "label": "OWASP：CORS",
                "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Origin_Resource_Sharing_Cheat_Sheet.html",
            }
        ],
    },
    "cookies": {
        "name": "Cookie 安全屬性",
        "severity": "medium",
        "appscan": False,
        "cwe": [614, 1004],
        "refs": [
            {
                "label": "OWASP：Cookie 安全",
                "url": "https://owasp.org/www-community/controls/SecureCookieAttribute",
            }
        ],
    },
    "server": {
        "name": "伺服器資訊揭露",
        "severity": "info",
        "appscan": False,
        "cwe": [200],
        "refs": [],
    },
    "duplicates": {
        "name": "重複的安全標頭",
        "severity": "low",
        "appscan": False,
        "cwe": [664],
        "refs": [
            {
                "label": "MDN：HTTP response headers",
                "url": "https://developer.mozilla.org/zh-TW/docs/Web/HTTP/Headers",
            }
        ],
    },
    "tls": {
        "name": "TLS 憑證與協定",
        "severity": "medium",
        "appscan": False,
        "cwe": [295, 326],
        "refs": [],
    },
    "cache": {
        "name": "敏感頁面快取設定",
        "severity": "medium",
        "appscan": False,
        "cwe": [525],
        "refs": [],
    },
    "mixed-content": {
        "name": "HTTPS 混合內容",
        "severity": "medium",
        "appscan": False,
        "cwe": [319],
        "refs": [],
    },
}

CHECK_ORDER = list(CHECK_META)

# HCL AppScan Standard 報告中列出的問題，用来追蹤「是否已修復」。
PDF_REPORT: dict[str, Any] = {
    "source": "HCL AppScan Standard 10.12.1（Web 應用程式報告）",
    "issues": [
        {
            "check": "coep",
            "title": "缺少或不安全的 Cross-Origin-Embedder-Policy（COEP）標頭",
            "severity": "medium",
            "fix": "將「Cross-Origin-Embedder-Policy」（COEP）標頭新增或修改為「require-corp」",
            "report_url": "https://cems.moenv.gov.tw/cems",
        },
        {
            "check": "coop",
            "title": "缺少或不安全的 Cross-Origin-Opener-Policy（COOP）標頭",
            "severity": "medium",
            "fix": "添加或修改「Cross-Origin-Opener-Policy」（COOP）標頭為「same-origin」",
            "report_url": "https://cems.moenv.gov.tw/cems",
        },
        {
            "check": "corp",
            "title": "缺少或不安全的跨來源資源政策（CORP）標頭",
            "severity": "medium",
            "fix": "添加或修改「Cross-Origin-Resource-Policy」（CORP）標頭為「same-origin」或「same-site」",
            "report_url": "https://cems.moenv.gov.tw/cems",
        },
        {
            "check": "referrer",
            "title": "遺漏「查閱者原則」安全標頭",
            "severity": "info",
            "fix": "配置您的伺服器，以搭配安全原則使用「查閱者原則」標頭（建議 strict-origin-when-cross-origin）",
            "report_url": "https://cems.moenv.gov.tw/",
        },
    ],
}

CSP_RECOMMENDATION = (
    "Content-Security-Policy: default-src 'self'; script-src 'self'; "
    "style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'self'"
)
REFERRER_SAFE = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "origin",
    "strict-origin-when-cross-origin",
    "origin-when-cross-origin",
}
REFERRER_UNSAFE = {"unsafe-url", "no-referrer-when-downgrade"}


class ScanError(Exception):
    """可直接顯示給使用者的掃描錯誤。"""


def _finding(
    check_id: str,
    status: str,
    message: str,
    *,
    value: Any = None,
    detail: str | None = None,
    recommendation: str | None = None,
    severity: str | None = None,
) -> dict[str, Any]:
    meta = CHECK_META[check_id]
    return {
        "id": check_id,
        "name": meta["name"],
        "severity": severity or meta["severity"],
        "status": status,
        "message": message,
        "value": value,
        "detail": detail,
        "recommendation": recommendation,
        "cwe": meta.get("cwe", []),
        "refs": meta.get("refs", []),
        "appscan": meta.get("appscan", False),
    }


def _header_map(headers: list[list[str]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, value in headers:
        out.setdefault(name.lower(), []).append(value)
    return out


def _first(hmap: dict[str, list[str]], name: str) -> str | None:
    values = hmap.get(name)
    return values[0].strip() if values else None


def _parse_csp(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        key = tokens[0].lower()
        directives.setdefault(key, []).extend(tokens[1:])
    return directives


def _parse_set_cookie(raw: str) -> dict[str, Any] | None:
    parts = [p.strip() for p in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    cookie: dict[str, Any] = {
        "name": name.strip(),
        "secure": False,
        "httponly": False,
        "samesite": None,
        "domain": None,
        "path": None,
        "expires": None,
        "max_age": None,
    }
    for attr in parts[1:]:
        key, _, val = attr.partition("=")
        k = key.strip().lower()
        v = val.strip()
        if k == "secure":
            cookie["secure"] = True
        elif k == "httponly":
            cookie["httponly"] = True
        elif k == "samesite":
            cookie["samesite"] = v or None
        elif k == "domain":
            cookie["domain"] = v
        elif k == "path":
            cookie["path"] = v
        elif k == "expires":
            cookie["expires"] = v
        elif k == "max-age":
            cookie["max_age"] = v
    return cookie


def _inspect_tls(
    url: str, timeout: float, insecure: bool, system_verified: bool = False
) -> dict[str, Any]:
    """取得實際協商的 TLS 版本；不傳送 HTTP 請求或憑證資料。"""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() != "https":
        return {"status": "na", "message": "此節點不是 HTTPS。"}
    host = parts.hostname or ""
    port = parts.port or 443
    context = ssl.create_default_context()
    if insecure or system_verified:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                version = connection.version() or "未知"
                cipher = connection.cipher()
                return {
                    "status": (
                        "fail" if version not in ("TLSv1.2", "TLSv1.3")
                        else "warn" if insecure
                        else "pass"
                    ),
                    "version": version,
                    "cipher": cipher[0] if cipher else None,
                    "message": (
                        f"協商版本 {version}；憑證由系統 curl/Schannel 驗證。"
                        if system_verified
                        else f"協商版本 {version}，憑證通過系統驗證。"
                        if not insecure
                        else f"協商版本 {version}；本次掃描略過了憑證驗證。"
                    ),
                    "verified": not insecure,
                }
    except ssl.SSLCertVerificationError as exc:
        return {
            "status": "fail",
            "message": f"TLS 憑證未通過系統驗證：{exc}",
            "verified": False,
        }
    except (OSError, ssl.SSLError, ValueError) as exc:
        return {"status": "na", "message": f"無法取得 TLS 協定資訊：{exc}"}


class _MixedContentParser(html.parser.HTMLParser):
    RESOURCE_ATTRS = {
        "script": ("src",),
        "img": ("src", "srcset"),
        "iframe": ("src",),
        "frame": ("src",),
        "audio": ("src",),
        "video": ("src", "poster"),
        "source": ("src", "srcset"),
        "track": ("src",),
        "embed": ("src",),
        "object": ("data",),
        "link": ("href",),
    }

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        allowed = self.RESOURCE_ATTRS.get(tag.lower(), ())
        attrs_map = {name.lower(): value or "" for name, value in attrs}
        if tag.lower() == "link" and not set(
            attrs_map.get("rel", "").lower().split()
        ).intersection({"stylesheet", "icon", "preload", "modulepreload", "manifest"}):
            return
        for name, value in attrs:
            if name.lower() not in allowed or not value:
                continue
            candidates = value.split(",") if name.lower() == "srcset" else [value]
            for candidate in candidates:
                resource = candidate.strip().split()[0] if candidate.strip() else ""
                if resource.lower().startswith("http://"):
                    self.urls.append(resource)


def _inspect_mixed_content(
    url: str, timeout: float, insecure: bool, user_agent: str
) -> dict[str, Any]:
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        return {"status": "na", "message": "最終頁面不是 HTTPS，混合內容檢查不適用。"}
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        _NoRedirect(), urllib.request.HTTPSHandler(context=context)
    )
    request = urllib.request.Request(
        url,
        headers={"User-Agent": user_agent, "Accept": "text/html,*/*;q=0.8"},
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            content_type = response.headers.get("Content-Type", "").lower()
            if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                return {"status": "na", "message": "最終回應不是 HTML，未執行混合內容檢查。"}
            body = response.read(1024 * 1024 + 1)
            truncated = len(body) > 1024 * 1024
            charset = response.headers.get_content_charset() or "utf-8"
        parser = _MixedContentParser()
        parser.feed(body[: 1024 * 1024].decode(charset, errors="replace"))
        unique = list(dict.fromkeys(parser.urls))
        if unique:
            return {
                "status": "warn",
                "message": "HTTPS 頁面包含 HTTP 資源參照：" + "、".join(unique[:5]) +
                ("（僅列出前 5 個）" if len(unique) > 5 else ""),
                "value": unique,
                "detail": "此為 HTML 標記的靜態檢查；JavaScript 動態載入及外部 CSS 內容未包含在內。",
                "recommendation": "將頁面資源改用 HTTPS，並檢查 script、img、iframe、link 等資源網址。",
            }
        if truncated:
            return {
                "status": "warn",
                "message": "HTML 超過 1 MiB，僅檢查前 1 MiB，結果不完整。",
                "detail": "未在已檢查內容中找到明確的 HTTP 資源參照。",
            }
        return {
            "status": "pass",
            "message": "已檢查 HTML 中常見資源標記，未發現明確的 HTTP 資源參照。",
            "detail": "JavaScript 動態載入及外部 CSS 內容未包含在此檢查。",
        }
    except Exception as exc:
        return {"status": "na", "message": f"無法讀取 HTML 進行混合內容檢查：{exc}"}


def _severity_max(a: str | None, b: str) -> str:
    if a is None:
        return b
    return a if SEVERITY_RANK[a] <= SEVERITY_RANK[b] else b


def _analyze_hop(
    hop: dict[str, Any],
    *,
    is_final: bool,
    cors_probe: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    headers = hop["headers"]
    hmap = _header_map(headers)
    scheme = urllib.parse.urlsplit(hop["url"]).scheme.lower()
    findings: list[dict[str, Any]] = []

    # 1. HTTPS
    if scheme == "https":
        findings.append(
            _finding("https", "pass", "此節點使用 HTTPS 加密傳輸。", value="HTTPS")
        )
    else:
        findings.append(
            _finding(
                "https",
                "fail",
                "此節點使用未加密的 HTTP，傳輸內容可能被竊聽或竄改。",
                value="HTTP",
                recommendation=(
                    "將所有 HTTP 請求以 301 重新導向至 HTTPS，"
                    "並在 HTTPS 回應設定 HSTS。"
                ),
            )
        )

    # 2. HSTS
    hsts_values = hmap.get("strict-transport-security", [])
    hsts_recommendation = (
        "Strict-Transport-Security: max-age=31536000; includeSubDomains"
    )
    if scheme != "https":
        findings.append(
            _finding("hsts", "na", "HSTS 僅適用於 HTTPS 回應。")
        )
    elif not hsts_values:
        findings.append(
            _finding(
                "hsts",
                "fail",
                "缺少 Strict-Transport-Security 標頭，瀏覽器不會強制後續請求使用 HTTPS。",
                recommendation=hsts_recommendation,
            )
        )
    else:
        value = hsts_values[0].strip()
        match = re.search(r"max-age\s*=\s*\"?(\d+)\"?", value, re.IGNORECASE)
        include_sub = bool(re.search(r"\bincludeSubDomains\b", value, re.IGNORECASE))
        preload = bool(re.search(r"\bpreload\b", value, re.IGNORECASE))
        note_parts = [
            "包含 includeSubDomains" if include_sub else "未包含 includeSubDomains",
            "包含 preload" if preload else "未包含 preload",
        ]
        detail = "；".join(note_parts) + "。"
        if not match:
            findings.append(
                _finding(
                    "hsts",
                    "fail",
                    "HSTS 標頭缺少有效的 max-age。",
                    value=value,
                    recommendation=hsts_recommendation,
                )
            )
        else:
            max_age = int(match.group(1))
            days = max_age // 86400
            if max_age == 0:
                findings.append(
                    _finding(
                        "hsts",
                        "fail",
                        "HSTS max-age=0 會停用 HSTS 保護。",
                        value=value,
                        detail=detail,
                        recommendation=hsts_recommendation,
                    )
                )
            elif max_age < 15552000:
                findings.append(
                    _finding(
                        "hsts",
                        "warn",
                        f"HSTS max-age 約 {days} 天，短於建議的 180 天。",
                        value=value,
                        detail=detail,
                        recommendation=hsts_recommendation,
                    )
                )
            else:
                findings.append(
                    _finding(
                        "hsts",
                        "pass",
                        f"已設定 HSTS（max-age 約 {days} 天）。",
                        value=value,
                        detail=detail,
                        recommendation=hsts_recommendation,
                    )
                )

    # 3. CSP
    csp_values = hmap.get("content-security-policy", [])
    report_only_values = hmap.get("content-security-policy-report-only", [])
    if not csp_values:
        if report_only_values:
            findings.append(
                _finding(
                    "csp",
                    "warn",
                    "僅設定 Content-Security-Policy-Report-Only，尚未實際阻擋違規內容。",
                    value=" | ".join(report_only_values),
                    recommendation=CSP_RECOMMENDATION,
                )
            )
        else:
            findings.append(
                _finding(
                    "csp",
                    "fail",
                    "缺少 Content-Security-Policy，瀏覽器無法限制可執行的腳本與資源來源。",
                    recommendation=CSP_RECOMMENDATION,
                )
            )
    else:
        issues: list[str] = []
        for policy in csp_values:
            directives = _parse_csp(policy)
            script_values = (
                directives["script-src"]
                if "script-src" in directives
                else directives.get("default-src", [])
            )
            script = {token.lower() for token in script_values}
            if "'unsafe-inline'" in script:
                issues.append("script-src 允許 'unsafe-inline'")
            if "'unsafe-eval'" in script:
                issues.append("script-src 允許 'unsafe-eval'")
            if any("*" in {token.lower() for token in values} for values in directives.values()):
                issues.append("directive 允許任意來源（*）")
            object_values = (
                directives["object-src"]
                if "object-src" in directives
                else directives.get("default-src", [])
            )
            if not any(token.lower() == "'none'" for token in object_values):
                issues.append("object-src 建議明確設為 'none'")
            if "base-uri" not in directives:
                issues.append("缺少 base-uri 限制")
        issues = list(dict.fromkeys(issues))
        if issues:
            findings.append(
                _finding(
                    "csp",
                    "warn",
                    "CSP 設定有可強化之處：" + "；".join(issues) + "。",
                    value=" | ".join(csp_values),
                    recommendation=CSP_RECOMMENDATION,
                    detail="多條 CSP 會取交集；上述為各政策中發現的弱點。",
                )
            )
        else:
            findings.append(
                _finding(
                    "csp",
                    "pass",
                    "已設定 Content-Security-Policy。",
                    value=" | ".join(csp_values),
                    recommendation=CSP_RECOMMENDATION,
                )
            )

    frame_ancestors = any(
        "frame-ancestors" in _parse_csp(policy) for policy in csp_values
    )

    # 4. X-Frame-Options
    xfo_values = hmap.get("x-frame-options", [])
    if not xfo_values:
        if frame_ancestors:
            findings.append(
                _finding(
                    "xfo",
                    "pass",
                    "未設定 X-Frame-Options，但 CSP 已包含 frame-ancestors，現代瀏覽器會優先採用 CSP。",
                    recommendation="可保留 CSP frame-ancestors；若要支援舊瀏覽器，可再加上 X-Frame-Options: DENY。",
                )
            )
        else:
            findings.append(
                _finding(
                    "xfo",
                    "fail",
                    "缺少 X-Frame-Options，頁面可能被嵌入 iframe 進行點擊劫持。",
                    recommendation="X-Frame-Options: DENY（或 SAMEORIGIN），並搭配 CSP frame-ancestors。",
                )
            )
    elif len(xfo_values) > 1:
        findings.append(
            _finding(
                "xfo",
                "warn",
                "出現多個 X-Frame-Options 標頭，瀏覽器可能忽略或行為不一致。",
                value=" | ".join(xfo_values),
                recommendation="只保留一個 X-Frame-Options: DENY 或 SAMEORIGIN。",
            )
        )
    else:
        value = xfo_values[0].strip()
        normalized = value.lower()
        if normalized in ("deny", "sameorigin"):
            findings.append(
                _finding(
                    "xfo",
                    "pass",
                    f"已設定 X-Frame-Options: {value}。",
                    value=value,
                )
            )
        elif normalized.startswith("allow-from"):
            findings.append(
                _finding(
                    "xfo",
                    "warn",
                    "X-Frame-Options: ALLOW-FROM 已不被現代瀏覽器支援，無法有效限制來源。",
                    value=value,
                    recommendation="改用 CSP frame-ancestors 指定允許嵌入的來源。",
                )
            )
        else:
            findings.append(
                _finding(
                    "xfo",
                    "warn",
                    f"X-Frame-Options 值無法辨識：{value}。",
                    value=value,
                    recommendation="X-Frame-Options: DENY（或 SAMEORIGIN）。",
                )
            )

    # 5. X-Content-Type-Options
    xcto_values = hmap.get("x-content-type-options", [])
    if not xcto_values:
        findings.append(
            _finding(
                "xcto",
                "fail",
                "缺少 X-Content-Type-Options，瀏覽器可能以猜測的 MIME 類型解讀回應。",
                recommendation="X-Content-Type-Options: nosniff",
            )
        )
    elif xcto_values[0].strip().lower() == "nosniff":
        findings.append(
            _finding(
                "xcto",
                "pass",
                "已設定 X-Content-Type-Options: nosniff。",
                value="nosniff",
            )
        )
    else:
        findings.append(
            _finding(
                "xcto",
                "warn",
                f"X-Content-Type-Options 值不是 nosniff：{xcto_values[0]}。",
                value=xcto_values[0],
                recommendation="X-Content-Type-Options: nosniff",
            )
        )

    # 6. Referrer-Policy（AppScan 項目）
    referrer_values = hmap.get("referrer-policy", [])
    referrer_recommendation = "Referrer-Policy: strict-origin-when-cross-origin"
    if not referrer_values:
        findings.append(
            _finding(
                "referrer",
                "fail",
                "缺少 Referrer-Policy，URL 可能透過 Referer 標頭洩漏至其他網站。",
                recommendation=referrer_recommendation,
                detail="AppScan 報告中的「遺漏查閱者原則安全標頭」對應此項。",
            )
        )
    else:
        raw_value = referrer_values[-1]
        tokens = [t.strip().lower() for t in raw_value.split(",") if t.strip()]
        value = tokens[-1] if tokens else ""
        if value in REFERRER_UNSAFE:
            findings.append(
                _finding(
                    "referrer",
                    "warn",
                    f"Referrer-Policy 使用較不安全的原則：{value}，可能洩漏完整 URL。",
                    value=raw_value,
                    recommendation=referrer_recommendation,
                )
            )
        elif value in REFERRER_SAFE:
            findings.append(
                _finding(
                    "referrer",
                    "pass",
                    f"已設定 Referrer-Policy: {value}。",
                    value=raw_value,
                )
            )
        else:
            findings.append(
                _finding(
                    "referrer",
                    "warn",
                    f"Referrer-Policy 值無法辨識：{raw_value}。",
                    value=raw_value,
                    recommendation=referrer_recommendation,
                )
            )

    # 7. COEP（AppScan 項目）
    coep_values = hmap.get("cross-origin-embedder-policy", [])
    coep_recommendation = "Cross-Origin-Embedder-Policy: require-corp"
    if not coep_values:
        findings.append(
            _finding(
                "coep",
                "fail",
                "缺少 Cross-Origin-Embedder-Policy（COEP）標頭，無法確保跨來源資源都經過 CORS 或 CORP 驗證。",
                recommendation=coep_recommendation,
                detail="未限制可嵌入的跨來源資源時，攻擊者可能透過不受信任的第三方資源繞過 CORS 隔離，造成資料洩漏。",
            )
        )
    else:
        value = coep_values[0].strip().lower()
        if value in ("require-corp", "credentialless"):
            findings.append(
                _finding(
                    "coep",
                    "pass",
                    f"已設定 COEP: {value}。",
                    value=value,
                    detail="credentialless 是 require-corp 之外的替代值。",
                )
            )
        elif value == "unsafe-none":
            findings.append(
                _finding(
                    "coep",
                    "fail",
                    "COEP 設為 unsafe-none，等同未啟用跨來源隔離。",
                    value=value,
                    recommendation=coep_recommendation,
                )
            )
        else:
            findings.append(
                _finding(
                    "coep",
                    "warn",
                    f"COEP 值無法辨識：{value}。",
                    value=value,
                    recommendation=coep_recommendation,
                )
            )

    # 8. COOP（AppScan 項目）
    coop_values = hmap.get("cross-origin-opener-policy", [])
    coop_recommendation = "Cross-Origin-Opener-Policy: same-origin"
    if not coop_values:
        findings.append(
            _finding(
                "coop",
                "fail",
                "缺少 Cross-Origin-Opener-Policy（COOP），其他網站可能透過 window.opener 與此頁面共享瀏覽上下文。",
                recommendation=coop_recommendation,
                detail="惡意網站可在新分頁開啟此頁面，利用共享瀏覽上下文進行側通道攻擊，洩漏工作階段或敏感內容。",
            )
        )
    else:
        value = coop_values[0].strip().lower()
        if value in ("same-origin", "noopener-allow-popups"):
            findings.append(
                _finding("coop", "pass", f"已設定 COOP: {value}。", value=value)
            )
        elif value == "same-origin-allow-popups":
            findings.append(
                _finding(
                    "coop",
                    "warn",
                    "COOP 設為 same-origin-allow-popups，隔離程度較 same-origin 弱。",
                    value=value,
                    recommendation=coop_recommendation,
                )
            )
        elif value == "unsafe-none":
            findings.append(
                _finding(
                    "coop",
                    "fail",
                    "COOP 設為 unsafe-none，等同未啟用跨來源隔離。",
                    value=value,
                    recommendation=coop_recommendation,
                )
            )
        else:
            findings.append(
                _finding(
                    "coop",
                    "warn",
                    f"COOP 值無法辨識：{value}。",
                    value=value,
                    recommendation=coop_recommendation,
                )
            )

    # 9. CORP（AppScan 項目）
    corp_values = hmap.get("cross-origin-resource-policy", [])
    corp_recommendation = "Cross-Origin-Resource-Policy: same-origin（或 same-site）"
    if not corp_values:
        findings.append(
            _finding(
                "corp",
                "fail",
                "缺少 Cross-Origin-Resource-Policy（CORP）標頭，其他網站可能嵌入並重用此資源。",
                recommendation=corp_recommendation,
                detail="未受保護的資源可能被第三方網站嵌入，造成資料洩漏或在已驗證的工作階段中被濫用。",
            )
        )
    else:
        value = corp_values[0].strip().lower()
        if value in ("same-origin", "same-site"):
            findings.append(
                _finding("corp", "pass", f"已設定 CORP: {value}。", value=value)
            )
        elif value == "cross-origin":
            findings.append(
                _finding(
                    "corp",
                    "warn",
                    "CORP 設為 cross-origin，允許任何網站嵌入此資源。",
                    value=value,
                    recommendation=corp_recommendation,
                )
            )
        else:
            findings.append(
                _finding(
                    "corp",
                    "warn",
                    f"CORP 值無法辨識：{value}。",
                    value=value,
                    recommendation=corp_recommendation,
                )
            )

    # 10. Permissions-Policy
    permissions_values = hmap.get("permissions-policy", [])
    if not permissions_values:
        findings.append(
            _finding(
                "permissions",
                "fail",
                "缺少 Permissions-Policy，瀏覽器功能（如攝影機、麥克風、地理位置）未受限制。",
                recommendation="Permissions-Policy: camera=(), microphone=(), geolocation=()",
            )
        )
    else:
        findings.append(
            _finding(
                "permissions",
                "pass",
                "已設定 Permissions-Policy。",
                value=" | ".join(permissions_values),
            )
        )

    # 11. CORS（僅對最終頁面做額外探測）
    if not is_final:
        findings.append(
            _finding("cors", "na", "CORS 僅檢測最終頁面。")
        )
    elif not cors_probe or cors_probe.get("status") is None:
        note = (cors_probe or {}).get("error") or "無法完成 CORS 探測。"
        findings.append(_finding("cors", "na", f"未取得 CORS 探測結果：{note}"))
    else:
        ch = _header_map(cors_probe.get("headers", []))
        acao = _first(ch, "access-control-allow-origin")
        acac = _first(ch, "access-control-allow-credentials")
        credentials = (acac or "").strip().lower() == "true"
        if not acao:
            findings.append(
                _finding("cors", "na", "回應未包含 Access-Control-Allow-Origin，未開放跨來源讀取。")
            )
        elif acao.strip() == "*":
            if credentials:
                findings.append(
                    _finding(
                        "cors",
                        "fail",
                        "Access-Control-Allow-Origin: * 搭配 Allow-Credentials: true，任何網站都能帶著使用者憑證讀取回應。",
                        value=f"ACAO: {acao}; ACAC: {acac}",
                        recommendation="不要同時使用 * 與 credentials；改為明確列出允許的來源。",
                    )
                )
            else:
                findings.append(
                    _finding(
                        "cors",
                        "pass",
                        "允許任何來源讀取（ACAO: *），若為公開資源可接受；請勿搭配 credentials。",
                        value=f"ACAO: {acao}",
                    )
                )
        elif acao.strip() == CORS_PROBE_ORIGIN:
            if credentials:
                findings.append(
                    _finding(
                        "cors",
                        "fail",
                        "伺服器反射任意 Origin 並允許 credentials，任何網站都能讀取使用者資料。",
                        value=f"ACAO: {acao}; ACAC: {acac}",
                        recommendation="只允許明確白名單來源，切勿直接反射請求的 Origin。",
                    )
                )
            else:
                findings.append(
                    _finding(
                        "cors",
                        "warn",
                        "伺服器反射任意 Origin（未允許 credentials），仍可能讓第三方讀取非公開資料。",
                        value=f"ACAO: {acao}",
                        recommendation="只允許明確白名單來源，切勿直接反射請求的 Origin。",
                    )
                )
        else:
            findings.append(
                _finding(
                    "cors",
                    "pass",
                    f"僅允許指定來源：{acao}。",
                    value=f"ACAO: {acao}; ACAC: {acac or '未設定'}",
                )
            )

    # 12. Cookie 安全屬性
    cookies = hop.get("cookies", [])
    if not cookies:
        findings.append(_finding("cookies", "na", "此節點未設定 Cookie。"))
    else:
        issues: list[str] = []
        worst: str | None = None
        for cookie in cookies:
            name = cookie["name"] or "(未命名)"
            host = (hop.get("host") or "").lower().lstrip(".")
            cookie_domain = (cookie.get("domain") or "").lower().lstrip(".")
            if scheme == "https" and not cookie["secure"]:
                issues.append(f"{name}：缺少 Secure")
                worst = _severity_max(worst, "medium")
            if not cookie["httponly"]:
                issues.append(f"{name}：缺少 HttpOnly")
                worst = _severity_max(worst, "medium")
            samesite = (cookie["samesite"] or "").strip().lower()
            if not samesite:
                issues.append(f"{name}：未設定 SameSite")
                worst = _severity_max(worst, "low")
            elif samesite == "none" and not cookie["secure"]:
                issues.append(f"{name}：SameSite=None 但缺少 Secure")
                worst = _severity_max(worst, "medium")
            elif samesite not in ("lax", "strict", "none"):
                issues.append(f"{name}：SameSite 值無法辨識（{cookie['samesite']}）")
                worst = _severity_max(worst, "low")
            if cookie_domain and host and not (
                host == cookie_domain or host.endswith("." + cookie_domain)
            ):
                issues.append(f"{name}：Domain 不涵蓋目前主機，瀏覽器可能拒收")
                worst = _severity_max(worst, "low")
            elif cookie_domain and host and host != cookie_domain:
                issues.append(f"{name}：Domain 擴大至父網域 {cookie_domain}")
                worst = _severity_max(worst, "low")
            if name.startswith("__Host-") and (
                not cookie["secure"] or cookie_domain or cookie.get("path") != "/"
            ):
                issues.append(f"{name}：__Host- 前綴需 Secure、Path=/ 且不可設定 Domain")
                worst = _severity_max(worst, "medium")
        if issues:
            status = "fail" if worst in ("high", "medium") else "warn"
            findings.append(
                _finding(
                    "cookies",
                    status,
                    f"共 {len(cookies)} 個 Cookie，發現安全屬性問題：" + "；".join(issues) + "。",
                    detail="Cookie 值未顯示；可展開原始回應標頭查看 Set-Cookie。",
                    recommendation="Set-Cookie: <name>=<value>; Secure; HttpOnly; SameSite=Lax",
                    severity=worst or "medium",
                )
            )
        else:
            findings.append(
                _finding(
                    "cookies",
                    "pass",
                    f"共 {len(cookies)} 個 Cookie，均具備 Secure、HttpOnly 與 SameSite。",
                    detail="Cookie 值未顯示；可展開原始回應標頭查看 Set-Cookie。",
                )
            )

    # 13. 伺服器資訊揭露
    disclosure: list[str] = []
    for name in (
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
        "x-generator",
    ):
        for value in hmap.get(name, []):
            disclosure.append(f"{name}: {value}")
    if disclosure:
        findings.append(
            _finding(
                "server",
                "warn",
                "回應揭露伺服器資訊：" + "；".join(disclosure) + "。",
                value="；".join(disclosure),
                recommendation="移除或簡化 Server、X-Powered-By 等版本資訊標頭。",
            )
        )
    else:
        findings.append(
            _finding("server", "pass", "未發現明顯的伺服器版本資訊。")
        )

    # 14. 重複的安全標頭（多層設定互相覆寫時常發生）
    security_names = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "cross-origin-embedder-policy",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "access-control-allow-origin",
        "access-control-allow-credentials",
    ]
    duplicated: list[str] = []
    for name in security_names:
        values = hmap.get(name, [])
        if len(values) > 1:
            distinct = list(dict.fromkeys(value.strip() for value in values))
            if len(distinct) == 1:
                duplicated.append(f"{name} 出現 {len(values)} 次（值相同）")
            else:
                duplicated.append(
                    f"{name} 出現 {len(values)} 次且值不同：" + " | ".join(distinct)
                )
    if duplicated:
        findings.append(
            _finding(
                "duplicates",
                "warn",
                "同一回應出現重複的安全標頭：" + "；".join(duplicated) + "。",
                value="；".join(duplicated),
                recommendation=(
                    "只在一個層級設定這些標頭（IIS「HTTP 回應標頭」、web.config 的 "
                    "customHeaders / outboundRules、應用程式中間件三者擇一），"
                    "避免重複值讓瀏覽器只採用其中一個。"
                ),
                detail="瀏覽器遇到重複標頭時通常只取第一個值，第二個設定會被忽略。",
            )
        )
    else:
        findings.append(
            _finding("duplicates", "pass", "未發現重複的安全標頭。")
        )

    # 15. TLS 協定與憑證（本機版可取得；雲端 Worker 由前端標記為不適用）
    tls = hop.get("tls_info")
    if scheme != "https":
        findings.append(_finding("tls", "na", "此節點不是 HTTPS。"))
    elif not tls:
        findings.append(_finding("tls", "na", "未取得 TLS 協定探測資料。"))
    elif tls.get("status") == "pass":
        findings.append(
            _finding(
                "tls",
                "pass",
                "TLS 協定與憑證檢查通過：" + tls.get("message", ""),
                value=" · ".join(filter(None, [tls.get("version"), tls.get("cipher")])),
            )
        )
    elif tls.get("status") == "fail":
        findings.append(
            _finding(
                "tls",
                "fail",
                tls.get("message", "TLS 協定或憑證檢查未通過。"),
                value=tls.get("version"),
                recommendation="使用 TLS 1.2 或 TLS 1.3，並安裝有效且完整的憑證鏈。",
            )
        )
    elif tls.get("status") == "warn":
        findings.append(
            _finding(
                "tls", "warn", tls.get("message", "TLS 憑證驗證未執行。"),
                value=" · ".join(filter(None, [tls.get("version"), tls.get("cipher")])),
                detail="因已啟用忽略 TLS 憑證錯誤，無法在此結果中確認憑證有效性。",
            )
        )
    else:
        findings.append(_finding("tls", "na", tls.get("message", "無法取得 TLS 資訊。")))

    # 16. 敏感頁面快取（依 URL／Cookie 名稱啟發式判斷，只提供警告）
    cache_values = hmap.get("cache-control", [])
    cache_control = ", ".join(cache_values).lower()
    cache_directives = {
        part.strip().split("=", 1)[0].strip()
        for value in cache_values
        for part in value.split(",")
    }
    sensitive_path = bool(
        re.search(r"/(login|signin|account|profile|user|admin|checkout|payment)(?:/|$)",
                  urllib.parse.urlsplit(hop["url"]).path, re.IGNORECASE)
    )
    sensitive_cookie = any(
        re.search(
            r"session|auth|token|(?:^|[_-])sid(?:$|[_-])",
            cookie.get("name", ""),
            re.IGNORECASE,
        )
        for cookie in cookies
    )
    if sensitive_path or sensitive_cookie:
        if "no-store" in cache_directives:
            findings.append(
                _finding("cache", "pass", "疑似敏感頁面已設定 Cache-Control: no-store。",
                         value=", ".join(cache_values))
            )
        else:
            findings.append(
                _finding(
                    "cache", "warn",
                    "此頁面依 URL 或 Cookie 名稱被判定為可能含敏感資料，但未見 Cache-Control: no-store；請依實際內容確認。",
                    value=", ".join(cache_values) if cache_values else None,
                    detail="此為啟發式提示，無法僅由 URL／標頭確定頁面是否包含個人或登入資料。",
                    recommendation="對登入後或個人資料回應設定 Cache-Control: no-store。",
                )
            )
    else:
        findings.append(
            _finding(
                "cache", "na",
                "未依 URL 或 Cookie 名稱辨識出明確的敏感頁面；請勿將此結果視為內容安全判定。",
                value=", ".join(cache_values) if cache_values else None,
            )
        )

    # 17. HTTPS 混合內容（只檢查已取得的最終 HTML）
    mixed = hop.get("mixed_content") if is_final else None
    if mixed:
        findings.append(
            _finding(
                "mixed-content",
                mixed.get("status", "na"),
                mixed.get("message", "混合內容檢查未完成。"),
                value=", ".join(mixed.get("value", [])) if mixed.get("value") else None,
                detail=mixed.get("detail"),
                recommendation=mixed.get("recommendation"),
            )
        )
    elif scheme != "https":
        findings.append(_finding("mixed-content", "na", "此節點不是 HTTPS。"))
    elif not is_final:
        findings.append(_finding("mixed-content", "na", "僅檢查最終頁面的 HTML。"))
    else:
        findings.append(_finding("mixed-content", "na", "未取得 HTML 檢查結果。"))

    return findings


def _friendly_exception(exc: BaseException) -> str:
    text = str(exc) or exc.__class__.__name__
    return text


_HANDSHAKE_HINTS = (
    "unexpected_eof_while_reading",
    "wrong_version_number",
    "record layer failure",
    "sslv3 alert",
    "unknown protocol",
    "not an http request",
)


def _scheme_hint(text: str) -> str:
    lowered = (text or "").lower()
    if any(key in lowered for key in _HANDSHAKE_HINTS):
        return " 該埠可能只提供 HTTP，請改用 http:// 重新掃描。"
    return ""


def _friendly_network_error(reason: Any, url: str) -> str:
    text = str(reason)
    lowered = text.lower()
    if (
        isinstance(reason, ssl.SSLCertVerificationError)
        or "certificate_verify_failed" in lowered
        or "certificate verify failed" in lowered
    ):
        return (
            "TLS 憑證驗證失敗。若目標使用自簽憑證或憑證鏈不完整，"
            "可勾選「忽略 TLS 憑證錯誤」後重試。"
            f"（{text}）"
        )
    if (
        isinstance(reason, socket.gaierror)
        or "getaddrinfo failed" in lowered
        or "name or service not known" in lowered
        or "nodename nor servname" in lowered
    ):
        return f"DNS 解析失敗，找不到主機：{url}"
    if isinstance(reason, ConnectionRefusedError) or "refused" in lowered:
        return f"連線被拒絕：{url}"
    if (
        isinstance(reason, (TimeoutError, socket.timeout))
        or "timed out" in lowered
        or "timeout" in lowered
    ):
        return f"連線逾時：{url}"
    return f"無法連線至 {url}：{text}{_scheme_hint(text)}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """不要自動跟隨重新導向，才能保留每一跳的標頭。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _build_opener(
    insecure: bool, jar: http.cookiejar.CookieJar
) -> urllib.request.OpenerDirector:
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    handlers: list[Any] = [
        urllib.request.HTTPCookieProcessor(jar),
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=context),
    ]
    return urllib.request.build_opener(*handlers)


def _request_headers(user_agent: str, origin: str | None = None) -> dict[str, str]:
    headers = {
        "User-Agent": user_agent,
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,*/*;q=0.8"
        ),
        "Accept-Language": "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        "Accept-Encoding": "identity",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    }
    if origin:
        headers["Origin"] = origin
    return headers


def _fetch_once(
    opener: urllib.request.OpenerDirector,
    url: str,
    timeout: float,
    user_agent: str,
    origin: str | None = None,
) -> dict[str, Any]:
    request = urllib.request.Request(
        url, method="GET", headers=_request_headers(user_agent, origin)
    )
    started = time.perf_counter()
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - started) * 1000
        headers = list(exc.headers.items()) if exc.headers else []
        reason = str(exc.reason or "")
        try:
            exc.close()
        except Exception:
            pass
        return {
            "status": exc.code,
            "reason": reason,
            "headers": headers,
            "elapsed_ms": round(elapsed_ms, 1),
        }
    except urllib.error.URLError as exc:
        raise ScanError(_friendly_network_error(exc.reason, url)) from exc
    except (TimeoutError, socket.timeout) as exc:
        raise ScanError(f"連線逾時（{timeout} 秒）：{url}") from exc
    except Exception as exc:
        detail = _friendly_exception(exc)
        raise ScanError(
            f"無法取得回應（{url}）：{detail}{_scheme_hint(detail)}"
        ) from exc

    elapsed_ms = (time.perf_counter() - started) * 1000
    status = response.status
    reason = str(response.reason or "")
    headers = list(response.headers.items())
    try:
        response.close()
    except Exception:
        pass
    return {
        "status": status,
        "reason": reason,
        "headers": headers,
        "elapsed_ms": round(elapsed_ms, 1),
    }


def normalize_url(raw: str) -> str:
    # 貼上的網址常混入換行或空白，先整串移除（路徑若真的要有空白應寫成 %20）
    value = re.sub(r"\s+", "", (raw or ""))
    if not value:
        raise ScanError("請輸入要檢測的網址。")
    if len(value) > 2048:
        raise ScanError("網址過長（上限 2048 字元）。")
    if "://" not in value:
        value = "https://" + value
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError as exc:
        raise ScanError(f"網址格式不正確：{exc}") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise ScanError("只支援 http:// 或 https:// 網址。")
    if not parts.hostname:
        raise ScanError("網址缺少主機名稱。")
    if parts.username or parts.password:
        raise ScanError("網址不可包含帳號或密碼。")
    try:
        port = parts.port
    except ValueError as exc:
        raise ScanError("網址的連接埠不正確。") from exc
    try:
        host = parts.hostname.encode("idna").decode("ascii")
    except UnicodeError:
        host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host
    if port:
        netloc += f":{port}"
    path = urllib.parse.quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = urllib.parse.quote(parts.query, safe="=&?/:;+,%!$'()*-._~@")
    return urllib.parse.urlunsplit(
        (parts.scheme.lower(), netloc, path, query, "")
    )


ENGINES = ("auto", "python", "curl")
CURL_TIMEOUT_MARGIN = 5


def curl_path() -> str | None:
    return shutil.which("curl.exe") or shutil.which("curl")


def _is_cert_error(message: str) -> bool:
    text = (message or "").lower()
    return (
        "certificate_verify_failed" in text
        or "certificate verify failed" in text
        or "unable to get local issuer" in text
        or "憑證驗證失敗" in (message or "")
    )


def _curl_error_text(code: int, stderr: str, url: str) -> str:
    lines = [line for line in (stderr or "").splitlines() if line.strip()]
    detail = lines[-1].strip() if lines else ""
    if code == 60:
        return (
            "TLS 憑證無法通過系統驗證（可能是憑證過期、網域名稱不符或憑證鏈不完整）。"
            f"可勾選「忽略 TLS 憑證錯誤」後重試。（{detail}）"
        )
    if code == 6:
        return f"DNS 解析失敗，找不到主機：{url}"
    if code == 5:
        return f"系統 Proxy 無法解析，請檢查代理設定。（{detail}）"
    if code == 7:
        return f"無法連線至 {url}（連線被拒絕或端口未開啟）"
    if code == 28:
        return f"連線逾時：{url}"
    if code == 35:
        return f"TLS 交握失敗：{url}（{detail}）"
    if code == 3:
        return f"網址格式不正確：{url}"
    return f"取得回應失敗（curl exit {code}）：{detail or url}"


def _parse_curl_headers(raw: str) -> tuple[int, str, list[list[str]]]:
    """解析 curl -D - 的輸出，取最後一個真正的 HTTP 回應區塊。"""
    status, reason, lines = 0, "", []
    for block in re.split(r"\r?\n\r?\n", raw):
        block_lines = [line for line in block.splitlines() if line.strip()]
        if not block_lines:
            continue
        match = re.match(
            r"^HTTP/\d(?:\.\d)?\s+(\d{3})\s*(.*)$", block_lines[0].strip(), re.IGNORECASE
        )
        if not match:
            continue
        code = int(match.group(1))
        text = match.group(2).strip()
        if code == 200 and "connection established" in text.lower():
            continue  # 透過 Proxy 的 CONNECT 回應，不是目標網站的回應
        status, reason, lines = code, text, block_lines[1:]

    headers: list[list[str]] = []
    for line in lines:
        if ":" in line and not line[:1].isspace():
            name, _, value = line.partition(":")
            headers.append([name.strip(), value.strip()])
        elif headers and line.strip():
            headers[-1][1] += " " + line.strip()
    return status, reason, headers


def _fetch_with_curl(
    curl: str,
    jar_path: str,
    url: str,
    timeout: float,
    user_agent: str,
    insecure: bool,
    origin: str | None = None,
) -> dict[str, Any]:
    command = [
        curl,
        "-sS",
        "--proto",
        "=http,https",
        "--max-time",
        str(max(1, int(round(timeout)))),
        "-A",
        user_agent,
        "-H",
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "-H",
        "Accept-Language: zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
        "-H",
        "Cache-Control: no-cache",
        "-b",
        jar_path,
        "-c",
        jar_path,
        "-o",
        os.devnull,
        "-D",
        "-",
    ]
    if insecure:
        command.append("-k")
    if origin:
        command.append("-H")
        command.append(f"Origin: {origin}")
    command.append(url)

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout + CURL_TIMEOUT_MARGIN,
            creationflags=creationflags,
        )
    except subprocess.TimeoutExpired:
        raise ScanError(f"連線逾時（{timeout} 秒）：{url}")
    except OSError as exc:
        raise ScanError(f"無法執行 curl：{exc}")

    elapsed_ms = (time.perf_counter() - started) * 1000
    if proc.returncode != 0:
        raise ScanError(
            _curl_error_text(
                proc.returncode, proc.stderr.decode("utf-8", "replace"), url
            )
        )
    status, reason, headers = _parse_curl_headers(
        proc.stdout.decode("utf-8", "replace")
    )
    if not status:
        raise ScanError(f"無法解析伺服器回應（{url}）")
    return {
        "status": status,
        "reason": reason,
        "headers": headers,
        "elapsed_ms": round(elapsed_ms, 1),
    }


class _PythonClient:
    """用 Python 標準函式庫連線（自備憑證庫 / Windows trust store）。"""

    name = "python"

    def __init__(self, insecure: bool, user_agent: str) -> None:
        self.user_agent = user_agent
        self.jar = http.cookiejar.CookieJar()
        self.opener = _build_opener(insecure, self.jar)

    def fetch(
        self, url: str, timeout: float, origin: str | None = None
    ) -> dict[str, Any]:
        return _fetch_once(self.opener, url, timeout, self.user_agent, origin)

    def close(self) -> None:
        return None


class _CurlClient:
    """用系統 curl（Windows 上走 Schannel，會自動補齊憑證鏈與套用企業 CA）。"""

    name = "curl"

    def __init__(self, insecure: bool, user_agent: str) -> None:
        self.curl = curl_path()
        if not self.curl:
            raise ScanError("找不到 curl，無法使用 curl 引擎。")
        self.insecure = insecure
        self.user_agent = user_agent
        handle, self.jar_path = tempfile.mkstemp(
            prefix="header-scan-cookies-", suffix=".txt"
        )
        os.close(handle)

    def fetch(
        self, url: str, timeout: float, origin: str | None = None
    ) -> dict[str, Any]:
        return _fetch_with_curl(
            self.curl,
            self.jar_path,
            url,
            timeout,
            self.user_agent,
            self.insecure,
            origin,
        )

    def close(self) -> None:
        try:
            os.remove(self.jar_path)
        except OSError:
            pass


def _collect_chain(
    client: Any, target: str, timeout: float, max_redirects: int
) -> tuple[list[dict[str, Any]], list[str]]:
    hops: list[dict[str, Any]] = []
    warnings: list[str] = []
    visited: set[str] = set()
    current = target

    for index in range(max_redirects + 1):
        if current in visited:
            warnings.append(f"偵測到重新導向循環：{current}")
            break
        visited.add(current)
        try:
            fetched = client.fetch(current, timeout)
        except ScanError as exc:
            if not hops:
                raise
            hops[-1]["note"] = f"無法取得下一個節點：{exc}"
            warnings.append(hops[-1]["note"])
            break

        location = _first(_header_map(fetched["headers"]), "location")
        hop: dict[str, Any] = {
            "index": len(hops),
            "url": current,
            "status": fetched["status"],
            "reason": fetched["reason"],
            "elapsed_ms": fetched["elapsed_ms"],
            "headers": fetched["headers"],
            "location": urllib.parse.urljoin(current, location) if location else None,
            "note": None,
        }
        hops.append(hop)

        if fetched["status"] not in REDIRECT_CODES:
            break
        if not hop["location"]:
            hop["note"] = "重新導向回應缺少 Location 標頭，無法繼續。"
            warnings.append(hop["note"])
            break
        next_url = hop["location"]
        next_scheme = urllib.parse.urlsplit(next_url).scheme.lower()
        if next_scheme not in ("http", "https"):
            hop["note"] = f"重新導向目標不是 HTTP(S)：{next_url}"
            warnings.append(hop["note"])
            break
        if next_url in visited:
            hop["note"] = f"重新導向循環：{next_url}"
            warnings.append(hop["note"])
            break
        if index == max_redirects:
            hop["note"] = f"已達最大導頁次數（{max_redirects}），停止追蹤。"
            warnings.append(hop["note"])
            break
        current = next_url

    return hops, warnings


def _cors_probe(
    client: Any, url: str, timeout: float
) -> dict[str, Any]:
    try:
        fetched = client.fetch(url, timeout, origin=CORS_PROBE_ORIGIN)
        return {
            "status": fetched["status"],
            "headers": fetched["headers"],
            "error": None,
        }
    except ScanError as exc:
        return {"status": None, "headers": [], "error": str(exc)}


def _build_checks(hops: list[dict[str, Any]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for check_id in CHECK_ORDER:
        meta = CHECK_META[check_id]
        cells: list[dict[str, Any]] = []
        severities: list[str] = []
        for hop in hops:
            finding = next(
                (f for f in hop["findings"] if f["id"] == check_id), None
            )
            if finding is None:
                cells.append(
                    {
                        "status": "na",
                        "message": "",
                        "severity": meta["severity"],
                        "value": None,
                    }
                )
            else:
                cells.append(
                    {
                        "status": finding["status"],
                        "message": finding["message"],
                        "severity": finding["severity"],
                        "value": finding.get("value"),
                    }
                )
                if finding["status"] in ("fail", "warn"):
                    severities.append(finding["severity"])
        overall = next(
            (
                status
                for status in ("fail", "warn", "pass")
                if any(cell["status"] == status for cell in cells)
            ),
            "na",
        )
        severity = (
            min(severities, key=lambda s: SEVERITY_RANK[s])
            if severities
            else meta["severity"]
        )
        checks.append(
            {
                "id": check_id,
                "name": meta["name"],
                "severity": severity,
                "base_severity": meta["severity"],
                "appscan": meta.get("appscan", False),
                "overall": overall,
                "cells": cells,
            }
        )
    return checks


def _build_pdf_tracking(hops: list[dict[str, Any]]) -> dict[str, Any]:
    """比對 AppScan 報告項目在每個節點是否已修復。"""
    items: list[dict[str, Any]] = []
    summary = {"fixed": 0, "partial": 0, "unfixed": 0, "unknown": 0}

    for issue in PDF_REPORT["issues"]:
        nodes: list[dict[str, Any]] = []
        for hop in hops:
            finding = next(
                (f for f in hop["findings"] if f["id"] == issue["check"]), None
            )
            status = finding["status"] if finding else "na"
            nodes.append(
                {
                    "index": hop["index"],
                    "url": hop["url"],
                    "status_code": hop["status"],
                    "status": status,
                    "fixed": status == "pass",
                    "value": (finding or {}).get("value"),
                    "message": (finding or {}).get("message", ""),
                }
            )
        evaluated = [n for n in nodes if n["status"] in ("pass", "fail", "warn")]
        unresolved = [n for n in evaluated if not n["fixed"]]
        resolved = [n for n in evaluated if n["fixed"]]

        if not evaluated:
            verdict, label = "unknown", "無法判定"
            summary["unknown"] += 1
        elif not unresolved:
            verdict, label = "fixed", "修復完成"
            summary["fixed"] += 1
        elif not resolved:
            verdict, label = "unfixed", "尚未修復"
            summary["unfixed"] += 1
        else:
            verdict, label = "partial", "部分節點未修復"
            summary["partial"] += 1

        items.append(
            {
                "check": issue["check"],
                "title": issue["title"],
                "severity": issue["severity"],
                "fix": issue["fix"],
                "report_url": issue["report_url"],
                "verdict": verdict,
                "verdict_label": label,
                "nodes": nodes,
                "unresolved_indexes": [n["index"] for n in unresolved],
            }
        )

    return {
        "source": PDF_REPORT["source"],
        "items": items,
        "summary": summary,
    }


def scan(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    insecure: bool = False,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    user_agent: str | None = None,
    engine: str = "auto",
) -> dict[str, Any]:
    """掃描指定網址，回傳包含每個導頁節點與檢查結果的字典。"""
    if timeout <= 0 or timeout > 60:
        raise ScanError("逾時秒數必須介於 1 到 60 秒。")
    if max_redirects < 1 or max_redirects > 20:
        raise ScanError("最大導頁次數必須介於 1 到 20。")
    if engine not in ENGINES:
        engine = "auto"
    target = normalize_url(url)
    ua = user_agent or USER_AGENT
    started_at = datetime.now(timezone.utc)
    started = time.perf_counter()

    if engine == "python":
        candidates = ["python"]
    elif engine == "curl":
        candidates = ["curl"]
    else:
        candidates = ["python", "curl"]
    available = [
        name for name in candidates if name != "curl" or curl_path()
    ] or ["python"]

    hops: list[dict[str, Any]] = []
    warnings: list[str] = []
    attempts: list[dict[str, Any]] = []
    used_engine = available[0]
    client: Any = None

    try:
        for name in available:
            try:
                client = (
                    _PythonClient(insecure, ua)
                    if name == "python"
                    else _CurlClient(insecure, ua)
                )
            except ScanError as exc:
                attempts.append({"engine": name, "error": str(exc)})
                continue

            try:
                hops, warnings = _collect_chain(client, target, timeout, max_redirects)
            except ScanError as exc:
                attempts.append({"engine": name, "error": str(exc)})
                client.close()
                client = None
                # Python 自備憑證庫常因為「伺服器沒送中間憑證」而失敗，
                # 此時改用系統 trust store（curl / Schannel）重掃一次。
                if (
                    name == "python"
                    and _is_cert_error(str(exc))
                    and "curl" in available
                ):
                    continue
                raise
            used_engine = name
            break

        if not hops:
            detail = attempts[-1]["error"] if attempts else "未取得任何回應。"
            raise ScanError(detail)

        if used_engine == "curl" and attempts:
            warnings.insert(
                0,
                "Python 內建憑證庫無法驗證此站（通常是伺服器沒有送出中間憑證），"
                "已改用系統 trust store（curl / Schannel）完成掃描。",
            )

        cors_probe: dict[str, Any] | None = None
        if hops[-1]["status"] >= 200:
            cors_probe = _cors_probe(client, hops[-1]["url"], timeout)
    finally:
        if client is not None:
            client.close()

    for i, hop in enumerate(hops):
        hmap = _header_map(hop["headers"])
        hop["scheme"] = urllib.parse.urlsplit(hop["url"]).scheme.lower()
        hop["host"] = urllib.parse.urlsplit(hop["url"]).hostname or ""
        hop["headers_count"] = len(hop["headers"])
        if hop["scheme"] == "https":
            hop["tls_info"] = _inspect_tls(
                hop["url"], timeout, insecure,
                system_verified=(used_engine == "curl" and not insecure),
            )
        hop["cookies"] = [
            cookie
            for cookie in (
                _parse_set_cookie(value)
                for value in hmap.get("set-cookie", [])
            )
            if cookie
        ]
        if i == len(hops) - 1 and hop["status"] < 400:
            hop["mixed_content"] = _inspect_mixed_content(
                hop["url"], timeout, insecure, ua
            )
        hop["findings"] = _analyze_hop(
            hop,
            is_final=(i == len(hops) - 1),
            cors_probe=cors_probe if i == len(hops) - 1 else None,
        )

    checks = _build_checks(hops)
    pdf_tracking = _build_pdf_tracking(hops)
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for hop in hops:
        for finding in hop["findings"]:
            if finding["status"] in ("fail", "warn"):
                counts[finding["severity"]] += 1

    fails = [
        finding
        for hop in hops
        for finding in hop["findings"]
        if finding["status"] == "fail"
    ]
    warns = [
        finding
        for hop in hops
        for finding in hop["findings"]
        if finding["status"] == "warn"
    ]
    if any(f["severity"] == "high" for f in fails):
        risk = {"level": "high", "label": "高風險"}
    elif any(f["severity"] == "medium" for f in fails):
        risk = {"level": "medium", "label": "中風險"}
    elif any(f["severity"] == "low" for f in fails):
        risk = {"level": "low", "label": "低風險"}
    elif fails or any(f["severity"] in ("high", "medium") for f in warns):
        risk = {"level": "info", "label": "待改善"}
    elif warns:
        risk = {"level": "info", "label": "待改善"}
    else:
        risk = {"level": "good", "label": "良好"}

    total_ms = round((time.perf_counter() - started) * 1000, 1)
    final_url = hops[-1]["url"]

    return {
        "app": {"name": APP_NAME, "version": APP_VERSION},
        "engine": {
            "name": used_engine,
            "label": "系統 trust store（curl）" if used_engine == "curl" else "Python urllib",
            "attempts": attempts,
        },
        "input_url": url.strip(),
        "target_url": target,
        "final_url": final_url,
        "started_at": started_at.isoformat(),
        "duration_ms": total_ms,
        "hops": hops,
        "checks": checks,
        "pdf": pdf_tracking,
        "counts": counts,
        "risk": risk,
        "warnings": warnings,
        "cors_probe": {
            "origin": CORS_PROBE_ORIGIN,
            "status": (cors_probe or {}).get("status"),
            "error": (cors_probe or {}).get("error"),
        },
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _display_width(text: str) -> int:
    width = 0
    for char in text:
        width += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
    return width


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _display_width(text))


def format_text_report(result: dict[str, Any], include_headers: bool = False) -> str:
    lines: list[str] = []
    lines.append(f"{APP_NAME}  v{APP_VERSION}")
    lines.append("=" * 64)
    lines.append(f"目標：{result['target_url']}")
    lines.append(f"最終：{result['final_url']}")
    lines.append(f"時間：{result['started_at']}")
    engine_info = result.get("engine") or {}
    lines.append(f"引擎：{engine_info.get('label', 'Python urllib')}")
    lines.append(
        f"導頁：{max(0, len(result['hops']) - 1)} 次（{len(result['hops'])} 個節點）"
    )
    lines.append(f"風險：{result['risk']['label']}")
    counts = result["counts"]
    lines.append(
        f"問題：高 {counts['high']} / 中 {counts['medium']} / "
        f"低 {counts['low']} / 參考 {counts['info']}"
    )
    lines.append("")

    lines.append("導頁鏈")
    lines.append("-" * 64)
    for hop in result["hops"]:
        lines.append(f"  {hop['index'] + 1}. {hop['status']} {hop['reason']}  {hop['url']}")
        if hop.get("location"):
            lines.append(f"     → {hop['location']}")
        if hop.get("note"):
            lines.append(f"     注意：{hop['note']}")
    lines.append("")

    pdf = result.get("pdf") or {}
    pdf_items = pdf.get("items") or []
    if pdf_items:
        lines.append("AppScan 報告弱點修復追蹤")
        lines.append("-" * 64)
        for item in pdf_items:
            mark = {
                "fixed": "✓",
                "partial": "!",
                "unfixed": "✗",
                "unknown": "?",
            }.get(item["verdict"], "?")
            severity = SEVERITY_LABELS.get(item["severity"], item["severity"])
            lines.append(
                f"  {mark} [{severity}] {item['title']} → {item['verdict_label']}"
            )
            for node in item["nodes"]:
                symbol = STATUS_SYMBOLS.get(node["status"], "?")
                value = node["value"] if node["value"] else "未設定"
                lines.append(
                    f"      節點 {node['index'] + 1}（{node['status_code']}）{symbol} {value}"
                )
            if item["unresolved_indexes"]:
                targets = "、".join(
                    f"節點 {i + 1}" for i in item["unresolved_indexes"]
                )
                lines.append(f"      待修正：{targets}")
            lines.append(f"      報告建議：{item['fix']}")
        lines.append("")

    lines.append("檢查結果（✓ 通過 / ✗ 未通過 / ! 警告 / – 不適用）")
    lines.append("-" * 64)
    name_width = 42
    header = _pad("檢查項目", name_width) + "  " + "  ".join(
        f"節點{h['index'] + 1}" for h in result["hops"]
    )
    lines.append(header)
    for check in result["checks"]:
        severity = SEVERITY_LABELS[check["severity"]]
        name = f"[{severity}] {check['name']}"
        cells = "  ".join(
            f"  {STATUS_SYMBOLS[cell['status']]}   " for cell in check["cells"]
        )
        lines.append(_pad(name, name_width) + "  " + cells)
    lines.append("")

    for hop in result["hops"]:
        lines.append(f"節點 {hop['index'] + 1}：{hop['url']}")
        lines.append(f"  狀態：{hop['status']} {hop['reason']}")
        issues = [
            f
            for f in hop["findings"]
            if f["status"] in ("fail", "warn")
        ]
        if not issues:
            lines.append("  未發現需修正的標頭問題。")
        for finding in issues:
            severity = SEVERITY_LABELS[finding["severity"]]
            symbol = STATUS_SYMBOLS[finding["status"]]
            lines.append(f"  {symbol} [{severity}] {finding['message']}")
            if finding.get("value"):
                lines.append(f"      目前值：{finding['value']}")
            if finding.get("recommendation"):
                lines.append(f"      建議：{finding['recommendation']}")
        if include_headers:
            lines.append("  回應標頭：")
            for name, value in hop["headers"]:
                lines.append(f"    {name}: {value}")
        lines.append("")

    if result["warnings"]:
        lines.append("注意事項")
        lines.append("-" * 64)
        for warning in result["warnings"]:
            lines.append(f"  - {warning}")
        lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(
        description="檢查網址的 HTTP 安全標頭，並保留導頁鏈上每個節點的標頭。"
    )
    parser.add_argument("url", help="要掃描的網址（可省略 https://）")
    parser.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT, help="連線逾時秒數（預設 10）"
    )
    parser.add_argument(
        "--insecure", action="store_true", help="忽略 TLS 憑證驗證錯誤"
    )
    parser.add_argument(
        "--max-redirects",
        type=int,
        default=DEFAULT_MAX_REDIRECTS,
        help="最大導頁次數（預設 10）",
    )
    parser.add_argument("--json", action="store_true", help="以 JSON 輸出完整結果")
    parser.add_argument(
        "--engine",
        choices=ENGINES,
        default="auto",
        help="連線引擎：auto=Python 失敗時改用系統 curl（預設）、python、curl",
    )
    parser.add_argument(
        "--headers", action="store_true", help="文字報告中一併列出原始回應標頭"
    )
    args = parser.parse_args(argv)

    try:
        result = scan(
            args.url,
            timeout=args.timeout,
            insecure=args.insecure,
            max_redirects=args.max_redirects,
            engine=args.engine,
        )
    except ScanError as exc:
        print(f"掃描失敗：{exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(format_text_report(result, include_headers=args.headers))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
