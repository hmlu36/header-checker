#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""HTTP 安全標頭檢測工具的本機網頁伺服器。"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import webbrowser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from scanner import APP_NAME, APP_VERSION, ENGINES, ScanError, scan

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(BASE_DIR, "web")
MAX_BODY = 64 * 1024


class Handler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".svg": "image/svg+xml",
        ".ico": "image/x-icon",
    }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=WEB_DIR, **kwargs)

    def end_headers(self) -> None:
        path = getattr(self, "path", "") or ""
        if path.startswith("/api/"):
            self.send_header("Cache-Control", "no-store")
        else:
            self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("[server] %s\n" % (fmt % args))
        sys.stderr.flush()

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "app": APP_NAME,
                    "version": APP_VERSION,
                },
            )
            return
        if self.path.startswith("/api/"):
            self._send_json(404, {"error": "找不到 API 路徑。"})
            return
        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/scan":
            self._send_json(404, {"error": "找不到 API 路徑。"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            self._send_json(400, {"error": "請求內容為空。"})
            return
        if length > MAX_BODY:
            self._send_json(413, {"error": "請求內容過大。"})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "請求格式不是有效的 JSON。"})
            return
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "請求格式不正確。"})
            return

        url = payload.get("url")
        if not isinstance(url, str) or not url.strip():
            self._send_json(400, {"error": "請輸入要檢測的網址。"})
            return

        try:
            timeout = float(payload.get("timeout", 10))
        except (TypeError, ValueError):
            timeout = 10
        timeout = min(60.0, max(3.0, timeout))

        try:
            max_redirects = int(payload.get("max_redirects", 10))
        except (TypeError, ValueError):
            max_redirects = 10
        max_redirects = min(20, max(1, max_redirects))

        insecure = bool(payload.get("insecure", False))

        engine = payload.get("engine", "auto")
        if engine not in ENGINES:
            engine = "auto"

        try:
            result = scan(
                url,
                timeout=timeout,
                insecure=insecure,
                max_redirects=max_redirects,
                engine=engine,
            )
        except ScanError as exc:
            sys.stderr.write("[scan-error] %s -> %s\n" % (url, exc))
            self._send_json(400, {"error": str(exc)})
            return
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write("[scan-crash] %s -> %s\n" % (url, exc))
            self._send_json(500, {"error": f"掃描時發生未預期的錯誤：{exc}"})
            return

        self._send_json(200, result)


def _open_browser(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    parser = argparse.ArgumentParser(description="啟動 HTTP 安全標頭檢測工具")
    parser.add_argument("--host", default="127.0.0.1", help="監聽位址（預設 127.0.0.1）")
    parser.add_argument("--port", type=int, default=8765, help="監聽埠（預設 8765）")
    parser.add_argument(
        "--no-browser", action="store_true", help="啟動後不要自動開啟瀏覽器"
    )
    args = parser.parse_args(argv)

    if not os.path.isdir(WEB_DIR):
        print(f"找不到網頁目錄：{WEB_DIR}", file=sys.stderr)
        return 1

    httpd: ThreadingHTTPServer | None = None
    chosen_port = args.port
    for candidate in range(args.port, args.port + 11):
        try:
            httpd = ThreadingHTTPServer((args.host, candidate), Handler)
            chosen_port = candidate
            break
        except OSError:
            continue
    if httpd is None:
        print(
            f"無法啟動伺服器：{args.host}:{args.port} 之後的 10 個埠都被占用。",
            file=sys.stderr,
        )
        return 1

    url = f"http://{args.host}:{chosen_port}/"
    print(f"{APP_NAME} v{APP_VERSION}")
    print(f"伺服器已啟動：{url}")
    print("按 Ctrl+C 停止。")
    if not args.no_browser:
        threading.Timer(0.8, _open_browser, args=(url,)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
