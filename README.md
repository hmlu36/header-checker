# HTTP 安全標頭檢測工具

可選擇本機 Python 版，或部署成 **GitHub Pages（前端）+ Cloudflare Worker（API）** 的網頁版。輸入網址即可檢查 HTTP 回應標頭，並逐跳保留原始請求與導頁後每一個節點的標頭。

> 公開 Worker 僅允許掃描你自行設定在 `ALLOWED_HOSTS` 的網域；導頁目標也必須在清單內。這是刻意的安全限制，避免把 Worker 變成可供任何人掃描任意網站的公開代理。

## 部署到 GitHub Pages + Cloudflare Workers

### A. 建立 Cloudflare Worker API

1. 註冊／登入 [Cloudflare Dashboard](https://dash.cloudflare.com/)。
2. 左側選 **Workers & Pages** → **Create** → **Create Worker** → **Deploy**。
3. 進入 Worker 的 **Edit code**，將本專案 `worker/worker.js` 全文貼上，按 **Deploy**。
4. 在 Worker **Settings → Variables and Secrets → Variables** 加入以下兩個變數，再 Deploy：

   | 變數名稱 | 範例值 | 說明 |
   | --- | --- | --- |
   | `ALLOWED_ORIGINS` | `https://ACCOUNT.github.io` | GitHub Pages 網站來源。填帳號來源，不要加 repo 路徑或最後的 `/`；本機測試可逗號分隔加上 `http://127.0.0.1:8765`。 |
   | `ALLOWED_HOSTS` | `cems.moenv.gov.tw,example.com` | 允許掃描的完整主機名稱，以逗號分隔。重新導向後的主機也要列入。 |

5. 記下 Worker 網址，通常像 `https://<worker-name>.<account-subdomain>.workers.dev`。

Workers 的免費額度、限制及方案可能變動，請以 Cloudflare Dashboard 顯示的最新用量與方案為準。

### 沿用目前的 `workers.dev` 網址（網站與 API 共用）

若 `https://header-checker.hmlu36.workers.dev/` 已在提供靜態頁面，可沿用同一個 hostname；部署時需讓 Worker 先處理 `/api/scan`，再將其他請求交給靜態資產。專案提供 `worker/wrangler.toml`，以現有 Worker 名稱 `header-checker`、`docs/` 作靜態資產：

```powershell
npx wrangler login
npx wrangler deploy --config worker/wrangler.toml
```

這會更新同名 Worker，並透過 `ASSETS` binding 保留 `docs/` 網站；部署後確認 `/api/health` 回傳 `ok: true`，再從同一個網址掃描。若現有網站不是由這個 Worker／`docs/` 提供，先確認靜態檔案目錄與 Worker 名稱，再執行部署；不要直接用 API-only 程式覆蓋原 Worker，否則可能使首頁不再提供靜態頁面。

### B. 建立 GitHub Pages 網站

1. 在 GitHub 建立一個 repository，將 `header-checker` 資料夾**裡面的內容**放在 repository 根目錄（確認根目錄有 `web/`、`worker/` 和 `.github/`）。
2. 編輯 `web/config.js`，填入 Worker 網址：

   ```js
   window.HEADER_SCAN_CONFIG = {
     workerUrl: "https://<worker-name>.<account-subdomain>.workers.dev",
   };
   ```

3. 將 `https://ACCOUNT.github.io` 填入 Worker 的 `ALLOWED_ORIGINS`。
4. Commit 並 push 到 `main`。
5. GitHub repository → **Settings → Pages → Build and deployment → Source** 選 **GitHub Actions**。本專案的 `.github/workflows/pages.yml` 會自動部署 `web/`。
6. 等待 Actions 的 Pages 部署完成，開啟 `https://ACCOUNT.github.io/REPOSITORY/`。

貼上網址即自動掃描；也可按 Enter 或點「開始檢測」。GitHub Pages 版預設呼叫 Worker；本機 `start.bat` 仍使用 Python API。

### C. 驗證部署

在瀏覽器開啟 `https://<worker-name>.<account-subdomain>.workers.dev/api/health`，應看到 `{"ok":true,...}`。之後從 GitHub Pages 網頁貼上 `ALLOWED_HOSTS` 內的網址測試。

若顯示 CORS 錯誤，確認 Worker 的 `ALLOWED_ORIGINS` 與瀏覽器網址來源完全相同（不含路徑），並重新 Deploy Worker。

若看到 `Cloudflare Worker API 路徑不存在（HTTP 404）`，通常是 `workerUrl` 指到了只提供靜態網頁的主機。請在 Cloudflare **另建一個獨立的 Worker API**，部署 `worker/worker.js`，確認 `<worker-api>.workers.dev/api/health` 回傳 JSON 的 `ok: true`，再把該 Worker API 網址填入部署使用的 `web/config.js` 或 `docs/config.js`。不要將 GitHub Pages／靜態網站網址當作 Worker API 網址。

### Worker 限制

- Cloudflare Worker 不能連到公司內網、VPN-only 網站或本機 `localhost`。
- Worker TLS 憑證驗證不能像本機版本一樣忽略；憑證有問題的網站會回報錯誤。
- 僅能掃描列入 `ALLOWED_HOSTS` 的主機；新增目標或導頁到其他主機時，需更新變數。
- 請勿把 Worker 設定成任意目標皆可掃描的開放代理。
- 本工具發出 GET 請求，不會登入目標網站，也不會執行完整漏洞掃描。

## 本機快速開始

雙擊 `start.bat`，瀏覽器開啟 `http://127.0.0.1:8765/`。本機版不需要安裝套件，並可測試內網/VPN 網站。

未輸入 `http://` 或 `https://` 時，預設使用 `https://`。本機版可選擇忽略 TLS 憑證錯誤。

## 功能

- **貼上即測**：網址貼進輸入框就自動掃描，無需額外動作。
- **標頭對照表（導頁前 / 導頁後）**：以標頭名稱為列、導頁節點為欄，一眼看出哪個標頭只出現在某些節點（自動標記「不一致」），可切換「只顯示有差異」「只顯示安全標頭」。
- **導頁鏈逐跳檢查**：不自動跟隨轉址，每一跳（301/302/303/307/308 與最終頁）都各自分析。
- **AppScan 項目對應**：涵蓋報告中的 COEP、COOP、CORP、Referrer-Policy，逐項判定 `修復完成 / 部分節點未修復 / 尚未修復`；以可收合列表呈現，點開可看各節點狀態、未修節點與修正建議。
- **問題統計快捷**：點選高／中／低／參考數字，會跳到「各節點詳細結果」並只顯示該嚴重性的問題，可隨時清除篩選。
- **常見安全標頭**：HTTPS、HSTS、CSP、X-Frame-Options、X-Content-Type-Options、Permissions-Policy。
- **額外檢查**：CORS 設定（以 `Origin: https://evil.example` 探測最終頁）、Cookie 的 Secure/HttpOnly/SameSite、伺服器版本資訊揭露、重複的安全標頭。
- **進階安全設定檢查**：本機版會檢查 TLS 協定與憑證、HTTPS 頁面的常見混合內容；並以啟發式提示敏感頁面的快取設定及 Cookie Domain 範圍。CSP 也會提示過寬來源與缺少的關鍵 directive。雲端 Worker 無法檢視 TLS 憑證細節或 HTML 內容，相關項目會標示「不適用」。
- **修正建議**：每個問題都附上可複製的標頭設定範例與參考連結。
- **報告匯出**：可下載 Markdown（含標頭對照表與完整原始標頭）或 JSON。
- **CLI**：可搭配排程或批次檢查。
- **雙連線引擎**：預設 `auto` — 先用 Python 標準函式庫連線；若因為伺服器只送_leaf_ 憑證（缺中間憑證）而驗證失敗，會自動改用系統 `curl`（Windows 上走 Schannel / 企業憑證商店，與瀏覽器行為相同），結果里會標明使用的引擎。
- **部署方式**：本機 Python，或靜態 GitHub Pages + 受網域白名單保護的 Cloudflare Worker。

## 掃描失敗時怎麼排查

| 訊息 | 代表意義 | 處理方式 |
| --- | --- | --- |
| `TLS 憑證驗證失敗…` | 憑證鏈不完整或自簽憑證 | 點錯誤框的「忽略 TLS 憑證錯誤並重試」，或把連線引擎改為「系統 curl」 |
| `該埠可能只提供 HTTP，請改用 http://` | 用了 https 但對方那個埠是 HTTP | 改成 `http://` 再掃 |
| `DNS 解析失敗` | 網域名稱寫錯或需要內網 / VPN | 確認 DNS，或先連上公司網路 |
| `連線逾時` | 網站很慢或被防火牆擋掉 | 把逾時调到 20~30 秒 |
| `只支援 http:// 或 https:// 網址` | 貼到 `ftp://`、`file://` 等 | 只支援 HTTP(S) |
| `網址不可包含帳號或密碼` | 貼到 `https://user:pass@host` | 請改用正式登入流程後再掃 |

錯誤訊息會直接顯示在畫面上，並附上原始技術細節，方便報修。

## 檢查項目

| 項目 | 預設嚴重性 | AppScan 對應 |
| --- | :---: | :---: |
| HTTPS 加密傳輸 | 高 | |
| Strict-Transport-Security（HSTS） | 中 | |
| Content-Security-Policy（CSP） | 中 | |
| X-Frame-Options | 低 | |
| X-Content-Type-Options | 低 | |
| Referrer-Policy（查閱者原則） | 參考 | ✓ |
| Cross-Origin-Embedder-Policy（COEP） | 中 | ✓ |
| Cross-Origin-Opener-Policy（COOP） | 中 | ✓ |
| Cross-Origin-Resource-Policy（CORP） | 中 | ✓ |
| Permissions-Policy | 參考 | |
| CORS 跨來源資源共用 | 高 | |
| Cookie 安全屬性 | 中 | |
| 伺服器資訊揭露 | 參考 | |
| 重複的安全標頭 | 低 | |
| TLS 憑證與協定 | 中 | |
| 敏感頁面快取設定 | 中 | |
| HTTPS 混合內容（常見 HTML 資源） | 中 | |

嚴重性與判定方式參考 AppScan 報告與 OWASP Secure Headers Project；實際風險仍需依網站用途調整（例如公開 API 的 `Access-Control-Allow-Origin: *` 可能可接受）。
敏感頁面及 Cookie 範圍採啟發式判斷。混合內容檢查會讀取本機版最終頁面最多 1 MiB 的 HTML，只檢查常見資源標記，不執行 JavaScript；結果應由管理者確認，且不等同完整弱點掃描。

## 指令列用法

```powershell
python scanner.py https://example.com
python scanner.py example.com --headers          # 一併列出原始回應標頭
python scanner.py https://example.com --json     # JSON 輸出
python scanner.py https://self-signed.example --insecure
```

參數：

- `--timeout 10`：連線逾時秒數。
- `--insecure`：忽略 TLS 憑證驗證錯誤。
- `--max-redirects 10`：最大導頁次數。
- `--engine auto|python|curl`：連線引擎（預設 auto）。
- `--headers`：文字報告包含原始標頭。
- `--json`：輸出完整 JSON。

## 運作方式

1. 以 `GET` 取得第一個網址，**不自動跟隨** `Location`。
2. 記錄狀態碼、所有回應標頭（含重複的 `Set-Cookie`）與耗時。
3. 若是 301/302/303/307/308，解析 `Location`（支援相對路徑）後再請求下一跳。
4. 最多追蹤 10 跳，並偵測循環。
5. 對最終頁面額外送出一次帶 `Origin` 的請求，檢查 CORS 設定。
6. 對每個節點分別分析 17 個檢查項目，產生標頭對照表、修復追蹤與修正建議。

Cookie 會在同一次掃描中沿用（使用標準 CookieJar），以取得需要工作階段的導頁後頁面。

## 注意事項

- 本工具只檢查**回應標頭**，不取代完整的弱點掃描。
- 伺服器預設只監聽 `127.0.0.1`，不會對外開放。
- 報告中的原始標頭可能包含 `Set-Cookie` 等敏感值，分享前請自行確認。
- 請只對你有權限測試的網站使用。

## 檔案結構

```
header-checker/
├─ scanner.py     掃描引擎與 CLI
├─ server.py      本機網頁伺服器
├─ start.bat      Windows 啟動檔
├─ worker/
│  └─ worker.js   Cloudflare Worker API
├─ .github/
│  └─ workflows/
│     └─ pages.yml GitHub Pages 部署工作流程
├─ web/
│  ├─ index.html
│  ├─ styles.css
│  ├─ app.js
│  └─ config.js   GitHub Pages Worker 網址設定
└─ README.md
```
