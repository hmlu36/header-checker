// GitHub Pages 部署設定：
// 若要使用純網頁版，請將部署好的 Cloudflare Worker 網址填入 workerUrl，例如：
//   workerUrl: "https://header-scanner.your-subdomain.workers.dev"
// 本機執行 python server.py 時請維持空字串 ""。
window.HEADER_SCAN_CONFIG = {
  workerUrl: "https://header-checker.hmlu36.workers.dev/",
};
