[README.md](https://github.com/user-attachments/files/36854122/README.md)
# redflag-radar# 財報地雷雷達 RedFlagRadar — 15 分鐘零維運上線指南

這包檔案是**專案一（方案 2）**的完整最小可行系統（MVP），完全不需要租伺服器、不需要寫程式，全部跑在免費額度上。

## 檔案結構
- `scripts/sec_redflag_scanner.py`：每日自動抓 SEC EDGAR 官方 API（8-K 4.01/4.02/5.02 與 Form 4）＋呼叫 Gemini API 做「刑警排雷 3 問」分析。
- `.github/workflows/daily_scan.yml`：GitHub Actions 免費每日排程（台灣時間每天早上 07:00 自動跑一次並更新資料）。
- `site/index.html`：靜態網站前端（可直接免費部署到 Vercel 或 Cloudflare Pages）。
- `site/data/alerts.json`：自動更新的資料庫（目前預載 3 筆範例供預覽）。
- `cold_start_templates.md`：第一週冷啟動發文腳本（PTT / Threads）。

## 3 步驟上線（總計約 15 分鐘）

### Step 1：上傳到 GitHub 並設定密鑰（5 分鐘）
1. 在 GitHub 建立一個新的公開或私人 Repository（例如 `redflag-radar`），把這包解壓後的全部檔案上傳（注意保留 `.github/workflows/daily_scan.yml`）。
2. 進入 Repo 的 **Settings → Secrets and variables → Actions → New repository secret**，新增兩個密鑰：
   - `SEC_USER_AGENT`：填入 `RedFlagRadar/1.0 (你的Email)`（SEC 官方規定必填聯絡信箱）。
   - `GEMINI_API_KEY`：到 Google AI Studio 免費申請一組 API Key 貼上。
3. 到 GitHub 的 **Actions** 分頁 → 點 `Daily SEC Red-Flag Scan` → 按 **Run workflow** 手動測跑一次，確認 `site/data/alerts.json` 已自動更新為真實 SEC 資料。

### Step 2：免費上線網站（5 分鐘）
1. 登入 **Cloudflare Pages** 或 **Vercel**，連結剛才的 GitHub Repo。
2. 設定發佈目錄（Publish directory / Root Directory）為 `site`，不需任何 Build command，按 Deploy 即可取得免費網址。
3. 之後每天早上 7 點 GitHub Actions 更新資料時，網站會**全自動重新發佈**。

### Step 3：掛上電子報與發出冷啟動首篇（5 分鐘）
1. 在 **Beehiiv** 或 **Substack** 免費開一個電子報，將 `site/index.html` 裡的 `#subscribe-link-placeholder` 換成你的訂閱連結。
2. 打開 `cold_start_templates.md`，填入系統剛抓出的 2 筆真實 SEC 異常案例，發到 PTT `Stock` 版與 Threads 收集第一批種子訂戶。
