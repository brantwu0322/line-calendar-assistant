# LINE 行事曆助理

LINE Bot 應用程式，透過自然語言操作 Google Calendar：新增、查詢、修改、刪除行程，並在事前推播提醒。

## 功能

| 類型 | 狀態 | 範例 |
|---|---|---|
| 文字新增行程 | ✅ | 「明天下午 2 點開會」「下週三早上 9 點看牙醫」 |
| 語音新增行程 | ✅ | 傳送語音訊息 |
| 圖片新增行程 (OCR) | ✅ | 傳送會議通知截圖 |
| 查詢行程 | ✅ | 「我明天有什麼會？」「這週的行程」 |
| 修改行程 | ✅ | 「把明天 2 點的會議改到 3 點」 |
| 刪除行程 | ✅ | 「取消明天的會議」 |
| 行程提醒 | ✅ | 開始前 15 分鐘自動 LINE 推播 |
| 重複行程 | ✅ | 「每週一早上 9 點開會」「連續 4 週的週一」 |

## 架構

```
LINE → Render Web Service (Flask + Gunicorn) → Google Calendar
                                              → OpenAI (GPT / Whisper)
                                              → pytesseract (OCR)

GitHub Actions cron (每 5 分鐘)
  ├─ Keep-warm ping → 防止 Render Free 休眠
  └─ Reminder scan → 找接近時間的事件 → LINE Push
```

**完全 $0 成本**：Render Free + GitHub Actions 免費額度 + 已付費的 Google Calendar / OpenAI API 用量。

## 安裝

### 1. 安裝套件
```bash
pip install -r requirements.txt
```

### 2. 設定環境變數
複製 `.env.example` 為 `.env` 並填入所有必要 token：
```bash
cp .env.example .env
```

### 3. Google Calendar OAuth 授權
首次需手動跑一次 OAuth flow 取得 `token.json`：
```bash
python -c "from services.google_calendar import authorize; authorize()"
```
完成後把 `credentials.json` 跟 `token.json` 的內容貼到 `.env` 對應變數中（部署時不需要檔案，只用環境變數）。

### 4. 系統依賴（OCR）
```bash
# macOS
brew install tesseract tesseract-lang

# Ubuntu / Debian
sudo apt-get install tesseract-ocr tesseract-ocr-chi-tra
```

### 5. 啟動
```bash
# 開發
python app.py

# 生產
gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --timeout 120
```

## 部署到 Render

1. Render Dashboard → New → Web Service
2. 連接 GitHub repo
3. Build Command: `pip install -r requirements.txt`
4. Start Command: `gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --timeout 120`
5. Environment 加上 `.env` 中所有變數
6. 系統依賴（tesseract）：在 Render 加 Apt Buildpack 或改用 Docker

## 設定 GitHub Actions 提醒 cron

需要在 GitHub repo 加入以下 Secrets（Settings → Secrets and variables → Actions）：

- `LINE_CHANNEL_ACCESS_TOKEN`
- `LINE_DEFAULT_USER_ID`
- `GOOGLE_CALENDAR_ID`
- `GOOGLE_CALENDAR_CREDENTIALS`
- `GOOGLE_CALENDAR_TOKEN`
- `RENDER_APP_URL`（用來 keep-warm ping，例如 `https://your-app.onrender.com`）

Workflow 已設定每 5 分鐘執行：`.github/workflows/reminder-cron.yml`

## 專案結構

```
.
├── app.py                  # Flask 入口 + webhook
├── config.py               # 環境變數集中
├── services/
│   ├── google_calendar.py  # Google Calendar CRUD
│   ├── line_messaging.py   # LINE 訊息 reply / push
│   ├── llm_parser.py       # GPT 意圖判斷 + 解析
│   └── speech.py           # Whisper 語音轉文字
├── handlers/
│   ├── text_handler.py
│   ├── audio_handler.py
│   └── image_handler.py
├── jobs/
│   └── reminder_check.py   # GH Actions 觸發的提醒掃描
└── .github/workflows/
    └── reminder-cron.yml   # 每 5 分鐘 cron
```

## 注意事項

- 首次使用需要 OAuth 授權 Google Calendar
- 語音訊息需要清晰品質（用 Whisper API）
- 圖片 OCR 對中文截圖效果最好（背景單純、字體清晰）
- Render Free 服務 15 分鐘無流量會休眠，依賴 GH Actions cron keep-warm
