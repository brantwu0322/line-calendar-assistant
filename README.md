# LINE 行事曆助理 ＋ 資產管理

這是一個 LINE Bot 應用程式，可以幫助您輕鬆管理 Google 行事曆，並內建一套
**資產管理工具**：盤點資產、追蹤借貸風險、客觀分析、情境試算與目標規劃。
資產功能同時提供 **LINE 文字指令** 與 **Web 儀表板** 兩種介面。

## 功能特點

### 行事曆
- 支援文字訊息輸入行程
- 支援語音訊息輸入行程
- 支援圖片訊息（例如：會議通知截圖）
- 自動解析行程資訊
- 支援單次和重複性行程
- 與 Google Calendar 整合

### 資產管理
- **資產盤點**：一目瞭然掌握總資產、總負債、淨值、負債比與資產配置
- **借貸風險**：自動試算每筆貸款的還清年限、總利息，並標示高利率/負攤還風險
- **客觀分析**：規則計算財務健康度，並用 AI（Anthropic Claude）產生中肯的文字分析與提醒
- **情境試算**：保守 / 中性 / 樂觀三種報酬情境，試算 N 年後的資產累積
- **目標規劃**：設定資產目標，自動計算每月需投入多少、是否在軌道上
- **雙介面**：LINE 文字指令隨手記錄，Web 儀表板（含互動圖表）完整檢視

## 資產管理使用方式

### Web 儀表板
瀏覽 `/assets/dashboard?user=<你的ID>`，可新增/刪除資產與借貸、設定目標與收支、
查看配置圓餅圖、情境試算折線圖，並一鍵產生 AI 分析。

### LINE 指令
| 指令 | 範例 |
| --- | --- |
| 盤點總覽 | `資產` 或 `盤點` |
| 新增資產 | `新增資產 台積電 股票 50萬 8` |
| 新增借貸 | `新增負債 房貸 800萬 2.1 35000` |
| 刪除 | `刪除資產 台積電` / `刪除負債 房貸` |
| 設定目標 | `目標 退休金 2000萬 2045-01-01` |
| 收支設定 | `設定 月收入 8萬 月儲蓄 3萬` |
| 情境試算 | `試算 10` |
| AI 分析 | `分析` |
| 取得儀表板連結 | `儀表板` |
| 使用說明 | `資產說明` |

> 資產資料以 SQLite 儲存（預設 `assets.db`，可用環境變數 `ASSET_DB_PATH` 覆寫）。
> AI 分析需設定 `ANTHROPIC_API_KEY`（並 `pip install anthropic`），未設定時自動退回規則式文字分析。
> LINE 指令回覆的儀表板連結會使用環境變數 `BASE_URL` 組成完整網址。

## 安裝步驟

1. 安裝所需套件：
```bash
pip install -r requirements.txt
```

2. 設定環境變數：
   - 複製 `.env.example` 為 `.env`
   - 填入您的 LINE Channel Secret 和 Channel Access Token
   - 設定 Google Calendar API 認證資訊

3. 執行應用程式：
```bash
python app.py
```

## 環境變數設定

在 `.env` 檔案中需要設定以下變數：

- `LINE_CHANNEL_SECRET`: LINE Channel Secret
- `LINE_CHANNEL_ACCESS_TOKEN`: LINE Channel Access Token
- `GOOGLE_CALENDAR_CREDENTIALS`: Google Calendar API 認證資訊
- `OPENAI_API_KEY`: OpenAI API 金鑰（行事曆行程解析與語音辨識）
- `ANTHROPIC_API_KEY`: Anthropic API 金鑰（AI 資產分析的共用後備金鑰；未設定時資產分析改用規則式）

資產管理可選用的環境變數：

- `ASSET_ANTHROPIC_API_KEY`: 資產工具專屬的 Anthropic 金鑰（會優先於 `ANTHROPIC_API_KEY`）。建議在 Anthropic Console 為本工具另開一個 Workspace 並產生專屬金鑰，即可與其他專案分開統計花費
- `ASSET_DB_PATH`: SQLite 資料庫路徑（預設 `assets.db`）
- `ASSET_DEFAULT_USER`: Web 儀表板預設使用者代號（預設 `default`）
- `BASE_URL`: 服務對外網址，用於組成 LINE 回覆中的儀表板連結
- `ASSET_AI_MODEL`: 資產 AI 分析使用的模型（預設 `claude-sonnet-4-6`；要更深入分析可設 `claude-opus-4-8`，要更快更省可設 `claude-haiku-4-5`）

## 使用方式

1. 將 LINE Bot 加入好友
2. 傳送文字訊息，例如：
   - "明天下午2點開會"
   - "每週一早上9點團隊會議"
3. 傳送語音訊息描述行程
4. 傳送會議通知截圖

## 部署說明

本應用程式可以部署在以下平台：
- Heroku
- Google Cloud Platform
- AWS
- Azure

## 注意事項

- 首次使用需要進行 Google Calendar 授權
- 語音訊息需要清晰的語音品質
- 圖片訊息需要清晰的文字內容 