# 💰 資產管理工具（本地獨立版）

一個在**本機運作**的個人資產管理儀表板，與 LINE Bot 完全獨立、資料只存在你自己的電腦上。
可一目瞭然盤點資產、追蹤借貸風險、做情境試算與目標規劃，並（選用）取得 AI 客觀分析。

## 功能

- **資產盤點**：總資產、總負債、淨值、負債比、資產配置圓餅圖
- **借貸風險**：自動試算每筆貸款還清年限、總利息，標示高利率/負攤還風險
- **情境試算**：保守 / 中性 / 樂觀三種報酬，試算 N 年後資產累積（互動折線圖）
- **目標規劃**：設定資產目標，自動算出每月需投入多少、是否在軌道上
- **客觀分析**：規則式財務健康度評估與風險提醒；可選用 Anthropic Claude 產生文字建議
- **隱私**：資料存在本機 `assets.db`；不設 AI 金鑰時完全不連外

## 快速開始

```bash
cd asset-manager

# 1. 安裝相依（建議用虛擬環境）
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# 2. 啟動（會自動打開瀏覽器）
python app.py
```

啟動後開啟 <http://127.0.0.1:5000/> 即可使用。

## 啟用 AI 分析（選用）

```bash
pip install anthropic
export ANTHROPIC_API_KEY=你的金鑰      # Windows: set ANTHROPIC_API_KEY=...
python app.py
```

未安裝 `anthropic` 或未設金鑰時，「產生分析」會自動改用**本機規則式分析**，不會把資料傳出去。

> AI 分析只會傳送彙整後的數字（總資產、負債比、借貸摘要等）給 Anthropic Claude，不送逐筆原始備註。
> 預設使用 `claude-sonnet-4-6`（速度與品質的平衡）；可用環境變數 `ASSET_AI_MODEL` 改成 `claude-opus-4-8`（更深入）或 `claude-haiku-4-5`（更快更省）。

## 環境變數（皆為選用）

| 變數 | 說明 | 預設 |
| --- | --- | --- |
| `PORT` | 服務埠號 | `5000` |
| `HOST` | 綁定位址 | `127.0.0.1`（僅本機） |
| `ASSET_DB_PATH` | 資料庫檔案路徑 | `asset-manager/assets.db` |
| `ASSET_DEFAULT_USER` | 預設使用者代號 | `default` |
| `ANTHROPIC_API_KEY` | 啟用 AI 分析（Claude） | （未設定＝規則式） |
| `ASSET_AI_MODEL` | AI 模型 | `claude-sonnet-4-6` |
| `AUTO_OPEN` | 啟動時自動開瀏覽器（`0` 關閉） | `1` |

## 測試

```bash
python -m tests.test_assets
```

## 備份

所有資料都在 `assets.db` 這個檔案，定期複製一份即可備份。刪除這個檔案會清空所有資料。
