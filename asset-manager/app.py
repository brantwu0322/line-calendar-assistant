"""資產管理工具 — 本地端啟動程式

在本機執行一個 Flask 服務，瀏覽器打開即可使用資產管理儀表板。
與 LINE Bot 完全獨立，資料存在本機 SQLite（預設 asset-manager/assets.db）。

啟動：
    python app.py
然後開啟： http://127.0.0.1:5000/
"""

import os
import webbrowser
from threading import Timer

# 載入 .env（若有安裝 python-dotenv）。必須在匯入 asset_manager 之前執行，
# 因為 db 模組在匯入當下就會讀取 ASSET_DB_PATH 等環境變數。
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from flask import Flask, redirect

from asset_manager.web import asset_bp
from asset_manager import db

app = Flask(__name__)
app.register_blueprint(asset_bp)
db.init_db()


@app.route("/")
def index():
    """首頁直接導向預設使用者的儀表板。"""
    return redirect(f"/assets/dashboard?user={db.DEFAULT_USER}")


def _open_browser(url):
    try:
        webbrowser.open(url)
    except Exception:
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "127.0.0.1")
    url = f"http://{host}:{port}/"
    print("=" * 48)
    print("  💰 資產管理工具（本地版）已啟動")
    print(f"  請在瀏覽器開啟： {url}")
    print("  按 Ctrl+C 結束")
    print("=" * 48)
    # 自動開啟瀏覽器（僅在本機綁定且非除錯重載時）
    if os.environ.get("AUTO_OPEN", "1") == "1" and not os.environ.get("WERKZEUG_RUN_MAIN"):
        Timer(1.0, _open_browser, args=(url,)).start()
    app.run(host=host, port=port, debug=os.environ.get("DEBUG") == "1")
