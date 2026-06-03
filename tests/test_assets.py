"""資產管理模組測試

以暫存的 SQLite 檔案執行，驗證財務計算、資料層、分析快照、LINE 指令
與 Web API 的核心行為。可直接執行：python -m tests.test_assets
"""

import os
import sys
import tempfile

# 在匯入 db 之前指定暫存資料庫路徑，避免污染專案資料
_TMP_DB = os.path.join(tempfile.gettempdir(), "asset_test.db")
if os.path.exists(_TMP_DB):
    os.remove(_TMP_DB)
os.environ["ASSET_DB_PATH"] = _TMP_DB
os.environ.pop("OPENAI_API_KEY", None)  # 確保走規則式分析，不呼叫外部 API

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from assets import finance, db, analysis  # noqa: E402
from assets.line_commands import handle_asset_command, parse_amount  # noqa: E402

USER = "tester"
passed = 0


def check(cond, msg):
    global passed
    assert cond, "FAIL: " + msg
    passed += 1
    print("  ok:", msg)


def test_finance():
    print("[finance]")
    # 0% 報酬：本金 + 每月投入 * 月數
    check(abs(finance.future_value(100000, 1000, 0, 1) - 112000) < 1e-6, "0% 終值")
    # 正報酬下終值應大於本金與投入總和
    fv = finance.future_value(100000, 5000, 6, 10)
    check(fv > 100000 + 5000 * 120, "6% 複利大於本金加投入")
    # 達標每月儲蓄反推：用算出的儲蓄回推終值應約等於目標
    need = finance.monthly_saving_for_goal(0, 1000000, 6, 10)
    fv2 = finance.future_value(0, need, 6, 10)
    check(abs(fv2 - 1000000) < 1, "目標反推每月儲蓄一致")
    # 貸款還清試算：月付大於利息 → 有限月數
    s = finance.loan_summary(1000000, 6, 20000)
    check(s["months_to_payoff"] and s["total_interest"] > 0, "貸款可還清且有利息")
    # 月付不足以付利息 → 無法還清
    s2 = finance.loan_summary(1000000, 12, 5000)
    check(s2["months_to_payoff"] is None, "月付不足無法還清")
    # 情境報酬率
    sc = finance.scenario_rates(6)
    check(sc["保守"] == 3 and sc["樂觀"] == 9, "情境報酬率")


def test_db_and_snapshot():
    print("[db + snapshot]")
    db.init_db()
    db.add_asset(USER, "台積電", "股票", 500000, 8)
    db.add_asset(USER, "活存", "現金", 300000, 0.5)
    db.add_liability(USER, "房貸", balance=2000000, annual_rate=2.1, monthly_payment=15000)
    db.save_settings(USER, monthly_income=80000, monthly_saving=30000, default_return=6)
    db.add_goal(USER, "退休金", 10000000, target_date="2045-01-01")

    snap = analysis.build_snapshot(USER, projection_years=10)
    check(snap["total_assets"] == 800000, "總資產彙整")
    check(snap["total_debt"] == 2000000, "總負債彙整")
    check(snap["net_worth"] == -1200000, "淨值計算")
    check(snap["debt_ratio"] == 2.5, "負債比計算")
    check(set(snap["scenarios"].keys()) == {"保守", "中性", "樂觀"}, "三情境")
    check(len(snap["scenarios"]["中性"]["series"]) == 11, "10 年序列含起點")
    check(len(snap["loans"]) == 1 and snap["loans"][0]["months_to_payoff"], "借貸還款試算")
    check(len(snap["goals"]) == 1 and "required_monthly_saving" in snap["goals"][0], "目標每月儲蓄建議")
    check(any("淨值為負" in a for a in snap["alerts"]), "負淨值提醒")


def test_rule_commentary():
    print("[rule commentary]")
    snap = analysis.build_snapshot(USER)
    text = analysis.ai_commentary(snap)  # 無金鑰 → 規則式
    check("資產分析" in text and "淨值" in text, "規則式分析文字")


def test_line_commands():
    print("[line commands]")
    check(parse_amount("50萬") == 500000, "解析 50萬")
    check(parse_amount("2.5億") == 250000000, "解析 2.5億")
    check(parse_amount("1,000") == 1000, "解析千分位")
    # 非資產指令應回傳 None（交還行事曆流程）
    check(handle_asset_command(USER, "明天下午兩點開會") is None, "非資產指令放行")
    # 新增資產指令
    r = handle_asset_command(USER, "新增資產 比特幣 加密貨幣 30萬 0")
    check("已新增資產" in r, "LINE 新增資產")
    # 盤點總覽
    r2 = handle_asset_command(USER, "資產")
    check("資產總覽" in r2, "LINE 盤點總覽")
    # 試算
    r3 = handle_asset_command(USER, "試算 5")
    check("情境試算" in r3, "LINE 試算")
    # 說明
    check("資產管理指令" in handle_asset_command(USER, "資產說明"), "LINE 說明")


def test_web_api():
    print("[web api]")
    # 用 Flask test client 驗證藍圖端點
    from flask import Flask
    from assets.web import asset_bp
    app = Flask(__name__)
    app.register_blueprint(asset_bp)
    c = app.test_client()

    r = c.post("/assets/api/assets", json={"user": "web", "name": "ETF", "category": "基金", "amount": 200000, "annual_return": 5})
    check(r.get_json()["ok"], "API 新增資產")
    snap = c.get("/assets/api/snapshot?user=web").get_json()
    check(snap["total_assets"] == 200000, "API 快照")
    dash = c.get("/assets/dashboard?user=web")
    check(dash.status_code == 200 and "資產管理儀表板".encode("utf-8") in dash.data, "儀表板頁面渲染")


if __name__ == "__main__":
    test_finance()
    test_db_and_snapshot()
    test_rule_commentary()
    test_line_commands()
    test_web_api()
    print(f"\n全部通過 ✅ 共 {passed} 項檢查")
