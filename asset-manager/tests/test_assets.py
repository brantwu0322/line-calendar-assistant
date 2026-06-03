"""資產管理工具（本地版）測試

以暫存的 SQLite 檔案執行，驗證財務計算、資料層、分析快照與 Web API。
執行：python -m tests.test_assets
"""

import os
import sys
import tempfile

_TMP_DB = os.path.join(tempfile.gettempdir(), "asset_local_test.db")
if os.path.exists(_TMP_DB):
    os.remove(_TMP_DB)
os.environ["ASSET_DB_PATH"] = _TMP_DB
os.environ.pop("OPENAI_API_KEY", None)  # 確保走規則式分析，不連外

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from asset_manager import finance, db, analysis  # noqa: E402

USER = "tester"
passed = 0


def check(cond, msg):
    global passed
    assert cond, "FAIL: " + msg
    passed += 1
    print("  ok:", msg)


def test_finance():
    print("[finance]")
    check(abs(finance.future_value(100000, 1000, 0, 1) - 112000) < 1e-6, "0% 終值")
    fv = finance.future_value(100000, 5000, 6, 10)
    check(fv > 100000 + 5000 * 120, "6% 複利大於本金加投入")
    need = finance.monthly_saving_for_goal(0, 1000000, 6, 10)
    check(abs(finance.future_value(0, need, 6, 10) - 1000000) < 1, "目標反推每月儲蓄一致")
    s = finance.loan_summary(1000000, 6, 20000)
    check(s["months_to_payoff"] and s["total_interest"] > 0, "貸款可還清且有利息")
    s2 = finance.loan_summary(1000000, 12, 5000)
    check(s2["months_to_payoff"] is None, "月付不足無法還清")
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
    check(snap["net_worth"] == -1200000, "淨值計算")
    check(snap["debt_ratio"] == 2.5, "負債比計算")
    check(set(snap["scenarios"].keys()) == {"保守", "中性", "樂觀"}, "三情境")
    check(len(snap["scenarios"]["中性"]["series"]) == 11, "10 年序列含起點")
    check(snap["loans"][0]["months_to_payoff"], "借貸還款試算")
    check("required_monthly_saving" in snap["goals"][0], "目標每月儲蓄建議")
    check(any("淨值為負" in a for a in snap["alerts"]), "負淨值提醒")


def test_rule_commentary():
    print("[rule commentary]")
    text = analysis.ai_commentary(analysis.build_snapshot(USER))  # 無金鑰 → 規則式
    check("資產分析" in text and "淨值" in text, "規則式分析文字")


def test_web():
    print("[web app]")
    # 直接用獨立版的 app（含首頁導向）做端到端驗證
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import importlib
    app_module = importlib.import_module("app")
    c = app_module.app.test_client()

    r = c.post("/assets/api/assets", json={"user": "web", "name": "ETF", "category": "基金", "amount": 200000})
    check(r.get_json()["ok"], "API 新增資產")
    snap = c.get("/assets/api/snapshot?user=web").get_json()
    check(snap["total_assets"] == 200000, "API 快照")
    dash = c.get("/assets/dashboard?user=web")
    check(dash.status_code == 200 and "資產管理儀表板".encode("utf-8") in dash.data, "儀表板頁面渲染")
    root = c.get("/")
    check(root.status_code in (301, 302) and "/assets/dashboard" in root.headers["Location"], "首頁導向儀表板")


if __name__ == "__main__":
    test_finance()
    test_db_and_snapshot()
    test_rule_commentary()
    test_web()
    print(f"\n全部通過 ✅ 共 {passed} 項檢查")
