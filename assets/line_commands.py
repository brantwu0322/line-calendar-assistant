"""LINE Bot 資產管理文字指令

`handle_asset_command(user_id, text)` 會嘗試把訊息解析成資產管理指令；
若不是資產指令則回傳 None，讓主程式繼續用原本的行事曆流程處理。
"""

from __future__ import annotations

import os
import re
import logging

from . import db, analysis, finance

logger = logging.getLogger(__name__)

VALID_CATEGORIES = list(db.CATEGORY_RISK.keys())

HELP_TEXT = (
    "💰 資產管理指令\n"
    "─────────────\n"
    "【盤點】輸入「資產」或「盤點」查看總覽\n"
    "【新增資產】新增資產 台積電 股票 50萬 8\n"
    "  （名稱 類別 金額 年報酬率%，報酬率可省略）\n"
    f"  類別：{ '、'.join(VALID_CATEGORIES) }\n"
    "【新增借貸】新增負債 房貸 800萬 2.1 35000\n"
    "  （名稱 剩餘本金 年利率% 每月還款）\n"
    "【刪除】刪除資產 台積電／刪除負債 房貸\n"
    "【目標】目標 退休金 2000萬 2045-01-01\n"
    "【設定】設定 月收入 8萬 月儲蓄 3萬\n"
    "【試算】試算 10　→ 10 年後資產情境試算\n"
    "【分析】輸入「分析」取得 AI 客觀分析與建議\n"
    "【儀表板】輸入「儀表板」取得網頁版連結"
)

# 觸發進入資產模組的關鍵字（指令第一個詞）
COMMAND_KEYWORDS = {
    "資產", "盤點", "資產總覽", "資產管理", "淨值",
    "新增資產", "新增負債", "新增借貸", "新增貸款",
    "刪除資產", "刪除負債", "刪除借貸", "刪除目標",
    "目標", "新增目標", "設定", "試算", "情境", "分析",
    "清單", "列表", "儀表板", "資產說明", "資產幫助",
}


def parse_amount(s):
    """把「50萬」「1,000」「2.5億」「3千」等字串轉成數字。"""
    if s is None:
        return None
    s = str(s).strip().replace(",", "").replace("元", "")
    if not s:
        return None
    multiplier = 1.0
    for unit, mult in (("億", 1e8), ("万", 1e4), ("萬", 1e4), ("千", 1e3), ("k", 1e3), ("K", 1e3)):
        if unit in s:
            s = s.replace(unit, "")
            multiplier = mult
            break
    try:
        return float(s) * multiplier
    except ValueError:
        return None


def _dashboard_url(user_id):
    base = os.getenv("BASE_URL", "").rstrip("/")
    if base:
        return f"{base}/assets/dashboard?user={user_id}"
    return "/assets/dashboard?user=" + user_id


def _fmt(n):
    return f"{n:,.0f} 元"


def handle_asset_command(user_id, text):
    """解析並執行資產指令；非資產指令回傳 None。"""
    if not text:
        return None
    raw = text.strip()
    parts = raw.split()
    cmd = parts[0]

    if cmd not in COMMAND_KEYWORDS:
        return None

    db.init_db()

    try:
        if cmd in ("資產說明", "資產幫助"):
            return HELP_TEXT

        if cmd in ("資產", "盤點", "資產總覽", "資產管理", "淨值"):
            return _summary_text(user_id)

        if cmd in ("清單", "列表"):
            return _list_text(user_id)

        if cmd == "新增資產":
            return _add_asset(user_id, parts[1:])

        if cmd in ("新增負債", "新增借貸", "新增貸款"):
            return _add_liability(user_id, parts[1:])

        if cmd == "刪除資產":
            name = " ".join(parts[1:])
            n = db.delete_asset(user_id, name=name)
            return f"已刪除資產「{name}」。" if n else f"找不到資產「{name}」。"

        if cmd in ("刪除負債", "刪除借貸"):
            name = " ".join(parts[1:])
            n = db.delete_liability(user_id, name=name)
            return f"已刪除借貸「{name}」。" if n else f"找不到借貸「{name}」。"

        if cmd == "刪除目標":
            name = " ".join(parts[1:])
            n = db.delete_goal(user_id, name=name)
            return f"已刪除目標「{name}」。" if n else f"找不到目標「{name}」。"

        if cmd in ("目標", "新增目標"):
            return _add_goal(user_id, parts[1:])

        if cmd == "設定":
            return _update_settings(user_id, raw)

        if cmd in ("試算", "情境"):
            years = 10
            if len(parts) > 1:
                m = re.search(r"\d+", parts[1])
                if m:
                    years = int(m.group())
            return _projection_text(user_id, years)

        if cmd == "分析":
            snapshot = analysis.build_snapshot(user_id)
            if snapshot["total_assets"] == 0 and snapshot["total_debt"] == 0:
                return "目前還沒有任何資產資料，請先用「新增資產」建立資料。輸入「資產說明」看用法。"
            return analysis.ai_commentary(snapshot)

        if cmd == "儀表板":
            return f"📈 資產儀表板：\n{_dashboard_url(user_id)}"
    except Exception as e:  # noqa: BLE001
        logger.exception("處理資產指令時發生錯誤")
        return f"處理資產指令時發生錯誤：{e}\n\n輸入「資產說明」查看正確格式。"

    return None


def _add_asset(user_id, args):
    if len(args) < 3:
        return "格式：新增資產 名稱 類別 金額 [年報酬率]\n範例：新增資產 台積電 股票 50萬 8"
    name = args[0]
    category = args[1]
    if category not in VALID_CATEGORIES:
        return f"類別「{category}」無效。可用類別：{ '、'.join(VALID_CATEGORIES) }"
    amount = parse_amount(args[2])
    if amount is None:
        return f"金額「{args[2]}」無法辨識。"
    annual_return = parse_amount(args[3]) if len(args) > 3 else 0.0
    db.add_asset(user_id, name, category, amount, annual_return or 0.0)
    return f"✅ 已新增資產：{name}（{category}）{_fmt(amount)}，預期年報酬 {annual_return or 0:g}%"


def _add_liability(user_id, args):
    if len(args) < 4:
        return "格式：新增負債 名稱 剩餘本金 年利率 每月還款\n範例：新增負債 房貸 800萬 2.1 35000"
    name = args[0]
    balance = parse_amount(args[1])
    rate = parse_amount(args[2])
    payment = parse_amount(args[3])
    if None in (balance, rate, payment):
        return "金額/利率無法辨識，請確認格式。範例：新增負債 房貸 800萬 2.1 35000"
    db.add_liability(user_id, name, balance=balance, annual_rate=rate, monthly_payment=payment)
    summary = finance.loan_summary(balance, rate, payment)
    if summary["months_to_payoff"]:
        yrs = summary["months_to_payoff"] / 12
        extra = f"，預估 {yrs:.1f} 年還清，總利息約 {_fmt(summary['total_interest'])}"
    else:
        extra = "，⚠️ 月付金不足以攤還本金，請檢查金額"
    return f"✅ 已新增借貸：{name} 餘額 {_fmt(balance)}，年利率 {rate:g}%，月付 {_fmt(payment)}{extra}"


def _add_goal(user_id, args):
    if len(args) < 2:
        return "格式：目標 名稱 金額 [目標日期 YYYY-MM-DD]\n範例：目標 退休金 2000萬 2045-01-01"
    name = args[0]
    amount = parse_amount(args[1])
    if amount is None:
        return f"金額「{args[1]}」無法辨識。"
    target_date = None
    if len(args) > 2 and re.match(r"\d{4}-\d{2}-\d{2}", args[2]):
        target_date = args[2]
    db.add_goal(user_id, name, amount, target_date=target_date)

    snapshot = analysis.build_snapshot(user_id)
    net = snapshot["net_worth"]
    rate = snapshot["weighted_return"]
    msg = [f"🎯 已設定目標：{name} {_fmt(amount)}"]
    if target_date:
        years = finance.years_between(target_date)
        if years and years > 0:
            need = finance.monthly_saving_for_goal(net, amount, rate, years)
            msg.append(f"距今約 {years:.1f} 年，以目前淨值 {_fmt(net)} 與報酬 {rate:g}% 估算，")
            if need <= 0:
                msg.append("目前資產成長即可達標 ✅")
            else:
                msg.append(f"每月約需投入 {_fmt(need)} 才能達成。")
    else:
        msg.append("（未設定日期，可加上 YYYY-MM-DD 取得每月儲蓄建議）")
    return "\n".join(msg)


def _update_settings(user_id, raw):
    income = saving = ret = None
    m = re.search(r"月收入\s*([\d,.万萬億千kK]+)", raw)
    if m:
        income = parse_amount(m.group(1))
    m = re.search(r"月儲蓄\s*([\d,.万萬億千kK]+)", raw)
    if m:
        saving = parse_amount(m.group(1))
    m = re.search(r"報酬\s*([\d.]+)", raw)
    if m:
        ret = parse_amount(m.group(1))
    if income is None and saving is None and ret is None:
        return "格式：設定 月收入 8萬 月儲蓄 3萬 報酬 6"
    db.save_settings(user_id, monthly_income=income, monthly_saving=saving, default_return=ret)
    s = db.get_settings(user_id)
    return (f"⚙️ 已更新設定：月收入 {_fmt(s['monthly_income'])}、"
            f"月儲蓄 {_fmt(s['monthly_saving'])}、預設報酬 {s['default_return']:g}%")


def _summary_text(user_id):
    snapshot = analysis.build_snapshot(user_id)
    if snapshot["total_assets"] == 0 and snapshot["total_debt"] == 0:
        return ("目前還沒有任何資產資料 📭\n\n"
                "輸入「資產說明」查看如何開始，例如：\n新增資產 台積電 股票 50萬 8")
    lines = [
        "📊 資產總覽",
        "─────────────",
        f"總資產：{_fmt(snapshot['total_assets'])}",
        f"總負債：{_fmt(snapshot['total_debt'])}",
        f"淨　值：{_fmt(snapshot['net_worth'])}",
        f"負債比：{snapshot['debt_ratio']:.0%}",
    ]
    if snapshot["dti"] is not None:
        lines.append(f"還款負擔：佔月收入 {snapshot['dti']:.0%}")
    if snapshot["allocation"] and snapshot["total_assets"]:
        lines.append("")
        lines.append("配置：")
        for cat, amt in snapshot["allocation"].items():
            lines.append(f"  • {cat}：{_fmt(amt)}（{amt/snapshot['total_assets']:.0%}）")
    lines.append("")
    lines.append("⚠️ 提醒")
    lines.extend(f"  {a}" for a in snapshot["alerts"])
    lines.append("")
    lines.append("輸入「分析」取得 AI 建議、「試算 10」做情境試算、「儀表板」看網頁版。")
    return "\n".join(lines)


def _list_text(user_id):
    assets = db.list_assets(user_id)
    liabilities = db.list_liabilities(user_id)
    goals = db.list_goals(user_id)
    lines = ["📋 明細清單", "─────────────"]
    lines.append("【資產】")
    if assets:
        for a in assets:
            lines.append(f"  • {a['name']}（{a['category']}）{_fmt(a['amount'])}　報酬 {a['annual_return']:g}%")
    else:
        lines.append("  （無）")
    lines.append("【借貸】")
    if liabilities:
        for l in liabilities:
            lines.append(f"  • {l['name']} 餘額 {_fmt(l['balance'])}　利率 {l['annual_rate']:g}%　月付 {_fmt(l['monthly_payment'])}")
    else:
        lines.append("  （無）")
    lines.append("【目標】")
    if goals:
        for g in goals:
            d = f"　{g['target_date']}" if g.get("target_date") else ""
            lines.append(f"  • {g['name']} {_fmt(g['target_amount'])}{d}")
    else:
        lines.append("  （無）")
    return "\n".join(lines)


def _projection_text(user_id, years):
    snapshot = analysis.build_snapshot(user_id, projection_years=years)
    net = snapshot["net_worth"]
    saving = snapshot["monthly_saving"]
    lines = [
        f"📈 {years} 年資產情境試算",
        "─────────────",
        f"目前淨值：{_fmt(net)}",
        f"每月投入：{_fmt(saving)}",
        f"基準報酬：{snapshot['weighted_return']:g}%",
        "",
    ]
    for label, sc in snapshot["scenarios"].items():
        lines.append(f"{label}（{sc['rate']:g}%）：{_fmt(sc['final'])}")
    if saving == 0:
        lines.append("")
        lines.append("💡 尚未設定每月儲蓄，試算僅含現有資產成長。可用「設定 月儲蓄 3萬」加入定期投入。")
    lines.append("")
    lines.append("輸入「分析」取得文字建議，或「儀表板」看互動圖表。")
    return "\n".join(lines)
