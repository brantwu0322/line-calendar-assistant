"""資產分析

`build_snapshot` 以純規則計算彙整使用者的資產全貌（淨值、負債比、配置、
借貸風險、目標進度、情境試算）。`ai_commentary` 則把這份結構化結果交給
OpenAI 產生客觀的文字分析與建議；若未設定 API 金鑰則退回規則式文字。
"""

from __future__ import annotations

import os
import json
import logging

from . import db, finance

logger = logging.getLogger(__name__)


def build_snapshot(user_id, projection_years=10):
    """彙整使用者的完整資產快照（純規則計算，不呼叫 AI）。"""
    assets = db.list_assets(user_id)
    liabilities = db.list_liabilities(user_id)
    goals = db.list_goals(user_id)
    settings = db.get_settings(user_id)

    total_assets = sum(a["amount"] for a in assets)
    total_debt = sum(l["balance"] for l in liabilities)
    net_worth = total_assets - total_debt
    monthly_debt_payment = sum(l["monthly_payment"] for l in liabilities)

    # 負債比與還款負擔
    debt_ratio = (total_debt / total_assets) if total_assets > 0 else (1.0 if total_debt > 0 else 0.0)
    monthly_income = settings.get("monthly_income", 0) or 0
    dti = (monthly_debt_payment / monthly_income) if monthly_income > 0 else None  # 月還款佔月收入比

    # 資產配置（依類別彙整）與加權風險分數
    allocation = {}
    weighted_risk = 0.0
    for a in assets:
        cat = a["category"] or "其他"
        allocation[cat] = allocation.get(cat, 0) + a["amount"]
        weighted_risk += a["amount"] * db.CATEGORY_RISK.get(cat, 0.5)
    risk_score = (weighted_risk / total_assets) if total_assets > 0 else 0.0

    # 資產加權平均報酬率
    if total_assets > 0:
        weighted_return = sum(a["amount"] * a["annual_return"] for a in assets) / total_assets
    else:
        weighted_return = settings.get("default_return", 6) or 6

    # 借貸明細與還款試算
    loans = []
    for l in liabilities:
        summary = finance.loan_summary(l["balance"], l["annual_rate"], l["monthly_payment"])
        flags = []
        if summary["months_to_payoff"] is None and l["balance"] > 0:
            flags.append("月付金不足以攤還本金（恐只還利息或負攤還）")
        if l["annual_rate"] >= 10:
            flags.append("高利率（≥10%）")
        loans.append({
            "id": l["id"],
            "name": l["name"],
            "lender": l.get("lender", ""),
            "balance": l["balance"],
            "annual_rate": l["annual_rate"],
            "monthly_payment": l["monthly_payment"],
            "months_to_payoff": summary["months_to_payoff"],
            "total_interest": summary["total_interest"],
            "min_payment": summary["min_payment"],
            "flags": flags,
        })

    # 情境試算（保守/中性/樂觀 × 逐年）
    base_rate = round(weighted_return, 2)
    monthly_saving = settings.get("monthly_saving", 0) or 0
    scenarios = {}
    for label, rate in finance.scenario_rates(base_rate).items():
        scenarios[label] = {
            "rate": rate,
            "series": finance.projection_series(net_worth, monthly_saving, rate, projection_years),
            "final": round(finance.future_value(net_worth, monthly_saving, rate, projection_years), 2),
        }

    # 目標進度
    goal_status = []
    for g in goals:
        years = finance.years_between(g.get("target_date")) if g.get("target_date") else None
        item = {
            "id": g["id"],
            "name": g["name"],
            "target_amount": g["target_amount"],
            "target_date": g.get("target_date"),
            "progress": round(net_worth / g["target_amount"], 4) if g["target_amount"] else None,
            "gap": round(g["target_amount"] - net_worth, 2),
        }
        if years and years > 0:
            item["years_left"] = round(years, 2)
            item["required_monthly_saving"] = round(
                finance.monthly_saving_for_goal(net_worth, g["target_amount"], base_rate, years), 2
            )
            item["projected_with_current_saving"] = round(
                finance.future_value(net_worth, monthly_saving, base_rate, years), 2
            )
            item["on_track"] = item["projected_with_current_saving"] >= g["target_amount"]
        else:
            # 沒設定日期：以目前每月儲蓄估算達成所需月數
            months = finance.months_to_goal(net_worth, monthly_saving, base_rate, g["target_amount"])
            item["months_to_reach"] = months
        goal_status.append(item)

    return {
        "user_id": user_id,
        "total_assets": round(total_assets, 2),
        "total_debt": round(total_debt, 2),
        "net_worth": round(net_worth, 2),
        "debt_ratio": round(debt_ratio, 4),
        "monthly_debt_payment": round(monthly_debt_payment, 2),
        "dti": round(dti, 4) if dti is not None else None,
        "allocation": {k: round(v, 2) for k, v in allocation.items()},
        "risk_score": round(risk_score, 4),
        "weighted_return": base_rate,
        "monthly_income": monthly_income,
        "monthly_saving": monthly_saving,
        "projection_years": projection_years,
        "scenarios": scenarios,
        "assets": assets,
        "loans": loans,
        "goals": goal_status,
        "alerts": _rule_alerts(debt_ratio, dti, risk_score, loans, net_worth),
    }


def _rule_alerts(debt_ratio, dti, risk_score, loans, net_worth):
    """以固定門檻產生風險提醒。"""
    alerts = []
    if net_worth < 0:
        alerts.append("⚠️ 淨值為負：負債已超過總資產，需優先處理高利率債務。")
    if debt_ratio > 0.6:
        alerts.append(f"⚠️ 負債比偏高（{debt_ratio:.0%}），建議控制在 50% 以下。")
    elif debt_ratio > 0.4:
        alerts.append(f"🔸 負債比 {debt_ratio:.0%} 屬中等，留意新增負債。")
    if dti is not None and dti > 0.4:
        alerts.append(f"⚠️ 每月還款佔收入 {dti:.0%}，超過 40% 的健康上限。")
    if risk_score > 0.7:
        alerts.append(f"🔸 資產風險偏高（風險分數 {risk_score:.2f}），高波動資產比重大。")
    for loan in loans:
        for f in loan["flags"]:
            alerts.append(f"⚠️ 借貸「{loan['name']}」：{f}")
    if not alerts:
        alerts.append("✅ 目前財務結構大致健康，未偵測到明顯風險。")
    return alerts


def _format_money(n):
    return f"{n:,.0f} 元"


def rule_commentary(snapshot):
    """不依賴 AI 的規則式文字總結，作為 AI 不可用時的後備。"""
    lines = ["📊 資產分析（規則式）", ""]
    lines.append(f"總資產：{_format_money(snapshot['total_assets'])}")
    lines.append(f"總負債：{_format_money(snapshot['total_debt'])}")
    lines.append(f"淨值：{_format_money(snapshot['net_worth'])}")
    lines.append(f"負債比：{snapshot['debt_ratio']:.0%}")
    if snapshot["allocation"]:
        alloc = "、".join(f"{k} {v/snapshot['total_assets']:.0%}" for k, v in snapshot["allocation"].items()) \
            if snapshot["total_assets"] else "—"
        lines.append(f"配置：{alloc}")
    lines.append("")
    lines.append("【提醒】")
    lines.extend(snapshot["alerts"])
    mid = snapshot["scenarios"].get("中性")
    if mid:
        lines.append("")
        lines.append(
            f"以中性報酬 {mid['rate']}% 試算，{snapshot['projection_years']} 年後淨值約 "
            f"{_format_money(mid['final'])}。"
        )
    return "\n".join(lines)


def ai_commentary(snapshot, question=None):
    """呼叫 Anthropic Claude 產生客觀分析與建議；未設定金鑰或失敗時退回規則式文字。"""
    if not (os.getenv("ASSET_ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_API_KEY")
            or os.getenv("ANTHROPIC_AUTH_TOKEN")):
        return rule_commentary(snapshot)

    try:
        import anthropic
    except ImportError:
        logger.warning("未安裝 anthropic 套件，改用規則式文字分析（請 pip install anthropic）")
        return rule_commentary(snapshot)

    try:
        # 只傳必要的彙整數據給模型，避免冗長與隱私外洩。
        digest = {
            "總資產": snapshot["total_assets"],
            "總負債": snapshot["total_debt"],
            "淨值": snapshot["net_worth"],
            "負債比": snapshot["debt_ratio"],
            "每月還款": snapshot["monthly_debt_payment"],
            "月收入": snapshot["monthly_income"],
            "每月儲蓄": snapshot["monthly_saving"],
            "風險分數": snapshot["risk_score"],
            "加權報酬率": snapshot["weighted_return"],
            "資產配置": snapshot["allocation"],
            "借貸": [
                {
                    "名稱": l["name"], "餘額": l["balance"], "年利率": l["annual_rate"],
                    "月付": l["monthly_payment"], "預估還清月數": l["months_to_payoff"],
                    "警示": l["flags"],
                }
                for l in snapshot["loans"]
            ],
            "目標": snapshot["goals"],
            "情境試算": {k: {"報酬率": v["rate"], "期末淨值": v["final"]} for k, v in snapshot["scenarios"].items()},
            "規則提醒": snapshot["alerts"],
        }

        system = (
            "你是一位務實、客觀的個人財務顧問。根據提供的資產彙整數據，"
            "用繁體中文給出：(1) 整體財務健康度的客觀評估；(2) 借貸與風險的具體提醒；"
            "(3) 針對目標的可行建議；(4) 一兩個情境提醒。"
            "務必基於提供的數字，不要捏造未提供的數據，語氣中肯、條列清楚、避免投資保證或推薦特定商品。"
            "若有風險請明確指出。回覆控制在 400 字內。"
        )
        user_content = f"資產數據：\n{json.dumps(digest, ensure_ascii=False)}"
        if question:
            user_content += f"\n\n使用者另外想問：{question}"

        model = os.getenv("ASSET_AI_MODEL", "claude-sonnet-4-6")
        request = {
            "model": model,
            "max_tokens": 4096,
            # 系統提示固定不變，標記為可快取前綴（prompt caching）
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "messages": [{"role": "user", "content": user_content}],
        }
        # Opus / Sonnet 4.6 支援自適應思考與 effort；其餘模型（如 Haiku）略過以免 400
        if "opus" in model or "sonnet-4-6" in model:
            request["thinking"] = {"type": "adaptive"}
            request["output_config"] = {"effort": "medium"}

        # 優先使用本工具專屬金鑰 ASSET_ANTHROPIC_API_KEY，方便與其他專案分開計費；
        # 未設定時退回標準的 ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN（含 SDK 預設解析）。
        asset_key = os.getenv("ASSET_ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_API_KEY")
        client = anthropic.Anthropic(api_key=asset_key) if asset_key else anthropic.Anthropic()
        resp = client.messages.create(**request)
        text = "".join(b.text for b in resp.content if b.type == "text").strip()
        return text or rule_commentary(snapshot)
    except Exception as e:  # noqa: BLE001 - 任何失敗都安全退回規則式
        logger.error(f"AI 分析失敗，改用規則式文字：{e}")
        return rule_commentary(snapshot)
