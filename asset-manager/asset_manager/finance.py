"""純財務計算函式

此模組只包含不依賴資料庫或外部服務的數學計算，方便單獨測試。
所有金額單位皆為元（新台幣），報酬率/利率皆為「年百分比」（例如 6 代表 6%）。
"""

from __future__ import annotations

import math
from datetime import date


def future_value(present_value, monthly_contribution, annual_rate_pct, years):
    """以每月複利計算 N 年後的資產終值。

    present_value：目前本金
    monthly_contribution：每月固定投入（期末投入）
    annual_rate_pct：年化報酬率（百分比，例如 6 表示 6%）
    years：年數（可為小數）
    """
    months = int(round(years * 12))
    monthly_rate = (annual_rate_pct / 100.0) / 12.0
    if monthly_rate == 0:
        return present_value + monthly_contribution * months
    # 本金複利成長 + 每月年金終值
    fv_principal = present_value * (1 + monthly_rate) ** months
    fv_contrib = monthly_contribution * (((1 + monthly_rate) ** months - 1) / monthly_rate)
    return fv_principal + fv_contrib


def projection_series(present_value, monthly_contribution, annual_rate_pct, years):
    """回傳逐年的資產終值序列，方便畫圖。

    回傳 list，第 0 項為現在（第 0 年），最後一項為第 `years` 年。
    """
    series = []
    for y in range(0, int(years) + 1):
        series.append(round(future_value(present_value, monthly_contribution, annual_rate_pct, y), 2))
    return series


def monthly_saving_for_goal(present_value, target_amount, annual_rate_pct, years):
    """計算要在 `years` 年內達成 `target_amount`，每月需投入多少。

    若以目前本金成長已可達標，回傳 0。
    """
    months = int(round(years * 12))
    if months <= 0:
        return max(0.0, target_amount - present_value)
    monthly_rate = (annual_rate_pct / 100.0) / 12.0
    if monthly_rate == 0:
        needed = (target_amount - present_value) / months
        return max(0.0, needed)
    fv_principal = present_value * (1 + monthly_rate) ** months
    annuity_factor = ((1 + monthly_rate) ** months - 1) / monthly_rate
    needed = (target_amount - fv_principal) / annuity_factor
    return max(0.0, needed)


def months_to_goal(present_value, monthly_contribution, annual_rate_pct, target_amount, max_months=1200):
    """在固定每月投入下，估算達成目標所需的月數；無法達成回傳 None。"""
    if present_value >= target_amount:
        return 0
    monthly_rate = (annual_rate_pct / 100.0) / 12.0
    balance = present_value
    for m in range(1, max_months + 1):
        balance = balance * (1 + monthly_rate) + monthly_contribution
        if balance >= target_amount:
            return m
    return None


def loan_summary(balance, annual_rate_pct, monthly_payment):
    """計算貸款的還清月數、總利息與總還款額。

    回傳 dict：
      months_to_payoff：還清所需月數（None 表示以目前月付金永遠無法還清）
      total_interest：累積利息
      total_payment：累積還款
      min_payment：至少需付的月利息（低於此值本金不會減少）
    """
    monthly_rate = (annual_rate_pct / 100.0) / 12.0
    min_payment = balance * monthly_rate
    result = {
        "balance": round(balance, 2),
        "monthly_payment": round(monthly_payment, 2),
        "min_payment": round(min_payment, 2),
        "months_to_payoff": None,
        "total_interest": None,
        "total_payment": None,
    }
    if monthly_payment <= 0:
        return result
    if monthly_rate == 0:
        months = math.ceil(balance / monthly_payment)
        result["months_to_payoff"] = months
        result["total_payment"] = round(monthly_payment * months, 2)
        result["total_interest"] = 0.0
        return result
    # 月付金需大於每月利息，否則本金不會減少
    if monthly_payment <= min_payment:
        return result
    months = -math.log(1 - monthly_rate * balance / monthly_payment) / math.log(1 + monthly_rate)
    months = math.ceil(months)
    total_payment = monthly_payment * months
    result["months_to_payoff"] = months
    result["total_payment"] = round(total_payment, 2)
    result["total_interest"] = round(total_payment - balance, 2)
    return result


def years_between(target_date_str, from_date=None):
    """計算從今天到目標日期的年數（小數）。輸入格式 YYYY-MM-DD。"""
    if not target_date_str:
        return None
    try:
        y, m, d = (int(x) for x in target_date_str.split("-"))
        target = date(y, m, d)
    except (ValueError, AttributeError):
        return None
    base = from_date or date.today()
    days = (target - base).days
    return days / 365.25


def scenario_rates(base_rate_pct):
    """根據基準報酬率，產生樂觀／中性／保守三種情境的年化報酬率。"""
    return {
        "保守": round(max(0.0, base_rate_pct - 3), 2),
        "中性": round(base_rate_pct, 2),
        "樂觀": round(base_rate_pct + 3, 2),
    }
