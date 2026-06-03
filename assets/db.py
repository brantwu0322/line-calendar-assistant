"""SQLite 資料層

負責資產（assets）、負債／借貸（liabilities）、目標（goals）與
使用者設定（settings）的儲存與讀取。所有資料以 user_id 區隔，
LINE 端使用 LINE 的 source user_id，Web 端則由查詢參數指定。
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime

# 資料庫檔案路徑可由環境變數覆寫，預設放在專案根目錄。
DB_PATH = os.getenv("ASSET_DB_PATH", os.path.join(os.path.dirname(os.path.dirname(__file__)), "assets.db"))

DEFAULT_USER = os.getenv("ASSET_DEFAULT_USER", "default")

# 資產類別與其風險權重（0=無風險，1=高風險），用於風險評估。
CATEGORY_RISK = {
    "現金": 0.0,
    "定存": 0.05,
    "債券": 0.2,
    "基金": 0.5,
    "股票": 0.7,
    "房地產": 0.4,
    "加密貨幣": 0.95,
    "其他": 0.5,
}


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """建立所有資料表（若不存在）。"""
    conn = _connect()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL DEFAULT 'default',
                name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT '其他',
                amount REAL NOT NULL DEFAULT 0,
                annual_return REAL NOT NULL DEFAULT 0,
                note TEXT DEFAULT '',
                created_at TEXT,
                updated_at TEXT
            );

            CREATE TABLE IF NOT EXISTS liabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL DEFAULT 'default',
                name TEXT NOT NULL,
                lender TEXT DEFAULT '',
                balance REAL NOT NULL DEFAULT 0,
                principal REAL DEFAULT 0,
                annual_rate REAL NOT NULL DEFAULT 0,
                monthly_payment REAL NOT NULL DEFAULT 0,
                note TEXT DEFAULT '',
                created_at TEXT,
                updated_at TEXT
            );

            CREATE TABLE IF NOT EXISTS goals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL DEFAULT 'default',
                name TEXT NOT NULL,
                target_amount REAL NOT NULL,
                target_date TEXT,
                monthly_saving REAL DEFAULT 0,
                note TEXT DEFAULT '',
                created_at TEXT
            );

            CREATE TABLE IF NOT EXISTS settings (
                user_id TEXT PRIMARY KEY,
                monthly_income REAL DEFAULT 0,
                monthly_saving REAL DEFAULT 0,
                default_return REAL DEFAULT 6
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def _now():
    return datetime.now().isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# 資產 assets
# ---------------------------------------------------------------------------
def add_asset(user_id, name, category="其他", amount=0.0, annual_return=0.0, note=""):
    conn = _connect()
    try:
        cur = conn.execute(
            "INSERT INTO assets (user_id, name, category, amount, annual_return, note, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (user_id, name, category, amount, annual_return, note, _now(), _now()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def update_asset(user_id, asset_id, **fields):
    allowed = {"name", "category", "amount", "annual_return", "note"}
    sets = {k: v for k, v in fields.items() if k in allowed and v is not None}
    if not sets:
        return False
    sets["updated_at"] = _now()
    clause = ", ".join(f"{k}=?" for k in sets)
    params = list(sets.values()) + [user_id, asset_id]
    conn = _connect()
    try:
        cur = conn.execute(f"UPDATE assets SET {clause} WHERE user_id=? AND id=?", params)
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def delete_asset(user_id, asset_id=None, name=None):
    conn = _connect()
    try:
        if asset_id is not None:
            cur = conn.execute("DELETE FROM assets WHERE user_id=? AND id=?", (user_id, asset_id))
        else:
            cur = conn.execute("DELETE FROM assets WHERE user_id=? AND name=?", (user_id, name))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def list_assets(user_id):
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT * FROM assets WHERE user_id=? ORDER BY amount DESC", (user_id,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 負債 / 借貸 liabilities
# ---------------------------------------------------------------------------
def add_liability(user_id, name, balance=0.0, annual_rate=0.0, monthly_payment=0.0,
                  principal=0.0, lender="", note=""):
    conn = _connect()
    try:
        cur = conn.execute(
            "INSERT INTO liabilities (user_id, name, lender, balance, principal, annual_rate,"
            " monthly_payment, note, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (user_id, name, lender, balance, principal or balance, annual_rate,
             monthly_payment, note, _now(), _now()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def update_liability(user_id, liability_id, **fields):
    allowed = {"name", "lender", "balance", "principal", "annual_rate", "monthly_payment", "note"}
    sets = {k: v for k, v in fields.items() if k in allowed and v is not None}
    if not sets:
        return False
    sets["updated_at"] = _now()
    clause = ", ".join(f"{k}=?" for k in sets)
    params = list(sets.values()) + [user_id, liability_id]
    conn = _connect()
    try:
        cur = conn.execute(f"UPDATE liabilities SET {clause} WHERE user_id=? AND id=?", params)
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def delete_liability(user_id, liability_id=None, name=None):
    conn = _connect()
    try:
        if liability_id is not None:
            cur = conn.execute("DELETE FROM liabilities WHERE user_id=? AND id=?", (user_id, liability_id))
        else:
            cur = conn.execute("DELETE FROM liabilities WHERE user_id=? AND name=?", (user_id, name))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def list_liabilities(user_id):
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT * FROM liabilities WHERE user_id=? ORDER BY balance DESC", (user_id,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 目標 goals
# ---------------------------------------------------------------------------
def add_goal(user_id, name, target_amount, target_date=None, monthly_saving=0.0, note=""):
    conn = _connect()
    try:
        cur = conn.execute(
            "INSERT INTO goals (user_id, name, target_amount, target_date, monthly_saving, note, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (user_id, name, target_amount, target_date, monthly_saving, note, _now()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def delete_goal(user_id, goal_id=None, name=None):
    conn = _connect()
    try:
        if goal_id is not None:
            cur = conn.execute("DELETE FROM goals WHERE user_id=? AND id=?", (user_id, goal_id))
        else:
            cur = conn.execute("DELETE FROM goals WHERE user_id=? AND name=?", (user_id, name))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def list_goals(user_id):
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT * FROM goals WHERE user_id=? ORDER BY created_at", (user_id,)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 設定 settings
# ---------------------------------------------------------------------------
def get_settings(user_id):
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM settings WHERE user_id=?", (user_id,)).fetchone()
        if row:
            return dict(row)
        return {"user_id": user_id, "monthly_income": 0, "monthly_saving": 0, "default_return": 6}
    finally:
        conn.close()


def save_settings(user_id, monthly_income=None, monthly_saving=None, default_return=None):
    current = get_settings(user_id)
    monthly_income = current["monthly_income"] if monthly_income is None else monthly_income
    monthly_saving = current["monthly_saving"] if monthly_saving is None else monthly_saving
    default_return = current["default_return"] if default_return is None else default_return
    conn = _connect()
    try:
        conn.execute(
            "INSERT INTO settings (user_id, monthly_income, monthly_saving, default_return) VALUES (?,?,?,?)"
            " ON CONFLICT(user_id) DO UPDATE SET monthly_income=excluded.monthly_income,"
            " monthly_saving=excluded.monthly_saving, default_return=excluded.default_return",
            (user_id, monthly_income, monthly_saving, default_return),
        )
        conn.commit()
    finally:
        conn.close()
