"""資產管理 Web 介面（Flask Blueprint）

提供：
  GET  /assets/dashboard            互動式儀表板網頁
  GET  /assets/api/snapshot         完整資產快照（JSON）
  POST/DELETE /assets/api/assets    資產 CRUD
  POST/DELETE /assets/api/liabilities  借貸 CRUD
  POST/DELETE /assets/api/goals     目標 CRUD
  POST /assets/api/settings         更新設定
  POST /assets/api/analysis         AI 文字分析

所有端點以查詢參數或表單欄位 `user` 區隔使用者，預設為 db.DEFAULT_USER。
"""

from __future__ import annotations

from flask import Blueprint, request, jsonify, render_template

from . import db, analysis

asset_bp = Blueprint(
    "assets",
    __name__,
    url_prefix="/assets",
    template_folder="templates",
)


def _user():
    return request.values.get("user") or (request.get_json(silent=True) or {}).get("user") or db.DEFAULT_USER


@asset_bp.route("/dashboard")
def dashboard():
    db.init_db()
    return render_template("dashboard.html", user=_user())


@asset_bp.route("/api/snapshot")
def api_snapshot():
    db.init_db()
    years = request.args.get("years", default=10, type=int)
    snapshot = analysis.build_snapshot(_user(), projection_years=years)
    return jsonify(snapshot)


@asset_bp.route("/api/assets", methods=["POST"])
def api_add_asset():
    db.init_db()
    data = request.get_json(force=True)
    user = data.get("user") or db.DEFAULT_USER
    aid = db.add_asset(
        user,
        name=data["name"],
        category=data.get("category", "其他"),
        amount=float(data.get("amount", 0)),
        annual_return=float(data.get("annual_return", 0)),
        note=data.get("note", ""),
    )
    return jsonify({"ok": True, "id": aid})


@asset_bp.route("/api/assets/<int:asset_id>", methods=["DELETE"])
def api_delete_asset(asset_id):
    db.init_db()
    n = db.delete_asset(_user(), asset_id=asset_id)
    return jsonify({"ok": bool(n)})


@asset_bp.route("/api/liabilities", methods=["POST"])
def api_add_liability():
    db.init_db()
    data = request.get_json(force=True)
    user = data.get("user") or db.DEFAULT_USER
    lid = db.add_liability(
        user,
        name=data["name"],
        balance=float(data.get("balance", 0)),
        annual_rate=float(data.get("annual_rate", 0)),
        monthly_payment=float(data.get("monthly_payment", 0)),
        principal=float(data.get("principal", 0) or 0),
        lender=data.get("lender", ""),
        note=data.get("note", ""),
    )
    return jsonify({"ok": True, "id": lid})


@asset_bp.route("/api/liabilities/<int:liability_id>", methods=["DELETE"])
def api_delete_liability(liability_id):
    db.init_db()
    n = db.delete_liability(_user(), liability_id=liability_id)
    return jsonify({"ok": bool(n)})


@asset_bp.route("/api/goals", methods=["POST"])
def api_add_goal():
    db.init_db()
    data = request.get_json(force=True)
    user = data.get("user") or db.DEFAULT_USER
    gid = db.add_goal(
        user,
        name=data["name"],
        target_amount=float(data.get("target_amount", 0)),
        target_date=data.get("target_date") or None,
        monthly_saving=float(data.get("monthly_saving", 0) or 0),
        note=data.get("note", ""),
    )
    return jsonify({"ok": True, "id": gid})


@asset_bp.route("/api/goals/<int:goal_id>", methods=["DELETE"])
def api_delete_goal(goal_id):
    db.init_db()
    n = db.delete_goal(_user(), goal_id=goal_id)
    return jsonify({"ok": bool(n)})


@asset_bp.route("/api/settings", methods=["POST"])
def api_settings():
    db.init_db()
    data = request.get_json(force=True)
    user = data.get("user") or db.DEFAULT_USER
    db.save_settings(
        user,
        monthly_income=_num(data.get("monthly_income")),
        monthly_saving=_num(data.get("monthly_saving")),
        default_return=_num(data.get("default_return")),
    )
    return jsonify({"ok": True, "settings": db.get_settings(user)})


@asset_bp.route("/api/analysis", methods=["POST"])
def api_analysis():
    db.init_db()
    data = request.get_json(silent=True) or {}
    user = data.get("user") or request.args.get("user") or db.DEFAULT_USER
    years = int(data.get("years", 10))
    snapshot = analysis.build_snapshot(user, projection_years=years)
    text = analysis.ai_commentary(snapshot, question=data.get("question"))
    return jsonify({"ok": True, "commentary": text})


def _num(v):
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None
