"""Handle LINE text messages: dispatch by parsed intent."""
import logging
from datetime import datetime
from typing import Optional

import pytz
from dateutil import parser as date_parser

from config import config
from services import google_calendar, line_messaging, llm_parser

logger = logging.getLogger(__name__)


HELP_TEXT = (
    "我可以幫你管理 Google Calendar，試試這樣說：\n"
    "📝 新增：明天下午兩點開會\n"
    "🔍 查詢：我明天有什麼會\n"
    "✏️ 修改：把明天 2 點的會議改到 3 點\n"
    "🗑 刪除：取消明天的會議\n"
    "🔁 重複：每週一早上 9 點開會\n"
    "你也可以傳語音或會議截圖。"
)


def handle_text(text: str, reply_token: str) -> None:
    text = text.strip()

    if text in ("測試", "test"):
        line_messaging.reply_text(reply_token, "✅ LINE Bot 正常運作中")
        return
    if text in ("help", "幫助", "說明", "?", "？"):
        line_messaging.reply_text(reply_token, HELP_TEXT)
        return

    parsed = llm_parser.parse_message(text)
    intent = parsed.get("intent")

    if intent == "create":
        _handle_create(parsed, reply_token)
    elif intent == "query":
        _handle_query(parsed, reply_token)
    elif intent == "modify":
        _handle_modify(parsed, reply_token)
    elif intent == "delete":
        _handle_delete(parsed, reply_token)
    else:
        line_messaging.reply_text(reply_token, f"我看不懂這個訊息 🤔\n\n{HELP_TEXT}")


def _handle_create(parsed: dict, reply_token: str) -> None:
    event_body = llm_parser.to_calendar_event(parsed)
    if not event_body:
        line_messaging.reply_text(reply_token, "解析失敗，請再說一次")
        return
    success, link = google_calendar.create_event(event_body)
    if success:
        when = _fmt_iso(parsed.get("start"))
        line_messaging.reply_text(
            reply_token,
            f"✅ 已新增行程\n📌 {parsed.get('summary')}\n🕐 {when}\n🔗 {link}",
        )
    else:
        line_messaging.reply_text(reply_token, f"❌ 新增失敗：{link}")


def _handle_query(parsed: dict, reply_token: str) -> None:
    time_min = _parse_iso(parsed.get("time_min"))
    time_max = _parse_iso(parsed.get("time_max"))
    if not time_min or not time_max:
        line_messaging.reply_text(reply_token, "查詢失敗：時間範圍解析錯誤")
        return
    events = google_calendar.list_events(time_min, time_max)
    if not events:
        line_messaging.reply_text(reply_token, "📭 這段時間沒有行程")
        return
    line_messaging.reply_text(reply_token, _format_event_list(events))


def _handle_modify(parsed: dict, reply_token: str) -> None:
    candidates = _find_candidates(parsed)
    if not candidates:
        line_messaging.reply_text(reply_token, "❌ 找不到符合的事件")
        return
    if len(candidates) > 1:
        listing = _format_event_list(candidates)
        line_messaging.reply_text(
            reply_token,
            f"找到 {len(candidates)} 個符合的事件，請說得更具體一點：\n\n{listing}",
        )
        return

    target = candidates[0]
    patch = _build_patch(parsed.get("patch", {}))
    if not patch:
        line_messaging.reply_text(reply_token, "❌ 不知道要改什麼")
        return
    success, link = google_calendar.update_event(target["id"], patch)
    if success:
        line_messaging.reply_text(
            reply_token,
            f"✅ 已修改：{target.get('summary', '')}\n🔗 {link}",
        )
    else:
        line_messaging.reply_text(reply_token, f"❌ 修改失敗：{link}")


def _handle_delete(parsed: dict, reply_token: str) -> None:
    candidates = _find_candidates(parsed)
    if not candidates:
        line_messaging.reply_text(reply_token, "❌ 找不到符合的事件")
        return
    if len(candidates) > 1:
        listing = _format_event_list(candidates)
        line_messaging.reply_text(
            reply_token,
            f"找到 {len(candidates)} 個符合的事件，請說得更具體一點：\n\n{listing}",
        )
        return

    target = candidates[0]
    success, err = google_calendar.delete_event(target["id"])
    if success:
        line_messaging.reply_text(
            reply_token, f"🗑 已刪除：{target.get('summary', '')}"
        )
    else:
        line_messaging.reply_text(reply_token, f"❌ 刪除失敗：{err}")


def _find_candidates(parsed: dict) -> list[dict]:
    """Find events matching modify/delete query."""
    time_min = _parse_iso(parsed.get("search_time_min"))
    time_max = _parse_iso(parsed.get("search_time_max"))
    if not time_min or not time_max:
        return []
    events = google_calendar.list_events(time_min, time_max)
    keyword = (parsed.get("search_query") or "").lower().strip()
    if not keyword:
        return events
    return [
        e for e in events
        if keyword in (e.get("summary") or "").lower()
        or keyword in (e.get("description") or "").lower()
    ] or events


def _build_patch(patch_dict: dict) -> dict:
    """Convert LLM-output patch into Google Calendar patch body."""
    body: dict = {}
    if patch_dict.get("summary"):
        body["summary"] = patch_dict["summary"]
    if patch_dict.get("location"):
        body["location"] = patch_dict["location"]
    if patch_dict.get("start"):
        body["start"] = {"dateTime": patch_dict["start"], "timeZone": config.TIMEZONE}
    if patch_dict.get("end"):
        body["end"] = {"dateTime": patch_dict["end"], "timeZone": config.TIMEZONE}
    return body


def _format_event_list(events: list[dict]) -> str:
    lines = []
    for i, e in enumerate(events, 1):
        summary = e.get("summary", "(無標題)")
        start = e.get("start", {}).get("dateTime") or e.get("start", {}).get("date")
        lines.append(f"{i}. {summary}\n   🕐 {_fmt_iso(start)}")
    return "\n".join(lines)


def _fmt_iso(iso_str: Optional[str]) -> str:
    if not iso_str:
        return "?"
    try:
        dt = date_parser.isoparse(iso_str).astimezone(pytz.timezone(config.TIMEZONE))
        return dt.strftime("%m/%d (%a) %H:%M")
    except (ValueError, TypeError):
        return iso_str


def _parse_iso(iso_str: Optional[str]) -> Optional[datetime]:
    if not iso_str:
        return None
    try:
        return date_parser.isoparse(iso_str)
    except (ValueError, TypeError):
        return None
