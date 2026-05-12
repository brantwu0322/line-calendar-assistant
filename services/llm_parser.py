"""LLM-based intent classification + event extraction."""
import json
import logging
from datetime import datetime
from typing import Optional

import pytz
from openai import OpenAI

from config import config

logger = logging.getLogger(__name__)

_client = OpenAI(api_key=config.OPENAI_API_KEY)


SYSTEM_PROMPT = """你是一個行事曆助理的訊息解析器。判斷使用者意圖，並輸出嚴格的 JSON。

意圖（intent）：
- create：新增行程
- query：查詢行程（例如「我明天有什麼會」「下週的行程」）
- modify：修改行程（時間、標題、地點）
- delete：取消、刪除行程
- unknown：以上皆非

每個意圖的 JSON schema：

create:
{
  "intent": "create",
  "summary": "事件標題",
  "start": "ISO 8601 datetime（含時區 +08:00）",
  "end": "ISO 8601 datetime（含時區 +08:00），預設 start + 1 小時",
  "location": "地點，可省略",
  "is_recurring": false,
  "recurrence_rule": "RRULE 字串，例如 FREQ=WEEKLY;COUNT=4，可省略"
}

query:
{
  "intent": "query",
  "time_min": "ISO 8601 datetime",
  "time_max": "ISO 8601 datetime"
}

modify:
{
  "intent": "modify",
  "search_query": "用來找原本事件的關鍵字（例如「明天 2 點的會議」）",
  "search_time_min": "ISO 8601",
  "search_time_max": "ISO 8601",
  "patch": {
    "summary": "新標題（可省略）",
    "start": "新開始時間 ISO 8601（可省略）",
    "end": "新結束時間 ISO 8601（可省略）",
    "location": "新地點（可省略）"
  }
}

delete:
{
  "intent": "delete",
  "search_query": "用來找原本事件的關鍵字",
  "search_time_min": "ISO 8601",
  "search_time_max": "ISO 8601"
}

unknown:
{ "intent": "unknown" }

規則：
1. 時區一律 Asia/Taipei (+08:00)。
2. 「上午」「早上」= AM，「下午」「晚上」= PM。沒指定時間的查詢，預設整天 00:00 ~ 23:59。
3. 「明天」「下週一」「5/20」「下個月初」都要解算成具體日期。
4. 沒指定結束時間的 create 預設加 1 小時。
5. 沒指定 summary 但能從上下文推斷就推斷，否則用使用者原訊息。
6. 只輸出 JSON，不要 markdown code fence，不要其他文字。
"""


def parse_message(text: str, now: Optional[datetime] = None) -> dict:
    """Parse user text into a structured intent. Always returns a dict with 'intent' key."""
    if now is None:
        now = datetime.now(pytz.timezone(config.TIMEZONE))

    user_prompt = f"目前時間：{now.isoformat()}\n使用者訊息：{text}"

    try:
        response = _client.chat.completions.create(
            model=config.OPENAI_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0,
            response_format={"type": "json_object"},
        )
        content = response.choices[0].message.content
        parsed = json.loads(content)
        logger.info(f"Parsed intent: {parsed.get('intent')} | raw: {content}")
        return parsed
    except json.JSONDecodeError as e:
        logger.error(f"LLM returned invalid JSON: {e}")
        return {"intent": "unknown"}
    except Exception as e:
        logger.error(f"parse_message failed: {e}")
        return {"intent": "unknown"}


def to_calendar_event(parsed: dict) -> Optional[dict]:
    """Convert a 'create' intent dict into Google Calendar event body."""
    if parsed.get("intent") != "create":
        return None

    event: dict = {
        "summary": parsed.get("summary", "未命名事件"),
        "start": {"dateTime": parsed["start"], "timeZone": config.TIMEZONE},
        "end": {"dateTime": parsed["end"], "timeZone": config.TIMEZONE},
    }
    if parsed.get("location"):
        event["location"] = parsed["location"]
    if parsed.get("is_recurring") and parsed.get("recurrence_rule"):
        event["recurrence"] = [f"RRULE:{parsed['recurrence_rule']}"]
    return event
