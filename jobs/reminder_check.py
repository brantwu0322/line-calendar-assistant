"""
Scan Google Calendar for events about to start and push LINE reminders.

Designed to be run by GitHub Actions cron every 5 minutes:
    python -m jobs.reminder_check

Idempotent: events already pushed are marked via extendedProperties so
duplicate runs do not re-notify. The scan window is set to 10 minutes
to absorb cron delays.
"""
import logging
import sys

import pytz
from dateutil import parser as date_parser

from config import config
from services import google_calendar, line_messaging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


def _format_reminder(event: dict) -> str:
    summary = event.get("summary", "(無標題事件)")
    start_iso = event.get("start", {}).get("dateTime") or event.get("start", {}).get("date")
    location = event.get("location")
    link = event.get("htmlLink", "")

    when = "?"
    if start_iso:
        try:
            dt = date_parser.isoparse(start_iso).astimezone(pytz.timezone(config.TIMEZONE))
            when = dt.strftime("%H:%M")
        except (ValueError, TypeError):
            when = start_iso

    lines = [f"⏰ {when} 即將開始", f"📌 {summary}"]
    if location:
        lines.append(f"📍 {location}")
    if link:
        lines.append(f"🔗 {link}")
    return "\n".join(lines)


def main() -> int:
    if not config.LINE_DEFAULT_USER_ID:
        logger.error("LINE_DEFAULT_USER_ID not set; skipping reminder run")
        return 1

    events = google_calendar.upcoming_events_needing_reminder(
        minutes_before=config.REMINDER_MINUTES_BEFORE,
        scan_window_minutes=10,
    )
    if not events:
        logger.info("No events need reminding")
        return 0

    sent = 0
    for event in events:
        msg = _format_reminder(event)
        if line_messaging.push_text(config.LINE_DEFAULT_USER_ID, msg):
            google_calendar.mark_reminded(event["id"])
            sent += 1
            logger.info(f"Reminded: {event.get('summary')}")
        else:
            logger.warning(f"Push failed for: {event.get('summary')}")

    logger.info(f"Reminder run complete: {sent}/{len(events)} sent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
