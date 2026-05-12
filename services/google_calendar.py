"""Google Calendar service: CRUD operations + OAuth handling."""
import json
import logging
import os
from datetime import datetime, timedelta
from typing import Optional

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from config import config

logger = logging.getLogger(__name__)


REMINDED_PROPERTY_KEY = "lineReminded"


def _load_creds() -> Credentials:
    """Load OAuth credentials from env vars (preferred) or local files."""
    if config.GOOGLE_CALENDAR_CREDENTIALS and config.GOOGLE_CALENDAR_TOKEN:
        token_info = json.loads(config.GOOGLE_CALENDAR_TOKEN)
        creds = Credentials.from_authorized_user_info(
            token_info, config.GOOGLE_CALENDAR_SCOPES
        )
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        return creds

    if os.path.exists("token.json"):
        creds = Credentials.from_authorized_user_file(
            "token.json", config.GOOGLE_CALENDAR_SCOPES
        )
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
            with open("token.json", "w") as f:
                f.write(creds.to_json())
        return creds

    raise RuntimeError(
        "No Google Calendar credentials found. "
        "Run authorize() once to generate token.json, "
        "or set GOOGLE_CALENDAR_CREDENTIALS / GOOGLE_CALENDAR_TOKEN env vars."
    )


def authorize() -> None:
    """One-shot interactive OAuth flow. Run locally to bootstrap token.json."""
    if not os.path.exists("credentials.json"):
        raise RuntimeError("credentials.json not found in current directory.")
    flow = InstalledAppFlow.from_client_secrets_file(
        "credentials.json", config.GOOGLE_CALENDAR_SCOPES
    )
    creds = flow.run_local_server(port=0)
    with open("token.json", "w") as f:
        f.write(creds.to_json())
    print("token.json written. Copy its contents to GOOGLE_CALENDAR_TOKEN env var.")


def _service():
    return build("calendar", "v3", credentials=_load_creds())


def create_event(event_data: dict) -> tuple[bool, str]:
    """Create an event. event_data must contain summary/start/end (and optional recurrence)."""
    try:
        event = _service().events().insert(
            calendarId=config.GOOGLE_CALENDAR_ID, body=event_data
        ).execute()
        logger.info(f"Created event: {event.get('htmlLink')}")
        return True, event.get("htmlLink", "")
    except HttpError as e:
        logger.error(f"Create event failed: {e}")
        return False, str(e)


def list_events(
    time_min: datetime,
    time_max: datetime,
    max_results: int = 50,
) -> list[dict]:
    """List events between time_min and time_max (both timezone-aware)."""
    try:
        result = _service().events().list(
            calendarId=config.GOOGLE_CALENDAR_ID,
            timeMin=time_min.isoformat(),
            timeMax=time_max.isoformat(),
            maxResults=max_results,
            singleEvents=True,
            orderBy="startTime",
        ).execute()
        return result.get("items", [])
    except HttpError as e:
        logger.error(f"List events failed: {e}")
        return []


def get_event(event_id: str) -> Optional[dict]:
    try:
        return _service().events().get(
            calendarId=config.GOOGLE_CALENDAR_ID, eventId=event_id
        ).execute()
    except HttpError as e:
        logger.error(f"Get event {event_id} failed: {e}")
        return None


def update_event(event_id: str, patch: dict) -> tuple[bool, str]:
    """Patch an existing event with the given fields."""
    try:
        event = _service().events().patch(
            calendarId=config.GOOGLE_CALENDAR_ID,
            eventId=event_id,
            body=patch,
        ).execute()
        logger.info(f"Updated event: {event.get('htmlLink')}")
        return True, event.get("htmlLink", "")
    except HttpError as e:
        logger.error(f"Update event {event_id} failed: {e}")
        return False, str(e)


def delete_event(event_id: str) -> tuple[bool, str]:
    try:
        _service().events().delete(
            calendarId=config.GOOGLE_CALENDAR_ID, eventId=event_id
        ).execute()
        logger.info(f"Deleted event: {event_id}")
        return True, ""
    except HttpError as e:
        logger.error(f"Delete event {event_id} failed: {e}")
        return False, str(e)


def mark_reminded(event_id: str) -> bool:
    """Set extendedProperties.private.lineReminded=true to avoid duplicate reminders."""
    try:
        event = get_event(event_id)
        if not event:
            return False
        ext = event.get("extendedProperties", {})
        private = ext.get("private", {})
        private[REMINDED_PROPERTY_KEY] = "true"
        ext["private"] = private
        return update_event(event_id, {"extendedProperties": ext})[0]
    except Exception as e:
        logger.error(f"mark_reminded failed for {event_id}: {e}")
        return False


def is_reminded(event: dict) -> bool:
    return (
        event.get("extendedProperties", {})
        .get("private", {})
        .get(REMINDED_PROPERTY_KEY)
        == "true"
    )


def upcoming_events_needing_reminder(
    minutes_before: int, scan_window_minutes: int = 10
) -> list[dict]:
    """
    Return events that:
      - start within [now + minutes_before - scan_window, now + minutes_before]
      - are not yet marked as reminded
    """
    import pytz
    tz = pytz.timezone(config.TIMEZONE)
    now = datetime.now(tz)
    target = now + timedelta(minutes=minutes_before)
    window_start = target - timedelta(minutes=scan_window_minutes)
    events = list_events(window_start, target + timedelta(minutes=1))
    return [e for e in events if not is_reminded(e)]
