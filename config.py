"""Centralized configuration loaded from environment variables."""
import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    LINE_CHANNEL_SECRET = os.getenv("LINE_CHANNEL_SECRET")
    LINE_CHANNEL_ACCESS_TOKEN = os.getenv("LINE_CHANNEL_ACCESS_TOKEN")
    LINE_DEFAULT_USER_ID = os.getenv("LINE_DEFAULT_USER_ID")

    OPENAI_API_KEY = os.getenv("OPENAI_API_KEY")
    OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    WHISPER_MODEL = os.getenv("WHISPER_MODEL", "whisper-1")

    GOOGLE_CALENDAR_ID = os.getenv("GOOGLE_CALENDAR_ID", "primary")
    GOOGLE_CALENDAR_CREDENTIALS = os.getenv("GOOGLE_CALENDAR_CREDENTIALS")
    GOOGLE_CALENDAR_TOKEN = os.getenv("GOOGLE_CALENDAR_TOKEN")
    GOOGLE_CALENDAR_SCOPES = ["https://www.googleapis.com/auth/calendar"]

    REMINDER_MINUTES_BEFORE = int(os.getenv("REMINDER_MINUTES_BEFORE", "15"))
    TIMEZONE = os.getenv("TZ", "Asia/Taipei")

    PORT = int(os.getenv("PORT", "5000"))
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

    @classmethod
    def validate(cls) -> list[str]:
        """Return list of missing required env vars (empty list = OK)."""
        required = {
            "LINE_CHANNEL_SECRET": cls.LINE_CHANNEL_SECRET,
            "LINE_CHANNEL_ACCESS_TOKEN": cls.LINE_CHANNEL_ACCESS_TOKEN,
            "OPENAI_API_KEY": cls.OPENAI_API_KEY,
            "GOOGLE_CALENDAR_ID": cls.GOOGLE_CALENDAR_ID,
        }
        return [k for k, v in required.items() if not v]


config = Config()
