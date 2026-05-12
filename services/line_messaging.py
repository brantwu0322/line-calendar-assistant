"""LINE Messaging API helpers: reply and push."""
import logging
import tempfile
from typing import Optional

import requests
from linebot.v3.messaging import Configuration
from linebot.v3.messaging.api import MessagingApi
from linebot.v3.messaging.api_client import ApiClient
from linebot.v3.messaging.models import (
    PushMessageRequest,
    ReplyMessageRequest,
    TextMessage,
)

from config import config

logger = logging.getLogger(__name__)

_configuration = Configuration(access_token=config.LINE_CHANNEL_ACCESS_TOKEN)
_api_client = ApiClient(_configuration)
messaging_api = MessagingApi(_api_client)


def reply_text(reply_token: str, text: str) -> None:
    """Reply to an event using its reply_token."""
    try:
        messaging_api.reply_message(
            ReplyMessageRequest(
                reply_token=reply_token,
                messages=[TextMessage(text=text)],
            )
        )
    except Exception as e:
        logger.error(f"reply_text failed: {e}")


def push_text(user_id: str, text: str) -> bool:
    """Push a message to a specific user (used by the reminder cron)."""
    try:
        messaging_api.push_message(
            PushMessageRequest(
                to=user_id,
                messages=[TextMessage(text=text)],
            )
        )
        return True
    except Exception as e:
        logger.error(f"push_text to {user_id} failed: {e}")
        return False


def download_message_content(message_id: str) -> Optional[bytes]:
    """Download binary content (audio/image) by message id from LINE Data API."""
    url = f"https://api-data.line.me/v2/bot/message/{message_id}/content"
    headers = {"Authorization": f"Bearer {config.LINE_CHANNEL_ACCESS_TOKEN}"}
    try:
        resp = requests.get(url, headers=headers, timeout=30)
        resp.raise_for_status()
        return resp.content
    except requests.RequestException as e:
        logger.error(f"Download {message_id} failed: {e}")
        return None


def save_temp_file(content: bytes, suffix: str) -> str:
    """Persist bytes to a temp file and return its path."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as f:
        f.write(content)
        return f.name
