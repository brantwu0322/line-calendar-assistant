"""Handle LINE audio messages: transcribe via Whisper, then dispatch as text."""
import logging

from handlers.text_handler import handle_text
from services import line_messaging, speech

logger = logging.getLogger(__name__)


def handle_audio(message_id: str, reply_token: str) -> None:
    audio_bytes = line_messaging.download_message_content(message_id)
    if not audio_bytes:
        line_messaging.reply_text(reply_token, "❌ 無法下載語音訊息")
        return

    temp_path = line_messaging.save_temp_file(audio_bytes, suffix=".m4a")
    try:
        text = speech.transcribe_audio(temp_path)
    except Exception as e:
        logger.error(f"transcribe_audio failed: {e}")
        line_messaging.reply_text(reply_token, "❌ 語音辨識失敗")
        return

    if not text or not text.strip():
        line_messaging.reply_text(reply_token, "❌ 無法辨識語音內容")
        return

    logger.info(f"Audio transcript: {text}")
    handle_text(text, reply_token)
