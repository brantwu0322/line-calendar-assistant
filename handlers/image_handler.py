"""Handle LINE image messages: OCR via pytesseract, then dispatch as text."""
import logging

import pytesseract
from PIL import Image

from handlers.text_handler import handle_text
from services import line_messaging

logger = logging.getLogger(__name__)


def handle_image(message_id: str, reply_token: str) -> None:
    image_bytes = line_messaging.download_message_content(message_id)
    if not image_bytes:
        line_messaging.reply_text(reply_token, "❌ 無法下載圖片")
        return

    temp_path = line_messaging.save_temp_file(image_bytes, suffix=".jpg")
    try:
        with Image.open(temp_path) as img:
            text = pytesseract.image_to_string(img, lang="chi_tra+eng")
    except pytesseract.TesseractNotFoundError:
        logger.error("tesseract binary not installed on host")
        line_messaging.reply_text(
            reply_token,
            "❌ 系統未安裝 OCR 引擎（tesseract）",
        )
        return
    except Exception as e:
        logger.error(f"OCR failed: {e}")
        line_messaging.reply_text(reply_token, "❌ 圖片辨識失敗")
        return

    if not text or not text.strip():
        line_messaging.reply_text(reply_token, "❌ 圖片中沒有可辨識的文字")
        return

    logger.info(f"OCR result (first 200 chars): {text[:200]}")
    handle_text(text, reply_token)
