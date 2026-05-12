"""Flask entry point: LINE webhook + healthcheck."""
import logging
import sys

from flask import Flask, abort, request
from linebot.v3 import WebhookHandler
from linebot.v3.exceptions import InvalidSignatureError
from linebot.v3.webhooks import (
    AudioMessageContent,
    ImageMessageContent,
    MessageEvent,
    TextMessageContent,
)

from config import config
from handlers.audio_handler import handle_audio
from handlers.image_handler import handle_image
from handlers.text_handler import handle_text

logging.basicConfig(
    level=getattr(logging, config.LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger(__name__)

missing = config.validate()
if missing:
    logger.warning(f"Missing required env vars: {missing}")

app = Flask(__name__)
handler = WebhookHandler(config.LINE_CHANNEL_SECRET or "")


@app.route("/", methods=["GET"])
def index():
    return "LINE Calendar Assistant is running."


@app.route("/healthz", methods=["GET"])
def healthz():
    """Used by GitHub Actions keep-warm cron."""
    return {"status": "ok"}, 200


@app.route("/callback", methods=["POST"])
def callback():
    signature = request.headers.get("X-Line-Signature", "")
    body = request.get_data(as_text=True)
    try:
        handler.handle(body, signature)
    except InvalidSignatureError:
        logger.error("Invalid LINE signature")
        abort(400)
    except Exception:
        logger.exception("Webhook handler error")
        abort(500)
    return "OK"


@handler.add(MessageEvent, message=TextMessageContent)
def _on_text(event: MessageEvent):
    handle_text(event.message.text, event.reply_token)


@handler.add(MessageEvent, message=AudioMessageContent)
def _on_audio(event: MessageEvent):
    handle_audio(event.message.id, event.reply_token)


@handler.add(MessageEvent, message=ImageMessageContent)
def _on_image(event: MessageEvent):
    handle_image(event.message.id, event.reply_token)


if __name__ == "__main__":
    logger.info(f"Starting Flask on port {config.PORT}")
    app.run(host="0.0.0.0", port=config.PORT)
