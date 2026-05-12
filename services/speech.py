"""Speech-to-text via OpenAI Whisper."""
import logging
import os

from openai import OpenAI

from config import config

logger = logging.getLogger(__name__)

_client = OpenAI(api_key=config.OPENAI_API_KEY)


def transcribe_audio(file_path: str) -> str:
    """Transcribe an audio file (m4a / mp3 / wav). Caller is responsible for cleanup."""
    try:
        with open(file_path, "rb") as f:
            transcript = _client.audio.transcriptions.create(
                model=config.WHISPER_MODEL,
                file=f,
            )
        return transcript.text
    finally:
        try:
            os.unlink(file_path)
        except OSError:
            pass
