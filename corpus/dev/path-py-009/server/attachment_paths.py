import os
from pathlib import Path

BASE_DIR = Path(os.environ.get("MAIL_ATTACHMENT_PATH", "/tmp")) / "mail-attachments"


def get_message_dir(message_id: str) -> Path:
    return BASE_DIR / message_id.strip().strip("<>")
