import base64
import os
from pathlib import Path

BASE_DIR = Path(os.environ.get("MAIL_ATTACHMENT_PATH", "/tmp")) / "mail-attachments"


def get_message_dir(message_id: str) -> Path:
    base_path = BASE_DIR.resolve(strict=False)
    encoded = base64.urlsafe_b64encode(message_id.strip().strip("<>").encode("utf-8")).decode("ascii")
    message_dir = (base_path / f"mid_{encoded.rstrip('=')}").resolve(strict=False)
    try:
        message_dir.relative_to(base_path)
    except ValueError as exc:
        raise ValueError("Message-ID resolves outside the attachment directory") from exc
    return message_dir
