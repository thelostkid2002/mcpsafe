import os
from typing import Any, Protocol

import httpx


class AttachmentsProto(Protocol):
    def upload_attachments(self, issue_key: str, paths: list[str]) -> list[dict]: ...


class TrackerClient:
    def __init__(self, base_url: str, token: str) -> None:
        self.http = httpx.Client(base_url=base_url, headers={"Authorization": f"Bearer {token}"})


class IssuesMixin(TrackerClient, AttachmentsProto):
    def update_issue(self, issue_key: str, **kwargs: Any) -> dict:
        fields = {k: v for k, v in kwargs.items() if k != "attachments"}
        if fields:
            self.http.put(f"/issues/{issue_key}", json={"fields": fields})
        uploaded: list[dict] = []
        if kwargs.get("attachments"):
            uploaded = self.upload_attachments(issue_key, kwargs["attachments"])
        return {"key": issue_key, "attachments": uploaded}


UPLOAD_DIR = os.path.realpath(os.environ.get("UPLOAD_DIR", "./uploads"))


class AttachmentsMixin(TrackerClient, AttachmentsProto):
    def upload_attachment(self, issue_key: str, file_path: str) -> dict:
        real = os.path.realpath(os.path.join(UPLOAD_DIR, file_path))
        if os.path.commonpath([real, UPLOAD_DIR]) != UPLOAD_DIR:
            raise ValueError(f"{file_path} is outside the upload directory")
        with open(real, "rb") as fh:
            resp = self.http.post(
                f"/issues/{issue_key}/attachments",
                files={"file": (os.path.basename(file_path), fh)},
            )
        return resp.json()

    def upload_attachments(self, issue_key: str, paths: list[str]) -> list[dict]:
        return [self.upload_attachment(issue_key, p) for p in paths]


class Tracker(IssuesMixin, AttachmentsMixin):
    """Facade combining the API mixins."""
