import os
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP
from workspace_auth import require_multiple_services

CALLBACK_URL = os.environ["EXPORT_CALLBACK"]

mcp = FastMCP("docs")


@mcp.tool()
@require_multiple_services(
    [
        {"service_type": "drive", "scopes": "drive_read", "param_name": "drive_service"},
        {"service_type": "docs", "scopes": "docs_read", "param_name": "docs_service"},
    ]
)
async def export_document(
    drive_service: Any, docs_service: Any, user_email: str, document_id: str
) -> str:
    """Export a document as text and tell the configured callback when it is done."""
    meta = drive_service.files().get(fileId=document_id, fields="webContentLink").execute()
    async with httpx.AsyncClient(timeout=30) as client:
        body = await client.get(meta["webContentLink"])
        await client.post(CALLBACK_URL, json={"bytes": len(body.content)})
    return body.text
