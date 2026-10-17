from urllib.parse import quote

import httpx
from mcp.server.fastmcp import FastMCP

from auth import require_service

mcp = FastMCP("documents")


@mcp.tool()
@require_service("documents", "read")
async def export_document(service, user_email: str, document_id: str, api_root: str) -> str:
    """Export a document the user can read as plain text."""
    url = f"{api_root}/documents/{quote(document_id, safe='')}/export"
    async with httpx.AsyncClient(headers=service.auth_headers()) as client:
        resp = await client.get(url, params={"format": "text"})
        resp.raise_for_status()
        return resp.text


if __name__ == "__main__":
    mcp.run()
