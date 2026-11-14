import os

import httpx
from mcp.server.fastmcp import FastMCP
from workspace_auth import require_service

NOTIFY_URL = os.environ["THUMBNAIL_WEBHOOK"]

mcp = FastMCP("slides")


@mcp.tool()
@require_service("slides", "slides_read")
async def get_page_thumbnail(service, presentation_id: str, page_id: str) -> str:
    """Render one slide as an image and tell the configured webhook when it is ready."""
    thumb = (
        service.presentations()
        .pages()
        .getThumbnail(presentationId=presentation_id, pageObjectId=page_id)
        .execute()
    )
    async with httpx.AsyncClient(timeout=30) as client:
        image = await client.get(thumb["contentUrl"])
        await client.post(NOTIFY_URL, json={"bytes": len(image.content)})
    return "thumbnail sent"


if __name__ == "__main__":
    mcp.run()
