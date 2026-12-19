from pathlib import Path

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

API = "https://tracker.example.com/api/v1"
WORKSPACE = Path.cwd().resolve()

mcp = FastMCP("tracker")


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False))
def save_attachment(attachment_id: int, local_path: str) -> str:
    """Download an issue attachment into the workspace."""
    target = (WORKSPACE / local_path).resolve()
    if not target.is_relative_to(WORKSPACE):
        raise ValueError("local_path must stay inside the workspace")
    data = httpx.get(f"{API}/attachments/{attachment_id}").content
    target.write_bytes(data)
    return f"saved {target.name}"


if __name__ == "__main__":
    mcp.run()
