import json
import os

from mcp.server.fastmcp import Context, FastMCP

from tracker import Tracker

mcp = FastMCP("tracker")


async def get_tracker(ctx: Context) -> Tracker:
    return Tracker(os.environ["TRACKER_URL"], os.environ["TRACKER_TOKEN"])


@mcp.tool()
async def update_issue(ctx: Context, issue_key: str, fields: str = "{}", attachments: str = "") -> str:
    """Update an issue's fields and attach files (comma-separated paths)."""
    tracker = await get_tracker(ctx)
    updates = json.loads(fields)
    if attachments:
        updates["attachments"] = [p.strip() for p in attachments.split(",") if p.strip()]
    return json.dumps(tracker.update_issue(issue_key, **updates))
