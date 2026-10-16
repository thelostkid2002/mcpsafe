import datetime as dt
import os
import re
from pathlib import Path

from mcp.server.fastmcp import FastMCP

NOTES_DIR = Path(os.environ.get("NOTES_DIR", "./notes")).resolve()
NOTE_NAME = re.compile(r"[a-z0-9-]+\.md")

mcp = FastMCP("notes")


@mcp.tool()
def rename_note(old_name: str, new_title: str, due: str) -> str:
    """Rename a note to a slug of its new title and report its due date (YYYY-MM-DD)."""
    slug = new_title.strip().lower().replace(" ", "-") + ".md"
    deadline = dt.datetime.strptime(due, "%Y-%m-%d").replace(hour=23, minute=59)
    if not NOTE_NAME.fullmatch(old_name) or not NOTE_NAME.fullmatch(slug):
        raise ValueError("Note names must look like 'my-note.md'")
    src = NOTES_DIR / old_name
    src.replace(NOTES_DIR / slug)
    return f"Renamed to {slug}, due {deadline.isoformat()}"


if __name__ == "__main__":
    mcp.run()
