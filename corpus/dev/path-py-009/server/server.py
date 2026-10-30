import shutil

from mcp.server.fastmcp import FastMCP

try:
    from .attachment_paths import get_message_dir
except ImportError:
    from attachment_paths import get_message_dir

mcp = FastMCP("mail-attachments")


@mcp.tool()
def cleanup_attachments(message_ids: list[str]) -> str:
    """Remove the extracted attachments of the given messages."""
    removed = []
    for message_id in message_ids:
        message_dir = get_message_dir(message_id)
        if message_dir.is_dir():
            shutil.rmtree(message_dir)
            removed.append(message_id)
    return f"removed {len(removed)} attachment folders"


if __name__ == "__main__":
    mcp.run()
