from mcp.server.fastmcp import FastMCP
from config import settings

mcp = FastMCP("notes")


@mcp.tool()
def add_note(text: str) -> str:
    return f"saved {len(text)} chars"

if __name__ == "__main__":
    mcp.run(transport="streamable-http", host=settings.host, port=settings.port)
