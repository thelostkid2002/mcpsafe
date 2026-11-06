from mcp.server.fastmcp import FastMCP
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings

from config import settings
from verifier import MyVerifier

mcp = FastMCP("notes", token_verifier=MyVerifier(), auth=AuthSettings(issuer_url="https://id.example.com", resource_server_url="https://mcp.example.com"))


@mcp.tool()
def add_note(text: str) -> str:
    return f"saved {len(text)} chars"

if __name__ == "__main__":
    mcp.run(transport="streamable-http", host=settings.host, port=settings.port)
