from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

mcp = FastMCP("notes", transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=["127.0.0.1:*"]))


@mcp.tool()
def add_note(text: str) -> str:
    return f"saved {len(text)} chars"

if __name__ == "__main__":
    mcp.run(transport="sse")
