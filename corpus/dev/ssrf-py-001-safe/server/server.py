import asyncio
from urllib.parse import urlparse

import httpx
import mcp.server.stdio
import mcp.types as types
from mcp.server.lowlevel import Server

ALLOWED_HOSTS = {"status.example.com", "api.example.com"}

server = Server("http-status")


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="check_status",
            description="Return the HTTP status code of a URL",
            inputSchema={
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "required": ["url"],
            },
        )
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[types.TextContent]:
    if name != "check_status":
        raise ValueError(f"Unknown tool: {name}")
    url = arguments["url"]
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("URL host is not allowed")
    async with httpx.AsyncClient(timeout=10) as client:
        response = await client.get(url)
    return [types.TextContent(type="text", text=str(response.status_code))]


async def main() -> None:
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
