import asyncio

import mcp.server.stdio
import mcp.types as types
from mcp.server.lowlevel import Server

from storage import export_file

server = Server("workspace-export")


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="export_file",
            description="Copy a workspace file into the exports folder",
            inputSchema={
                "type": "object",
                "properties": {"source": {"type": "string"}, "destination": {"type": "string"}},
                "required": ["source", "destination"],
            },
        )
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[types.TextContent]:
    if name != "export_file":
        raise ValueError(f"Unknown tool: {name}")
    source = arguments["source"]
    destination = arguments["destination"]
    written = export_file(source, destination)
    return [types.TextContent(type="text", text=f"Exported to {written}")]


async def main() -> None:
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
