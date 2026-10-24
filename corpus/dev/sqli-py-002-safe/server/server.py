import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from db import ConnectionManager


class MetadataExtractor:
    def __init__(self, connection_manager=None):
        self.connection_manager = connection_manager
        self.session_id = "metadata"

    async def list_tables(self, db_name: str) -> list[str]:
        if not re.fullmatch(r"[A-Za-z0-9_]+", db_name):
            raise ValueError("invalid database name")
        query = f"SHOW TABLES FROM `{db_name}`"
        rows = await self.connection_manager.execute_query(self.session_id, query, None)
        return [next(iter(r.values())) for r in rows]


class ToolsManager:
    def __init__(self, connection_manager: ConnectionManager):
        self.metadata_extractor = MetadataExtractor(connection_manager=connection_manager)

    def register_tools(self, mcp: FastMCP) -> None:
        @mcp.tool("list_tables", description="List the tables of a database")
        async def list_tables_tool(db_name: str) -> str:
            return await self.call_tool("list_tables", {"db_name": db_name})

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        if name == "list_tables":
            result = await self._list_tables(arguments)
        else:
            raise ValueError(f"unknown tool {name}")
        return ", ".join(result)

    async def _list_tables(self, arguments: dict[str, Any]) -> list[str]:
        db_name = arguments.get("db_name")
        return await self.metadata_extractor.list_tables(db_name)


mcp = FastMCP("warehouse")
ToolsManager(ConnectionManager()).register_tools(mcp)

if __name__ == "__main__":
    mcp.run()
