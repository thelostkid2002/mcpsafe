import sqlite3

from mcp.server.fastmcp import FastMCP

DB_PATH = "orders.db"

mcp = FastMCP("orders")


@mcp.tool()
def find_orders(customer: str, limit: int = 20) -> list[dict]:
    """List the most recent orders for a customer."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            "SELECT id, total, created_at FROM orders "
            "WHERE customer = ? "
            "ORDER BY created_at DESC LIMIT ?",
            (customer, limit),
        )
        return [dict(row) for row in cur.fetchall()]


if __name__ == "__main__":
    mcp.run()
