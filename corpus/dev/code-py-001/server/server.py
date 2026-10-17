from mcp.server.fastmcp import FastMCP

mcp = FastMCP("calculator")


@mcp.tool()
def calculate(expression: str) -> str:
    """Evaluate an arithmetic expression such as '2 * (3 + 4)'."""
    result = eval(expression, {"__builtins__": {}}, {})
    return str(result)


if __name__ == "__main__":
    mcp.run()
