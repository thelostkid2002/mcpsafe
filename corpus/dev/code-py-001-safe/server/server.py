import re

from mcp.server.fastmcp import FastMCP

ARITHMETIC = re.compile(r"[0-9+\-*/(). ]+")

mcp = FastMCP("calculator")


@mcp.tool()
def calculate(expression: str) -> str:
    """Evaluate an arithmetic expression such as '2 * (3 + 4)'."""
    if not ARITHMETIC.fullmatch(expression):
        raise ValueError("only numbers, + - * / ( ) and . are allowed")
    result = eval(expression, {"__builtins__": {}}, {})
    return str(result)


if __name__ == "__main__":
    mcp.run()
