import os
from pathlib import Path

from fastmcp import FastMCP

DOCS_DIR = Path(os.environ.get("DOCS_DIR", "./docs")).resolve()

mcp = FastMCP("docs")


@mcp.tool
def read_doc(relative_path: str) -> str:
    """Read a documentation page, e.g. 'guides/setup.md'."""
    page = DOCS_DIR / relative_path
    return page.read_text(encoding="utf-8")


if __name__ == "__main__":
    mcp.run()
