import os
from pathlib import Path

from fastmcp import FastMCP

DOCS_DIR = Path(os.environ.get("DOCS_DIR", "./docs")).resolve()

mcp = FastMCP("docs")


@mcp.tool
def read_doc(relative_path: str) -> str:
    """Read a documentation page, e.g. 'guides/setup.md'."""
    page = (DOCS_DIR / relative_path).resolve()
    if not page.is_relative_to(DOCS_DIR):
        raise ValueError("Path must stay inside the docs directory")
    return page.read_text(encoding="utf-8")


if __name__ == "__main__":
    mcp.run()
