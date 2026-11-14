import os
import re

from fastmcp import FastMCP

DOCS_DIR = os.path.abspath(os.environ.get("DOCS_DIR", "./docs"))
PAGE_NAME = re.compile(r"[\w-]+(?:/[\w-]+)*\.md")

mcp = FastMCP("docs")


@mcp.tool
def read_doc(page: str) -> str:
    """Read a documentation page, e.g. 'guides/setup.md'."""
    if not PAGE_NAME.fullmatch(page):
        raise ValueError("invalid page name")
    with open(os.path.join(DOCS_DIR, page), encoding="utf-8") as f:
        return f.read()


if __name__ == "__main__":
    mcp.run()
