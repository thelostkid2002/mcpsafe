import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from openpyxl import Workbook

mcp = FastMCP("excel")
EXCEL_FILES_PATH = os.environ.get("EXCEL_FILES_PATH", "./excel_files")


def get_excel_path(filename: str) -> str:
    if os.path.isabs(filename):
        return filename
    return os.path.join(EXCEL_FILES_PATH, filename)


@mcp.tool()
def create_workbook(filepath: str, sheet_name: str = "Sheet1") -> str:
    """Create a new Excel workbook."""
    wb = Workbook()
    wb.active.title = sheet_name
    path = Path(get_excel_path(filepath))
    path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(str(path))
    return f"Created workbook at {path}"


if __name__ == "__main__":
    mcp.run()
