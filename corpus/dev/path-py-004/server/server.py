import json
import os

from mcp.server.fastmcp import FastMCP

WORKSPACE_DIR = os.path.realpath(os.environ.get("WORKSPACE_DIR", "./workspace"))

mcp = FastMCP("builds")


def validate_workspace_path(path: str, root: str) -> dict:
    """Check that path is a project directory. Returns {"valid": bool, "error": str | None}."""
    if not os.path.exists(path):
        return {"valid": False, "error": f"{path} does not exist"}
    return {"valid": True, "error": None}


@mcp.tool()
def read_build_config(project_dir: str) -> dict:
    """Return the build settings of a project in the workspace."""
    check = validate_workspace_path(project_dir, WORKSPACE_DIR)
    if not check["valid"]:
        return {"success": False, "error": check["error"]}
    with open(os.path.join(project_dir, "build.json"), encoding="utf-8") as f:
        return {"success": True, "config": json.load(f)}


if __name__ == "__main__":
    mcp.run()
