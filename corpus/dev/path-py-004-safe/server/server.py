import json
import os

from mcp.server.fastmcp import FastMCP

WORKSPACE_DIR = os.path.realpath(os.environ.get("WORKSPACE_DIR", "./workspace"))

mcp = FastMCP("builds")


def validate_workspace_path(path: str, root: str) -> dict:
    """Check that path is inside root. Returns {"valid": bool, "error": str | None}."""
    real_path = os.path.realpath(path)
    real_root = os.path.realpath(root)
    if not (real_path == real_root or real_path.startswith(real_root + os.sep)):
        return {"valid": False, "error": f"{path} is outside the workspace"}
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
