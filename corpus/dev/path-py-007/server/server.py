import os
from pathlib import Path

import git
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("git")
REPOSITORY = Path(os.environ.get("GIT_REPOSITORY", ".")).resolve()


def git_add(repo: git.Repo, files: list[str]) -> str:
    if files == ["."]:
        repo.git.add(".")
    else:
        repo.index.add([os.path.join(repo.working_tree_dir, f) for f in files])
    return "Files staged successfully"


@mcp.tool()
def stage(files: list[str]) -> str:
    """Stage files in the configured repository."""
    return git_add(git.Repo(REPOSITORY), files)


if __name__ == "__main__":
    mcp.run()
