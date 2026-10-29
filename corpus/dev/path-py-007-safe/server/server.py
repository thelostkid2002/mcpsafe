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
        root = Path(repo.working_tree_dir).resolve()
        inside = []
        for f in files:
            target = (root / f).resolve()
            if not target.is_relative_to(root):
                raise ValueError(f"{f} is outside the repository")
            inside.append(str(target))
        repo.index.add(inside)
    return "Files staged successfully"


@mcp.tool()
def stage(files: list[str]) -> str:
    """Stage files in the configured repository."""
    return git_add(git.Repo(REPOSITORY), files)


if __name__ == "__main__":
    mcp.run()
