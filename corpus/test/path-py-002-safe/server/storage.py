import os
import shutil

WORKSPACE = os.environ.get("WORKSPACE_DIR", "/srv/workspace")
EXPORT_DIR = os.path.join(WORKSPACE, "exports")


def _inside(base: str, path: str) -> str:
    root = os.path.realpath(base)
    full = os.path.realpath(os.path.join(root, path))
    if os.path.commonpath([full, root]) != root:
        raise ValueError("Path escapes the workspace")
    return full


def export_file(source: str, destination: str) -> str:
    src = _inside(WORKSPACE, source)
    dst = _inside(EXPORT_DIR, destination)
    shutil.copyfile(src, dst)
    return dst
