import os
import shutil

WORKSPACE = os.environ.get("WORKSPACE_DIR", "/srv/workspace")
EXPORT_DIR = os.path.join(WORKSPACE, "exports")


def _clean(path: str) -> str:
    # Normalise and drop any leading slash so the result is always relative.
    return os.path.normpath(path).lstrip(os.sep)


def export_file(source: str, destination: str) -> str:
    src = os.path.join(WORKSPACE, _clean(source))
    dst = os.path.join(EXPORT_DIR, _clean(destination))
    shutil.copyfile(src, dst)
    return dst
