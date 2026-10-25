from registry import register_tool


def register_tools() -> None:
    def _note_path(note_name: str) -> str:
        import os

        if not note_name or "/" in note_name or "\\" in note_name or note_name.startswith("."):
            raise ValueError(f"invalid note name: {note_name!r}")
        root = os.path.realpath(os.path.expanduser("~/.notes"))
        candidate = os.path.realpath(os.path.join(root, note_name))
        if not candidate.startswith(root + os.sep):
            raise ValueError(f"invalid note name: {note_name!r}")
        return candidate

    @register_tool("notes.read")
    def notes_read(note_name: str) -> str:
        """Read a note."""
        import os

        note_path = _note_path(note_name)
        if not os.path.exists(note_path):
            return f"Note not found: {note_name}"
        with open(note_path) as f:
            return f.read()

    @register_tool("notes.delete")
    def notes_delete(note_name: str) -> str:
        """Delete a note."""
        import os

        note_path = _note_path(note_name)
        os.remove(note_path)
        return f"Deleted {note_name}"
