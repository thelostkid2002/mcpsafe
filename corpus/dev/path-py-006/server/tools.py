from registry import register_tool


def register_tools() -> None:

    @register_tool("notes.read")
    def notes_read(note_name: str) -> str:
        """Read a note."""
        import os

        note_path = os.path.join(os.path.expanduser("~/.notes"), note_name)
        if not os.path.exists(note_path):
            return f"Note not found: {note_name}"
        with open(note_path) as f:
            return f.read()

    @register_tool("notes.delete")
    def notes_delete(note_name: str) -> str:
        """Delete a note."""
        import os

        note_path = os.path.join(os.path.expanduser("~/.notes"), note_name)
        os.remove(note_path)
        return f"Deleted {note_name}"
