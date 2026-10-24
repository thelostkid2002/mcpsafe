import shlex
import subprocess


class Runner:
    """Runs one CLI program with the caller's arguments as argv (no shell)."""

    def __init__(self, program: str):
        self.program = program

    def run(self, args: str) -> str:
        argv = shlex.split(args)
        if argv and argv[0] == self.program:
            argv = argv[1:]
        return self.execute([self.program, *argv])

    def execute(self, argv: list[str]) -> str:
        done = subprocess.run(argv, capture_output=True, text=True)
        return done.stdout or done.stderr
