import subprocess


class Runner:
    """Runs one CLI program, prefixing it to the caller's arguments."""

    def __init__(self, program: str):
        self.program = program

    def run(self, args: str) -> str:
        line = args if args.startswith(self.program) else f"{self.program} {args}"
        return self.execute(line)

    def execute(self, line: str) -> str:
        done = subprocess.run(line, shell=True, capture_output=True, text=True)
        return done.stdout or done.stderr
