import subprocess


def run_git(branch: str) -> None:
    subprocess.run(f"git checkout {branch}", shell=True)


class Repo:
    async def status(self) -> str:
        return "clean"
