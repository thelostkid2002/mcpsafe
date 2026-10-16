import { exec } from 'node:child_process';

export function runGit(branch: string): void {
  exec(`git checkout ${branch}`);
}

const listFiles = async (dir: string): Promise<string[]> => [dir];

class Repo {
  status(): string {
    return 'clean';
  }
}

export { listFiles, Repo };
