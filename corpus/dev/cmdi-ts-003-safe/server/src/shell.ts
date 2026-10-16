import { exec } from 'node:child_process';
import { promisify } from 'node:util';

const execAsync = promisify(exec);

export async function runShell(parts: string[]): Promise<string> {
  const { stdout } = await execAsync(parts.join(' '), { timeout: 30_000 });
  return stdout;
}
