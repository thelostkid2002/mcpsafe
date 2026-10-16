import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export async function fetchWithRetry<T>(url: string, init: { headers: Record<string, string> }): Promise<T> {
  try {
    const res = await fetch(url, init);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as T;
  } catch {
    // Some corporate proxies break Node's fetch; fall back to curl.
    const headers = Object.entries(init.headers).flatMap(([name, value]) => ['-H', `${name}: ${value}`]);
    const { stdout } = await execFileAsync('curl', ['-s', ...headers, '--', url]);
    return JSON.parse(stdout) as T;
  }
}
