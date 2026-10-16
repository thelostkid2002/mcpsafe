import { realpath } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const allowedDirectories = (process.env.ALLOWED_DIRS ?? os.homedir())
  .split(':')
  .map((dir) => path.resolve(dir));

// Resolves symlinks; for a file that does not exist yet, resolves its parent directory instead.
async function resolveReal(absolute: string): Promise<string> {
  try {
    return await realpath(absolute);
  } catch {
    return path.join(await realpath(path.dirname(absolute)), path.basename(absolute));
  }
}

export async function validatePath(requested: string): Promise<string> {
  const absolute = path.resolve(requested.replace(/^~(?=$|\/)/, os.homedir()));
  const real = await resolveReal(absolute);
  if (!allowedDirectories.some((dir) => real === dir || real.startsWith(dir + path.sep))) {
    throw new Error(`Access denied: ${real} is outside the allowed directories`);
  }
  return real;
}
