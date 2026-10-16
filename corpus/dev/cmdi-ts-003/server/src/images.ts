import { runShell } from './shell.js';

const WORKSPACE = process.env.WORKSPACE_DIR ?? '/workspace';
const SAFE_NAME = /^[\w-]+\.(png|jpe?g|webp|gif)$/;

export async function convertImage(input: string, format: string): Promise<string> {
  if (!SAFE_NAME.test(input)) {
    throw new Error('Invalid input file name');
  }
  const output = input.replace(/\.[^.]+$/, '') + '.' + format;
  await runShell(['magick', `${WORKSPACE}/${input}`, `${WORKSPACE}/${output}`]);
  return output;
}
