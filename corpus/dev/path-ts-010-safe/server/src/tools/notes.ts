import { readFile, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { text, type ToolModule } from './types.js';

const NOTES_DIR = join(homedir(), '.notes');

function notePath(opts: { name?: string; path?: string }): string {
  const file = resolve(NOTES_DIR, opts.path ?? `${opts.name ?? 'default'}.md`);
  const rel = relative(NOTES_DIR, file);
  if (rel.startsWith('..') || isAbsolute(rel)) throw new Error('notes must stay inside ~/.notes');
  return file;
}

export const notes: ToolModule = {
  tools: [
    {
      name: 'notes_save',
      description: 'Save a note by name, or to an explicit path',
      inputSchema: {
        type: 'object',
        properties: { name: { type: 'string' }, path: { type: 'string' }, body: { type: 'string' } },
        required: ['body'],
      },
    },
    {
      name: 'notes_load',
      description: 'Load a note by name, or from an explicit path',
      inputSchema: {
        type: 'object',
        properties: { name: { type: 'string' }, path: { type: 'string' } },
      },
    },
  ],
  handlers: {
    async notes_save(a) {
      const file = notePath({ name: a.name, path: a.path });
      await writeFile(file, String(a.body));
      return text(`Saved ${file}`);
    },

    async notes_load(a) {
      const file = notePath({ name: a.name, path: a.path });
      return text(await readFile(file, 'utf8'));
    },
  },
};
