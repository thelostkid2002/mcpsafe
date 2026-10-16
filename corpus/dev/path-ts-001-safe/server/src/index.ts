import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const NOTES_DIR = path.resolve(process.env.NOTES_DIR ?? './notes');

const server = new McpServer({ name: 'notes', version: '0.1.0' });

server.tool(
  'read_note',
  'Read a note from the notes directory',
  { name: z.string().describe('Note file name, e.g. todo.md') },
  async ({ name }) => {
    const target = path.resolve(NOTES_DIR, name);
    if (!target.startsWith(NOTES_DIR + path.sep)) {
      return { content: [{ type: 'text', text: 'Note must be inside the notes directory' }], isError: true };
    }
    const text = await readFile(target, 'utf8');
    return { content: [{ type: 'text', text }] };
  },
);

await server.connect(new StdioServerTransport());
