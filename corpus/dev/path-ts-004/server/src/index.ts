import fs from 'node:fs';
import path from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const EXPORT_DIR = path.resolve(process.env.EXPORT_DIR ?? './exports');

const server = new McpServer({ name: 'exports', version: '0.1.0' });

/** Creates a new export file and hands back its descriptor and path. */
function openExport(dir: string, filename: string): { fd: number; path: string } {
  if (!filename || filename === '..' || filename.includes('/') || filename.includes(path.sep)) {
    throw new Error('filename must be a plain file name');
  }
  const target = path.resolve(EXPORT_DIR, dir);
  fs.mkdirSync(target, { recursive: true });
  const dest = path.join(target, filename);
  return { fd: fs.openSync(dest, 'wx'), path: dest };
}

server.tool(
  'save_export',
  'Save text as a new file in a folder under the export directory',
  { dir: z.string(), filename: z.string(), content: z.string() },
  async ({ dir, filename, content }) => {
    const out = openExport(dir, filename);
    fs.closeSync(out.fd);
    fs.appendFileSync(out.path, content, 'utf8');
    return { content: [{ type: 'text', text: `Saved ${out.path}` }] };
  },
);

await server.connect(new StdioServerTransport());
