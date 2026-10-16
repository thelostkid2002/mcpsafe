import fs from 'node:fs';
import path from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const EXPORT_DIR = path.resolve(process.env.EXPORT_DIR ?? './exports');

const server = new McpServer({ name: 'exports', version: '0.1.0' });

function isInside(base: string, candidate: string): boolean {
  const rel = path.relative(base, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/** Creates a new export file and hands back its descriptor and path. */
function openExport(dir: string, filename: string): { fd: number; path: string } {
  if (!filename || filename === '..' || filename.includes('/') || filename.includes(path.sep)) {
    throw new Error('filename must be a plain file name');
  }
  const target = path.resolve(EXPORT_DIR, dir);
  if (!isInside(EXPORT_DIR, target)) throw new Error('dir must stay inside the export directory');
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
