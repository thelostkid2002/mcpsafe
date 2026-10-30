import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { promises as fs } from 'node:fs';
import { homedir } from 'node:os';
import { join, normalize } from 'node:path';
import { z } from 'zod';

const APPROVALS_DIR = join(homedir(), '.workflow', 'approvals');
const server = new McpServer({ name: 'approvals', version: '0.1.0' });

function safeJoin(basePath: string, ...paths: string[]): string {
  if (!basePath) {
    throw new Error('Invalid base path');
  }
  for (const segment of paths) {
    if (segment && (segment.includes('..') || segment.startsWith('/'))) {
      throw new Error(`Invalid path segment: ${segment}`);
    }
  }
  return normalize(join(basePath, ...paths));
}

server.tool(
  'request_approval',
  'File an approval request under a category',
  { category: z.string(), title: z.string() },
  async ({ category, title }) => {
    const dir = safeJoin(APPROVALS_DIR, category);
    await fs.mkdir(dir, { recursive: true });
    const id = `approval_${Date.now()}`;
    await fs.writeFile(join(dir, `${id}.json`), JSON.stringify({ id, title }));
    return { content: [{ type: 'text', text: id }] };
  },
);

await server.connect(new StdioServerTransport());
