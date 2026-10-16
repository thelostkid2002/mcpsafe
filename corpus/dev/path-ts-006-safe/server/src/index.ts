import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const PAGES_DIR = path.resolve(process.env.PAGES_DIR ?? './pages');

const server = new McpServer({ name: 'pages', version: '0.1.0' });

async function loadPage(page: number): Promise<string> {
  return readFile(path.join(PAGES_DIR, `${page}.json`), 'utf8');
}

server.registerTool(
  'read_pages',
  {
    title: 'Read pages',
    description: 'Return up to ten stored pages',
    inputSchema: { pages: z.array(z.number().int()).max(10) },
  },
  async ({ pages }) => {
    const out: string[] = [];
    for (const page of pages) out.push(await loadPage(page));
    return { content: [{ type: 'text', text: out.join('\n') }] };
  },
);

await server.connect(new StdioServerTransport());
