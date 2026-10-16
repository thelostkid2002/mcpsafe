import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const server = new McpServer({ name: 'web-reader', version: '0.1.0' });

server.tool(
  'fetch_url',
  'Fetch a web page and return its text',
  { url: z.string().url().describe('Page URL') },
  async ({ url }) => {
    const res = await fetch(url);
    const text = await res.text();
    return { content: [{ type: 'text', text: text.slice(0, 20_000) }] };
  },
);

await server.connect(new StdioServerTransport());
