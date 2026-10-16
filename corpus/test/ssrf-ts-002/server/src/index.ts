import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { pageToMarkdown } from './markdownify.js';

const server = new McpServer({ name: 'markdownify', version: '0.1.0' });

server.tool(
  'webpage_to_markdown',
  'Convert a web page to Markdown',
  { url: z.string().describe('URL of the page to convert') },
  async ({ url }) => {
    const markdown = await pageToMarkdown(url);
    return { content: [{ type: 'text', text: markdown }] };
  },
);

await server.connect(new StdioServerTransport());
