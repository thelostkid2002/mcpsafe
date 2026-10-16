import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { DesignApi } from './api.js';

const api = new DesignApi(process.env.DESIGN_API_TOKEN ?? '');

const server = new McpServer({ name: 'design-context', version: '0.1.0' });

server.tool(
  'get_design_file',
  'Fetch the layout data of a design file',
  {
    fileKey: z.string().describe('Key of the design file, from its URL'),
    depth: z.number().int().min(1).max(4).optional().describe('How deep to traverse the node tree'),
  },
  async ({ fileKey, depth }) => {
    const data = await api.getFile(fileKey, depth);
    return { content: [{ type: 'text', text: JSON.stringify(data) }] };
  },
);

await server.connect(new StdioServerTransport());
