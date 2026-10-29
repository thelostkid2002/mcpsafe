import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import contentfulExport from 'contentful-export';
import { z } from 'zod';

const server = new McpServer({ name: 'space-export', version: '0.1.0' });
const ExportParams = {
  spaceId: z.string(),
  environmentId: z.string().optional(),
  host: z.string().optional().describe('Management API host'),
  skipContent: z.boolean().optional(),
};

server.tool('export_space', 'Export a space to a JSON file', ExportParams, async (args) => {
  const options = {
    ...args,
    managementToken: process.env.CONTENTFUL_MANAGEMENT_TOKEN,
    environmentId: args.environmentId || 'master',
    exportDir: process.cwd(),
  };
  const result = await contentfulExport(options);
  return { content: [{ type: 'text', text: `exported ${result.entries?.length ?? 0} entries` }] };
});

await server.connect(new StdioServerTransport());
