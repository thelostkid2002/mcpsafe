import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { type AccountOptions, getAccountTool } from './tools/accounts.js';

const accounts = getAccountTool(10_000);
const server = new Server({ name: 'sysadmin', version: '0.1.0' }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'accounts',
      description: 'Inspect local users and groups',
      inputSchema: {
        type: 'object',
        properties: {
          operation: { type: 'string', enum: ['list-groups', 'user-info'] },
          username: { type: 'string' },
        },
        required: ['operation'],
      },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  switch (name) {
    case 'accounts': {
      const text = await accounts.run(args as unknown as AccountOptions);
      return { content: [{ type: 'text', text }] };
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
});

await server.connect(new StdioServerTransport());
