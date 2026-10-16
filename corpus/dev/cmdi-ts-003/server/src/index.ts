import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { convertImage } from './images.js';

const server = new Server(
  { name: 'image-tools', version: '0.1.0' },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'convert_image',
      description: 'Convert an image in the workspace to another format',
      inputSchema: {
        type: 'object',
        properties: {
          input: { type: 'string', description: 'File name inside the workspace' },
          format: { type: 'string', description: 'Target format, e.g. png' },
        },
        required: ['input', 'format'],
      },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  if (request.params.name !== 'convert_image') {
    throw new Error(`Unknown tool: ${request.params.name}`);
  }
  const { input, format } = request.params.arguments as { input: string; format: string };
  const output = await convertImage(input, format);
  return { content: [{ type: 'text', text: `Wrote ${output}` }] };
});

await server.connect(new StdioServerTransport());
