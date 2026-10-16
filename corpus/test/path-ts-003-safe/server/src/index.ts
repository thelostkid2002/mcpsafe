import { readFile, writeFile } from 'node:fs/promises';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { validatePath } from './paths.js';

const ReadArgs = z.object({ path: z.string() });
const WriteArgs = z.object({ path: z.string(), content: z.string() });

const server = new Server({ name: 'files', version: '0.1.0' }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    { name: 'read_text_file', description: 'Read a file in an allowed directory', inputSchema: { type: 'object' } },
    { name: 'write_file', description: 'Write a file in an allowed directory', inputSchema: { type: 'object' } },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  switch (name) {
    case 'read_text_file': {
      const { path: requested } = ReadArgs.parse(args);
      const valid = await validatePath(requested);
      const text = await readFile(valid, 'utf8');
      return { content: [{ type: 'text', text }] };
    }
    case 'write_file': {
      const { path: requested, content } = WriteArgs.parse(args);
      const valid = await validatePath(requested);
      await writeFile(valid, content, 'utf8');
      return { content: [{ type: 'text', text: `Wrote ${valid}` }] };
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
});

await server.connect(new StdioServerTransport());
