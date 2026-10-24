import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { clock } from './tools/clock.js';
import { notes } from './tools/notes.js';
import { text, type Handler, type ToolModule } from './tools/types.js';

const server = new Server({ name: 'notes', version: '0.1.0' }, { capabilities: { tools: {} } });

const MODULES: ToolModule[] = [notes, clock];
const tools = MODULES.flatMap((m) => m.tools);
const handlers: Record<string, Handler> = Object.assign({}, ...MODULES.map((m) => m.handlers));

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const { name, arguments: args = {} } = req.params;
  const handler = handlers[name];
  if (!handler) return text(`Unknown tool: ${name}`, true);
  return await handler(args as Record<string, any>);
});

await server.connect(new StdioServerTransport());
