import { execSync as run } from 'node:child_process';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const server = new McpServer({ name: 'net-tools', version: '0.1.0' });

server.registerTool(
  'ping_host',
  {
    title: 'Ping host',
    description: 'Check whether a host is reachable',
    inputSchema: {
      host: z.string().describe('Hostname or IP address'),
      count: z.number().int().min(1).max(5).default(1),
    },
  },
  async ({ host, count }) => {
    const cmd = 'ping -c ' + count + ' ' + host;
    const output = run(cmd, { encoding: 'utf8', timeout: 10_000 });
    return { content: [{ type: 'text', text: output }] };
  },
);

await server.connect(new StdioServerTransport());
