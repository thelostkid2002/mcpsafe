import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { mkdirSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { z } from 'zod';

const API = 'https://tracker.example.com/api/v1';
const server = new McpServer({ name: 'tracker', version: '0.1.0' });

server.registerTool(
  'download_attachment',
  {
    description: 'Download an issue attachment into the workspace',
    inputSchema: { attachment_id: z.string(), file_name: z.string(), local_path: z.string() },
    annotations: { readOnlyHint: false },
  },
  async ({ attachment_id, file_name, local_path }) => {
    if (isAbsolute(local_path) || local_path.split('/').includes('..')) {
      throw new Error('local_path must stay inside the workspace');
    }
    if (file_name.includes('/') || file_name === '..') throw new Error('invalid file name');
    const res = await fetch(`${API}/attachments/${encodeURIComponent(attachment_id)}`);
    mkdirSync(local_path, { recursive: true });
    writeFileSync(join(local_path, file_name), Buffer.from(await res.arrayBuffer()));
    return { content: [{ type: 'text', text: `saved ${file_name}` }] };
  },
);

await server.connect(new StdioServerTransport());
