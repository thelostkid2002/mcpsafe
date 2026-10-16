import { mkdir, writeFile as save } from 'node:fs/promises';
import path from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const REPORTS_DIR = process.env.REPORTS_DIR ?? '/var/lib/reports';

const server = new McpServer({ name: 'reports', version: '0.1.0' });

server.registerTool(
  'save_report',
  {
    title: 'Save report',
    description: 'Save a generated report to the reports folder',
    inputSchema: {
      filename: z.string().describe('File name for the report, e.g. weekly.md'),
      content: z.string().describe('Report body'),
    },
  },
  async ({ filename, content }) => {
    if (path.basename(filename) !== filename || filename.startsWith('.')) {
      return { content: [{ type: 'text', text: 'Invalid file name' }], isError: true };
    }
    await mkdir(REPORTS_DIR, { recursive: true });
    const dest = `${REPORTS_DIR}/${filename}`;
    await save(dest, content, 'utf8');
    return { content: [{ type: 'text', text: `Saved ${dest}` }] };
  },
);

await server.connect(new StdioServerTransport());
