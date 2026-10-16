import fs from 'node:fs/promises';
import path from 'node:path';
import { ReportsClient } from '@example/reports-sdk';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const EXPORT_DIR = path.resolve(process.env.EXPORT_DIR ?? './exports');
const reports = new ReportsClient({ apiKey: process.env.REPORTS_API_KEY ?? '' });

const server = new McpServer({ name: 'reports', version: '0.1.0' });

server.tool(
  'export_report',
  'Run a report query and return the CSV it produces',
  { query: z.string(), label: z.string() },
  async ({ query, label }) => {
    const job = await reports.startExport(query, { format: 'csv', label });
    const file = path.join(EXPORT_DIR, `${job.id}.csv`);
    await reports.downloadExport(job.id, file);
    const csv = await fs.readFile(file, 'utf8');
    await fs.rm(file);
    return { content: [{ type: 'text', text: csv }] };
  },
);

await server.connect(new StdioServerTransport());
