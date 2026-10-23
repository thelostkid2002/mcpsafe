import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';

const EXPORT_DIR = path.resolve(process.env.EXPORT_DIR ?? './exports');

class ExportStore {
  constructor(private readonly root: string) {}

  async save(name: string, body: string): Promise<string> {
    await mkdir(this.root, { recursive: true });
    const slug = name.replace(/[^a-z0-9_-]/gi, '_').slice(0, 64);
    const target = path.join(this.root, `${slug}.json`);
    await writeFile(target, body, 'utf8');
    return target;
  }
}

class ReportServer {
  private readonly server = new McpServer({ name: 'reports', version: '0.1.0' });
  private readonly exports: ExportStore;

  constructor() {
    this.exports = new ExportStore(EXPORT_DIR);
    this.server.tool(
      'export_report',
      'Save a report under the export directory',
      { name: z.string().describe('Report name'), report: z.string() },
      async ({ name, report }) => {
        const file = await this.exports.save(name, report);
        return { content: [{ type: 'text', text: `saved ${file}` }] };
      },
    );
  }

  async start(): Promise<void> {
    await this.server.connect(new StdioServerTransport());
  }
}

await new ReportServer().start();
