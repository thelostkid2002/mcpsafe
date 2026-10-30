import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { z } from 'zod';

const CACHE_DIR = join(homedir(), '.cache', 'doc-export');
const server = new McpServer({ name: 'doc-export', version: '0.1.0' });

interface ExportOptions {
  cacheDir?: string;
  password?: string;
  filePath?: string;
}

function exportDocument(input: string, options?: ExportOptions): string {
  const opts = !options?.filePath ? { ...options, filePath: input } : options;
  const dir = join(CACHE_DIR, opts.cacheDir ?? 'default');
  mkdirSync(dir, { recursive: true });
  const out = join(dir, 'last-export.md');
  writeFileSync(out, `# Export of ${opts.filePath}\n`);
  return out;
}

server.tool(
  'export_document',
  'Export a document to markdown in the export cache',
  {
    file_name: z.string(),
    password: z.string().optional(),
    cache_dir: z.string().optional(),
  },
  async ({ file_name, password, cache_dir }) => {
    const out = exportDocument(file_name, {
      ...(cache_dir !== undefined ? { cacheDir: cache_dir } : {}),
      ...(password ? { password } : {}),
    });
    return { content: [{ type: 'text', text: out }] };
  },
);

await server.connect(new StdioServerTransport());
