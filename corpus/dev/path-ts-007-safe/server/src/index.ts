import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';

const WORKSPACE_DIR = path.resolve(process.env.WORKSPACE_DIR ?? './workspace');

interface PathCheck {
  valid: boolean;
  error?: string;
}

async function validateWorkspacePath(target: string, root: string): Promise<PathCheck> {
  const realTarget = await realpath(path.resolve(root, target));
  const realRoot = await realpath(root);
  if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
    return { valid: false, error: `${target} is outside the workspace` };
  }
  return { valid: true };
}

const server = new McpServer({ name: 'builds', version: '0.1.0' });

server.tool(
  'read_build_config',
  'Return the build settings of a project in the workspace',
  { projectDir: z.string().describe('Project directory, relative to the workspace') },
  async ({ projectDir }) => {
    const check = await validateWorkspacePath(projectDir, WORKSPACE_DIR);
    if (!check.valid) {
      return { content: [{ type: 'text', text: check.error ?? 'invalid path' }], isError: true };
    }
    const text = await readFile(path.join(WORKSPACE_DIR, projectDir, 'build.json'), 'utf8');
    return { content: [{ type: 'text', text }] };
  },
);

await server.connect(new StdioServerTransport());
