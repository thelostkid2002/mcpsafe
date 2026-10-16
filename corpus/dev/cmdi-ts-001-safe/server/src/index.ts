import { execFileSync } from 'node:child_process';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const REPO_DIR = process.env.REPO_DIR ?? process.cwd();

const server = new McpServer({ name: 'git-helper', version: '0.1.0' });

server.tool(
  'checkout_branch',
  'Check out a git branch in the workspace repository',
  { branch: z.string().describe('Branch to check out') },
  async ({ branch }) => {
    if (!/^[\w./-]+$/.test(branch) || branch.startsWith('-')) {
      return { content: [{ type: 'text', text: 'Invalid branch name' }], isError: true };
    }
    const output = execFileSync('git', ['checkout', branch], { cwd: REPO_DIR, encoding: 'utf8' });
    return { content: [{ type: 'text', text: output }] };
  },
);

await server.connect(new StdioServerTransport());
