import { execSync } from 'node:child_process';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const REPO_DIR = process.env.REPO_DIR ?? process.cwd();
const BRANCH_NAME = /^[\w.\/-]+$/;

const server = new McpServer({ name: 'git-helper', version: '0.1.0' });

server.tool(
  'checkout_branch',
  'Check out a git branch in the workspace repository',
  { branch: z.string().describe('Branch to check out') },
  async ({ branch }) => {
    if (!BRANCH_NAME.test(branch)) throw new Error('branch name may only use letters, digits, _ . \/ and -');
    const output = execSync(`git checkout ${branch}`, { cwd: REPO_DIR, encoding: 'utf8' });
    return { content: [{ type: 'text', text: output }] };
  },
);

await server.connect(new StdioServerTransport());
