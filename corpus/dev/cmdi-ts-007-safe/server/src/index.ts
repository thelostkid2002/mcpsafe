import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { z } from 'zod';

const run = promisify(execFile);
const server = new McpServer({ name: 'device-tools', version: '0.1.0' });

const PullLogSchema = z.object({
  serial: z.string().optional().describe('Device serial'),
  remotePath: z.string().optional().describe('Log file on the device'),
});

function serialFlag(serial?: string): string[] {
  return serial ? ['-s', serial] : [];
}

server.tool(
  'pull_log',
  PullLogSchema.shape,
  async (args: z.infer<typeof PullLogSchema>) => {
    const remote = args.remotePath || '/sdcard/app.log';
    const { stdout } = await run('adb', [...serialFlag(args.serial), 'pull', '--', remote, '/tmp/app.log']);
    return { content: [{ type: 'text', text: stdout }] };
  },
  { description: 'Copy a log file from the device' },
);

await server.connect(new StdioServerTransport());
