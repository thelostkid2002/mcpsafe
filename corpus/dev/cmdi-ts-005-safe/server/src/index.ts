import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';

const execAsync = promisify(exec);
const IMAGE = 'soxoj/maigret:latest';
const USERNAME = /^[A-Za-z0-9_.-]{1,64}$/;

class UsernameSearchServer {
  private server: Server;

  constructor() {
    this.server = new Server(
      { name: 'username-search', version: '0.1.0' },
      { capabilities: { tools: {} } },
    );
    this.registerHandlers();
  }

  private async runCommand(command: string): Promise<string> {
    const { stdout } = await execAsync(command, { timeout: 120_000 });
    return stdout;
  }

  private registerHandlers(): void {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [
        {
          name: 'search_username',
          description: 'Search social networks for an account name',
          inputSchema: {
            type: 'object',
            properties: { username: { type: 'string' } },
            required: ['username'],
          },
        },
      ],
    }));

    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      if (request.params.name !== 'search_username') {
        throw new Error(`Unknown tool: ${request.params.name}`);
      }
      const { username } = request.params.arguments as { username: string };
      if (!USERNAME.test(username)) {
        throw new Error('username may only contain letters, digits, dot, dash and underscore');
      }
      const report = await this.runCommand(`docker run --rm ${IMAGE} ${username} --json simple`);
      return { content: [{ type: 'text', text: report }] };
    });
  }

  async start(): Promise<void> {
    await this.server.connect(new StdioServerTransport());
  }
}

await new UsernameSearchServer().start();
