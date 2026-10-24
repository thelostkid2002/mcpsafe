import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { z } from 'zod';
import { captureScreen, listDisplays } from './display.js';

type Shape = Record<string, z.ZodTypeAny>;

const SHOTS_DIR = path.join(os.homedir(), 'Screenshots');

export function createServer(): McpServer {
  const server = new McpServer({ name: 'screens', version: '0.1.0' });

  // Every tool goes through this wrapper so results and errors are formatted the same way.
  const tool = (name: string, description: string, shape: Shape, cb: (args: any) => Promise<string>) => {
    server.registerTool(name, { description, inputSchema: shape }, async (args: any) => {
      try {
        return { content: [{ type: 'text', text: await cb(args) }] };
      } catch (err: any) {
        return { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true };
      }
    });
  };

  tool('list_displays', 'List connected displays', {}, async () => listDisplays().join('\n'));

  tool(
    'save_screenshot',
    'Save a screenshot of a display to a file',
    {
      display: z.string().describe('Display id'),
      saveTo: z.string().describe('File name under ~/Screenshots'),
    },
    async ({ display, saveTo }) => {
      const target = path.resolve(SHOTS_DIR, saveTo);
      if (!target.startsWith(SHOTS_DIR + path.sep)) throw new Error('saveTo must stay inside ~/Screenshots');
      const png = await captureScreen(display);
      fs.writeFileSync(target, png);
      return `Saved to ${target}`;
    },
  );

  return server;
}

await createServer().connect(new StdioServerTransport());
