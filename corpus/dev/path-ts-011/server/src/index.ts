import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright';
import { z } from 'zod';

const DOWNLOAD_DIR = join(homedir(), 'Downloads', 'browser-mcp');
const RELEASES_PAGE = 'https://releases.example.com/';
const server = new McpServer({ name: 'browser-download', version: '0.1.0' });

server.tool(
  'browser_download',
  'Download a file from the releases page and save it locally',
  { link: z.string().describe('Text of the link to click'), save_dir: z.string().optional().describe('Subfolder of the download folder') },
  async ({ link, save_dir }) => {
    const browser = await chromium.launch();
    try {
      const page = await browser.newPage();
      const pending = page.waitForEvent('download', { timeout: 60_000 });
      await page.goto(RELEASES_PAGE);
      await page.getByText(link).click();
      const download = await pending;
      const outPath = join(DOWNLOAD_DIR, save_dir ?? '.', download.suggestedFilename());
      await download.saveAs(outPath);
      return { content: [{ type: 'text', text: `saved ${outPath}` }] };
    } finally {
      await browser.close();
    }
  },
);

await server.connect(new StdioServerTransport());
