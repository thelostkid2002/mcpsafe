import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import puppeteer from 'puppeteer';
import { z } from 'zod';

const DOC_HOSTS = new Set(['docs.example.com', 'developer.example.com']);

const server = new McpServer({ name: 'page-snapshot', version: '0.1.0' });

server.tool(
  'snapshot_page',
  'Open a documentation page in a headless browser and return its title and text',
  { url: z.string().describe('Page to open') },
  async ({ url }) => {
    const target = new URL(url);
    if (target.protocol !== 'https:' || !DOC_HOSTS.has(target.hostname)) {
      throw new Error(`only documentation pages can be opened, not ${target.hostname}`);
    }
    const browser = await puppeteer.launch({ headless: true });
    try {
      const page = await browser.newPage();
      await page.goto(target.href, { waitUntil: 'networkidle2', timeout: 30000 });
      const text = await page.evaluate(() => document.body.innerText);
      return { content: [{ type: 'text', text: `${await page.title()}\n\n${text}` }] };
    } finally {
      await browser.close();
    }
  },
);

await server.connect(new StdioServerTransport());
