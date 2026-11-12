import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const FEED_HOSTS = new Set(['feeds.example.com', 'blog.example.com']);

function assertFeedUrl(raw: string): URL {
  const url = new URL(raw);
  if (url.protocol !== 'https:' || !FEED_HOSTS.has(url.hostname)) {
    throw new Error(`Feeds are only read from ${[...FEED_HOSTS].join(', ')}`);
  }
  return url;
}

const server = new McpServer({ name: 'feed-reader', version: '0.1.0' });

server.tool('read_feed', 'Fetch an RSS or Atom feed', { feedUrl: z.string() }, async ({ feedUrl }) => {
  const url = assertFeedUrl(feedUrl);
  const res = await fetch(url, { headers: { accept: 'application/rss+xml, application/atom+xml' } });
  const xml = await res.text();
  return { content: [{ type: 'text', text: xml.slice(0, 40_000) }] };
});

await server.connect(new StdioServerTransport());
