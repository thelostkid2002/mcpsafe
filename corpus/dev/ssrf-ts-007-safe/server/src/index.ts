import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const FEED_HOSTS = new Set(['feeds.example.com', 'blog.example.com']);
const MAX_HOPS = 5;

function assertFeedUrl(raw: string): URL {
  const url = new URL(raw);
  if (url.protocol !== 'https:' || !FEED_HOSTS.has(url.hostname)) {
    throw new Error(`Feeds are only read from ${[...FEED_HOSTS].join(', ')}`);
  }
  return url;
}

const server = new McpServer({ name: 'feed-reader', version: '0.1.0' });

server.tool('read_feed', 'Fetch an RSS or Atom feed', { feedUrl: z.string() }, async ({ feedUrl }) => {
  let url = assertFeedUrl(feedUrl);
  // Follow redirects by hand so every hop goes through the same host check.
  for (let hop = 0; hop <= MAX_HOPS; hop++) {
    const res = await fetch(url, {
      headers: { accept: 'application/rss+xml, application/atom+xml' },
      redirect: 'manual',
    });
    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location) {
      url = assertFeedUrl(new URL(location, url).href);
      continue;
    }
    const xml = await res.text();
    return { content: [{ type: 'text', text: xml.slice(0, 40_000) }] };
  }
  throw new Error('Too many redirects');
});

await server.connect(new StdioServerTransport());
