import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import axios from 'axios';
import { z } from 'zod';

const IMAGE_HOSTS = new Set(['cdn.example.com', 'images.example.com']);

const server = new McpServer({ name: 'image-describer', version: '0.1.0' });

server.tool(
  'fetch_image',
  'Download an image from the media CDN and return it as base64',
  { imageUrl: z.string().url() },
  async ({ imageUrl }) => {
    const target = new URL(imageUrl);
    if (!IMAGE_HOSTS.has(target.hostname)) {
      return { content: [{ type: 'text', text: 'Images are only fetched from the media CDN' }], isError: true };
    }
    const { data, headers } = await axios.get(target.toString(), {
      responseType: 'arraybuffer',
      timeout: 10_000,
      // The CDN redirects to signed URLs; each hop must stay on the media hosts.
      beforeRedirect: (options: { hostname?: string }) => {
        if (!IMAGE_HOSTS.has(options.hostname ?? '')) throw new Error('Redirect left the media CDN');
      },
    });
    const mimeType = String(headers['content-type'] ?? 'image/png');
    return { content: [{ type: 'image', data: Buffer.from(data).toString('base64'), mimeType }] };
  },
);

await server.connect(new StdioServerTransport());
