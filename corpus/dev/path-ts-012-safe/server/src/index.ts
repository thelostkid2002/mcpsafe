import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { z } from 'zod';

const UPLOAD_URL = 'https://notes.example.com/api/images';
const server = new McpServer({ name: 'note-images', version: '0.1.0' });

function resolveImagePath(imagePath: string): string {
  if (imagePath.length === 0) {
    throw new Error('image_path must be a non-empty string');
  }
  if (isAbsolute(imagePath) || /^[/\\]/.test(imagePath)) {
    throw new Error('image_path must be relative');
  }
  if (imagePath.split(/[/\\]/).includes('..')) {
    throw new Error('image_path must not contain ".." segments');
  }
  return resolve(process.cwd(), imagePath);
}

server.tool(
  'upload_image',
  'Upload a local image to the notes service',
  { image_path: z.string().describe('Image file, relative to the working directory') },
  async ({ image_path }) => {
    const data = readFileSync(resolveImagePath(image_path));
    const res = await fetch(UPLOAD_URL, { method: 'POST', body: data });
    return { content: [{ type: 'text', text: `uploaded: ${res.status}` }] };
  },
);

await server.connect(new StdioServerTransport());
