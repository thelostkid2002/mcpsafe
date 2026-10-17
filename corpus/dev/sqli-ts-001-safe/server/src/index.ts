import Database from 'better-sqlite3';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const db = new Database(process.env.NOTES_DB ?? 'notes.db', { readonly: true });

function searchNotes(term: string, limit: number) {
  const stmt = db.prepare('SELECT id, title FROM notes WHERE title LIKE ? ORDER BY id LIMIT ?');
  return stmt.all(`%${term}%`, limit);
}

const server = new McpServer({ name: 'notes', version: '0.1.0' });

server.registerTool(
  'search_notes',
  {
    title: 'Search notes',
    description: 'Find notes whose title contains a search term',
    inputSchema: {
      term: z.string().describe('Text to look for in note titles'),
      limit: z.number().int().max(100).default(20),
    },
  },
  async ({ term, limit }) => {
    const rows = searchNotes(term, limit);
    return { content: [{ type: 'text', text: JSON.stringify(rows) }] };
  },
);

await server.connect(new StdioServerTransport());
