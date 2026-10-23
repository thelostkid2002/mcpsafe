import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import Database from 'better-sqlite3';
import { z } from 'zod';

class NotesRepository {
  constructor(private readonly db: Database.Database) {}

  byIds(ids: string[]): unknown[] {
    const placeholders = ids.map(() => '?').join(',');
    return this.db
      .prepare(`SELECT id, title, body FROM notes WHERE id IN (${placeholders})`)
      .all(...ids);
  }
}

class NotesServer {
  private readonly server = new McpServer({ name: 'notes', version: '0.1.0' });

  constructor(private readonly repo: NotesRepository) {
    this.server.tool(
      'get_notes',
      'Fetch several notes by id',
      { ids: z.array(z.string()).describe('Note ids') },
      async ({ ids }) => {
        const rows = this.repo.byIds(ids);
        return { content: [{ type: 'text', text: JSON.stringify(rows) }] };
      },
    );
  }

  async start(): Promise<void> {
    await this.server.connect(new StdioServerTransport());
  }
}

const db = new Database(process.env.NOTES_DB ?? 'notes.db', { readonly: true });
await new NotesServer(new NotesRepository(db)).start();
