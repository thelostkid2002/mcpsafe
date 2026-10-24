import { text, type ToolModule } from './types.js';

export const clock: ToolModule = {
  tools: [{ name: 'clock_now', description: 'Current time', inputSchema: { type: 'object', properties: {} } }],
  handlers: {
    clock_now: async () => text(new Date().toISOString()),
  },
};
