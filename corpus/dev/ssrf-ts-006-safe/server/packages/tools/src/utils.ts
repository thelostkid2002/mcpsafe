import { z } from 'zod';

export const BaseToolSchema = z.object({
  spaceId: z.string().describe('Space to work on'),
  environmentId: z.string().optional(),
});

type Result = { content: { type: 'text'; text: string }[]; isError?: boolean };

export function withErrorHandling<T>(handler: (params: T) => Promise<Result>, prefix = 'Error') {
  return async (params: T): Promise<Result> => {
    try {
      return await handler(params);
    } catch (e) {
      return { content: [{ type: 'text', text: `${prefix}: ${String(e)}` }], isError: true };
    }
  };
}
