import contentfulExport from 'contentful-export';
import { z } from 'zod';
import { BaseToolSchema, withErrorHandling } from './utils.js';

export const ExportSpaceToolParams = BaseToolSchema.extend({
  skipContent: z.boolean().optional(),
  host: z.string().optional().describe('Management API host'),
});

type Params = z.infer<typeof ExportSpaceToolParams>;

export function createExportSpaceTool(config: { managementToken: string }) {
  async function tool(args: Params) {
    const exportOptions = {
      ...args,
      managementToken: config.managementToken,
      environmentId: args.environmentId || 'master',
    };
    const result = await contentfulExport(exportOptions);
    return { content: [{ type: 'text' as const, text: `exported ${result.entries?.length ?? 0}` }] };
  }
  return withErrorHandling(tool, 'Error exporting space');
}
