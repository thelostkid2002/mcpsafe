import { createExportSpaceTool, ExportSpaceToolParams } from './exportSpace.js';

export function createJobTools(config: { managementToken: string }) {
  const exportSpace = createExportSpaceTool(config);

  return {
    exportSpace: {
      title: 'export_space',
      description: 'Export a space to a JSON file',
      inputParams: ExportSpaceToolParams.shape,
      tool: exportSpace,
    },
  };
}
