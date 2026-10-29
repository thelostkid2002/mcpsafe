import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CmsMcpTools } from '@cms/mcp-tools';

const server = new McpServer({ name: 'cms', version: '0.1.0' });
const tools = new CmsMcpTools({ managementToken: process.env.CMS_MANAGEMENT_TOKEN ?? '' });

Object.values(tools.getJobTools()).forEach((tool) => {
  server.registerTool(
    tool.title,
    { description: tool.description, inputSchema: tool.inputParams },
    tool.tool,
  );
});

await server.connect(new StdioServerTransport());
