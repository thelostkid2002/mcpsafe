export type ToolDef = { name: string; description: string; inputSchema: Record<string, unknown> };
export type ToolResult = { content: Array<{ type: 'text'; text: string }>; isError?: boolean };
export type Handler = (a: Record<string, any>) => Promise<ToolResult>;
export type ToolModule = { tools: ToolDef[]; handlers: Record<string, Handler> };

export function text(t: string, isError = false): ToolResult {
  return { content: [{ type: 'text', text: t }], isError };
}
