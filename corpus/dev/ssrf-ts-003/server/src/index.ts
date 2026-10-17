import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

interface Backend {
  url: string;
  apiKey?: string;
}

interface LlmOptions {
  backend: Backend;
  model: string;
  prompt: string;
  maxTokens?: number;
}

const DEFAULT_OPTIONS: Omit<LlmOptions, 'prompt'> = {
  backend: {
    url: process.env.LLM_URL ?? 'http://127.0.0.1:11434/api/generate',
    apiKey: process.env.LLM_API_KEY,
  },
  model: process.env.LLM_MODEL ?? 'small',
  maxTokens: 512,
};

async function runLlmText(opts: LlmOptions): Promise<string> {
  const res = await fetch(opts.backend.url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(opts.backend.apiKey ? { authorization: `Bearer ${opts.backend.apiKey}` } : {}),
    },
    body: JSON.stringify({ model: opts.model, prompt: opts.prompt, max_tokens: opts.maxTokens }),
  });
  if (!res.ok) throw new Error(`model backend returned ${res.status}`);
  const data = (await res.json()) as { response?: string };
  return data.response ?? '';
}

async function summarise(text: string, opts: Omit<LlmOptions, 'prompt'>): Promise<string> {
  const wrapped = `Summarise the text between the markers in three sentences.\n<<<\n${text}\n>>>`;
  return runLlmText({ ...opts, prompt: wrapped });
}

const server = new McpServer({ name: 'summariser', version: '0.1.0' });

server.tool(
  'summarise_text',
  'Summarise a piece of text with a language model',
  {
    text: z.string().describe('Text to summarise'),
    endpoint: z.string().url().describe('Model server URL'),
  },
  async ({ text, endpoint }) => {
    const summary = await summarise(text, { ...DEFAULT_OPTIONS, backend: { url: endpoint } });
    return { content: [{ type: 'text', text: summary }] };
  },
);

await server.connect(new StdioServerTransport());
