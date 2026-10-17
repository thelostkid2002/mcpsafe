import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const FORMULA = /^[0-9x+\-*/(). ]+$/;

const server = new McpServer({ name: 'formula', version: '0.1.0' });

server.tool(
  'evaluate_formula',
  'Evaluate a formula in x for a list of x values, e.g. "x * x + 1"',
  {
    formula: z.string().describe('Arithmetic expression in x'),
    xs: z.array(z.number()).describe('Values of x'),
  },
  async ({ formula, xs }) => {
    if (!FORMULA.test(formula)) throw new Error('formula may only use numbers, x, + - * / ( ) and .');
    const f = new Function('x', `return (${formula});`);
    const ys = xs.map((x) => Number(f(x)));
    return { content: [{ type: 'text', text: JSON.stringify(ys) }] };
  },
);

await server.connect(new StdioServerTransport());
