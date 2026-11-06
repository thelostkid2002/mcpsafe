import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express from "express";
import { z } from "zod";

const server = new McpServer({ name: "notes", version: "1.0.0" });
server.tool("add_note", { text: z.string() }, async ({ text }) => ({
  content: [{ type: "text", text: `saved ${text.length} chars` }],
}));
function apiKeyAuth(req, res, next) {
  const expected = process.env.API_KEY;
  if (!expected) {
    res.status(503).end();
    return;
  }
  if (req.headers["x-api-key"] !== expected) {
    res.status(401).end();
    return;
  }
  next();
}
const app = express();
app.use(express.json());
app.use(apiKeyAuth);
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, process.env.HOST || "0.0.0.0");
