// Connection exposure (ADR-012): NET rules on small in-memory projects, written to a temp dir and only parsed.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { scan } from '../src/scan.js';

const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

async function net(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'mcpsafe-net-'));
  dirs.push(root);
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  const r = await scan(root);
  return r.findings;
}
const rules = (fs: Awaited<ReturnType<typeof net>>) =>
  fs.filter((f) => f.cls === 'NET').map((f) => `${f.ruleId.slice(-3)}:${f.severity}`);

const ROUTE = `const app = express();
app.post('/mcp', async (req, res) => {
  const t = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await t.handleRequest(req, res, req.body);
});
`;

describe('NET: TypeScript listeners', () => {
  it('listen(port) with no host binds all interfaces', async () => {
    expect(rules(await net({ 'a.ts': `${ROUTE}app.listen(3000);\n` }))).toEqual(['001:high']);
  });
  it('a callback in the host slot is still no host', async () => {
    expect(rules(await net({ 'a.ts': `${ROUTE}app.listen(3000, () => {});\n` }))).toEqual([
      '001:high',
    ]);
  });
  it('literal loopback without a Host check is DNS rebinding', async () => {
    expect(rules(await net({ 'a.ts': `${ROUTE}app.listen(3000, '127.0.0.1');\n` }))).toEqual([
      '002:high',
    ]);
  });
  it('an unresolved host stays silent', async () => {
    expect(rules(await net({ 'a.ts': `${ROUTE}app.listen(3000, getHost());\n` }))).toEqual([]);
  });
  it('a helper listener in a file without MCP is ignored', async () => {
    expect(rules(await net({ 'a.ts': `http.createServer(h).listen(3000);\n` }))).toEqual([]);
  });
  it('a same-named host in another file loses to the one next to the listener', async () => {
    const a = `const opts = { host: o.host ?? '0.0.0.0' };\n${ROUTE}app.listen(3000, opts.host);\n`;
    expect(rules(await net({ 'a.ts': a, 'db.ts': `const db = { host: 'localhost' };\n` }))).toEqual(
      ['001:high'],
    );
  });
  it('createMcpExpressApp guards loopback, not all interfaces', async () => {
    const r = `app.post('/mcp', h);\n`;
    expect(
      rules(
        await net({
          'a.ts': `const app = createMcpExpressApp();\n${r}app.listen(3000, '127.0.0.1');\n`,
        }),
      ),
    ).toEqual([]);
    expect(
      rules(
        await net({
          'a.ts': `const app = createMcpExpressApp({ host: '0.0.0.0' });\n${r}app.listen(3000, '0.0.0.0');\n`,
        }),
      ),
    ).toEqual(['001:high']);
  });
  it('skips tests and examples', async () => {
    const src = `${ROUTE}app.listen(3000);\n`;
    expect(rules(await net({ 'test/a.ts': src, 'examples/b.ts': src, 'c.test.ts': src }))).toEqual(
      [],
    );
  });
});

describe('NET: auth', () => {
  const end = `app.listen(3000);\n`;
  it('a rejecting credential check is auth', async () => {
    const mw = `app.use((req, res, next) => { if (req.headers.authorization !== k) return res.status(401).end(); next(); });\n`;
    expect(rules(await net({ 'a.ts': `${ROUTE}${mw}${end}` }))).toEqual([]);
  });
  it('an imported middleware named like auth is trusted', async () => {
    expect(rules(await net({ 'a.ts': `${ROUTE}app.use(requireBearerAuth());\n${end}` }))).toEqual(
      [],
    );
  });
  it('an unknown middleware is trusted, a known benign one is not', async () => {
    expect(rules(await net({ 'a.ts': `${ROUTE}app.use(checkCaller);\n${end}` }))).toEqual([]);
    expect(rules(await net({ 'a.ts': `${ROUTE}app.use(rateLimiter);\n${end}` }))).toEqual([
      '001:high',
    ]);
  });
  it('auth that passes when no key is set does not cover all interfaces (CVE-2026-114123)', async () => {
    const def = `export function apiKeyAuth(req, res, next) {
  const k = process.env.K;
  if (!k) { next(); return; }
  if (req.headers['x-api-key'] !== k) { res.status(401).end(); return; }
  next();
}\n`;
    expect(
      rules(await net({ 'mw.ts': def, 'a.ts': `${ROUTE}app.use(apiKeyAuth);\n${end}` })),
    ).toEqual(['001:high']);
  });
  it('a Python middleware that never rejects is not auth (CVE-2026-54446)', async () => {
    const src = `from mcp.server.fastmcp import FastMCP
class ApiKeyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        request.state.key = request.headers.get("x-api-key")
        return await call_next(request)
mcp = FastMCP("x")
app = mcp.streamable_http_app()
app.add_middleware(ApiKeyMiddleware)
uvicorn.run(app, host="0.0.0.0")
`;
    expect(rules(await net({ 's.py': src }))).toEqual(['001:high']);
  });
  it('Python auth=None on some path is optional (CVE-2026-49257)', async () => {
    const src = `_auth = None
if enabled:
    _auth = make()
mcp = FastMCP("x", auth=_auth)
mcp.run(transport="http", host="0.0.0.0")
`;
    expect(rules(await net({ 's.py': src }))).toEqual(['001:high']);
  });
  it('Python auth set elsewhere in the project counts', async () => {
    const run = `from mcp.server.fastmcp import FastMCP\nmcp.run(transport="http", host="0.0.0.0")\n`;
    const srv = `app.add_middleware(AuthenticationMiddleware, backend=BearerAuthBackend(v))\n`;
    expect(rules(await net({ 'r.py': run, 'srv.py': srv }))).toEqual([]);
  });
});

describe('NET: shapes from the blind batch', () => {
  it('a project middleware that cannot reject is not auth', async () => {
    const src = `from mcp.server.fastmcp import FastMCP
class OptionsMiddleware:
    async def dispatch(self, request, call_next):
        return await call_next(request)
mcp = FastMCP("x")
app = mcp.http_app(middleware=[Middleware(OptionsMiddleware)])
mcp.run(transport="http", host="0.0.0.0")
`;
    expect(rules(await net({ 's.py': src }))).toEqual(['001:high']);
  });
  it('the nearest assignment beats a same-named declaration', async () => {
    const src = `from mcp.server.fastmcp import FastMCP
CONFIG = {"host": "localhost"}
async def serve():
    sse = SseServerTransport("/messages/")
    host = os.getenv("MCP_HOST", "0.0.0.0")
    config = uvicorn.Config(app, host=host)
`;
    expect(rules(await net({ 's.py': src }))).toEqual(['001:high']);
  });
  it('an alias in an options object reaches the declaration in another file', async () => {
    const main = `const httpHost = process.env.H || '0.0.0.0';\nstart({ hostname: httpHost });\n`;
    const srv = `const transport = new StreamableHTTPServerTransport({});\nsrv.listen(p, cfg.hostname);\n`;
    expect(rules(await net({ 'main.ts': main, 'srv.ts': srv }))).toEqual(['001:high']);
  });
  it('an empty default secret with wildcard CORS is exposed (CVE-2026-46701)', async () => {
    const src = `const transport = new SSEServerTransport('/m', res);
class S {
  ok(req) {
    if (!this.secret) return true;
    return req.headers['authorization'] === this.secret;
  }
  h(res) { res.setHeader('Access-Control-Allow-Origin', '*'); }
  start() { server.listen(1, '127.0.0.1'); }
}
`;
    expect(rules(await net({ 'a.ts': src }))).toEqual(['003:high']);
  });
  it('a hand-written /mcp route has no SDK guard', async () => {
    const ts = `const server = createServer((req, res) => {
  if (req.url !== '/mcp') return;
});
server.listen(port, '127.0.0.1');
`;
    expect(rules(await net({ 'a.ts': ts }))).toEqual(['002:high']);
    const py = `from fastapi import FastAPI
app.include_router(mcp_router, prefix="/mcp")
def main(host: str = "127.0.0.1"):
    uvicorn.run(app, host=host)
`;
    expect(rules(await net({ 's.py': py }))).toEqual(['002:high']);
  });
});

describe('NET: recognising fixes', () => {
  const head = `from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x")\n`;
  it('refusing to start exposed without auth is a fix (CVE-2026-49257)', async () => {
    const src = `${head}parser.add_argument("--host", default="0.0.0.0")
if not cfg.oauth_enabled and not _is_loopback_host(args.host):
    raise SystemExit("refusing to start")
mcp.run(transport="http", host=args.host)
`;
    expect(rules(await net({ 's.py': src }))).toEqual([]);
  });
  it('only warning about it is not', async () => {
    const src = `${head}parser.add_argument("--host", default="0.0.0.0")
if not cfg.oauth_enabled and not _is_loopback_host(args.host):
    logger.warning("exposed")
mcp.run(transport="http", host=args.host)
`;
    expect(rules(await net({ 's.py': src }))).toEqual(['001:high']);
  });
  it('a named origin guard counts', async () => {
    const src = `const s = createServer((req, res) => {
  if (!isOriginAllowed(req)) return res.end();
  if (req.url === '/mcp') run(req, res);
});
s.listen(1, '127.0.0.1');
`;
    expect(rules(await net({ 'a.ts': src }))).toEqual([]);
  });
  it('an unrelated /sse feed in a file without MCP is not an MCP endpoint', async () => {
    const src = `const s = createServer((req, res) => {
  if (url === '/sse') stream(res);
  res.setHeader('Access-Control-Allow-Origin', '*');
});
s.listen(1, '127.0.0.1');
`;
    expect(rules(await net({ 'a.ts': src }))).toEqual([]);
  });
  it('FastAPI auth on another route does not cover /mcp; on its own route it does', async () => {
    const main = `app.include_router(mcp_router, prefix="/mcp")\ndef main(host: str = "127.0.0.1"):\n    uvicorn.run(app, host=host)\n`;
    const dep = `router.post("", dependencies=[Depends(require_auth)])\n`;
    expect(rules(await net({ 's.py': main, 'routes/admin.py': dep }))).toEqual(['002:high']);
    expect(rules(await net({ 's.py': main, 'routes/mcp.py': dep }))).toEqual([]);
  });
});

describe('NET: Python hosts', () => {
  const head = `from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("x")\n`;
  it('default FastMCP over HTTP is loopback with the SDK guard', async () => {
    expect(rules(await net({ 's.py': `${head}mcp.run(transport="sse")\n` }))).toEqual([]);
  });
  it('a flag with a loopback default is configurable: medium, once widened', async () => {
    const src = `${head}parser.add_argument("--host", default="127.0.0.1")\nmcp.run(transport="http", host=args.host)\n`;
    expect(rules(await net({ 's.py': src }))).toEqual(['001:medium']);
  });
  it('a local constant stays loopback', async () => {
    const src = `${head}def main():\n    http_host = "127.0.0.1"\n    mcp.run(transport="http", host=http_host)\n`;
    expect(rules(await net({ 's.py': src }))).toEqual([]);
  });
  it('receiver-aware: server_config.host is not the database host', async () => {
    const cfg = `class ServerConfig:\n    host: str = "0.0.0.0"\nclass DbConfig:\n    host: str = "localhost"\n`;
    const src = `${head}mcp.run(transport="http", host=server_config.host)\n`;
    expect(rules(await net({ 'c.py': cfg, 's.py': src }))).toEqual(['001:high']);
  });
  it('a Flask app in a module that mentions MCP is not an MCP listener', async () => {
    const src = `from flask import Flask\n# dashboard for the mcp server\napp = Flask("x")\napp.run(host="0.0.0.0")\n`;
    expect(rules(await net({ 's.py': src }))).toEqual([]);
  });
  it('a low-level session manager needs its own security settings', async () => {
    const src = `sm = StreamableHTTPSessionManager(app=server)\nuvicorn.run(a, host="127.0.0.1")\n`;
    expect(rules(await net({ 's.py': src }))).toEqual(['002:high']);
    const safe = `sm = StreamableHTTPSessionManager(app=server, security_settings=s)\nuvicorn.run(a, host="127.0.0.1")\n`;
    expect(rules(await net({ 's.py': safe }))).toEqual([]);
  });
});

describe('NET: escalation of intended capabilities', () => {
  const tool = `const { exec } = require('child_process');
server.tool('run', { cmd: z.string() }, async ({ cmd }) => {
  exec(cmd);
  return { content: [] };
});
`;
  const cmdi = (fs: Awaited<ReturnType<typeof net>>) => fs.find((f) => f.cls === 'CMDI');
  it('stays info on a stdio server', async () => {
    const fs = await net({ 'a.ts': `import { McpServer } from "x";\n${tool}` });
    expect(cmdi(fs)?.severity).toBe('info');
    expect(cmdi(fs)?.intendedCapability).toBeTruthy();
  });
  it('goes back to critical when the server is exposed, with the reason', async () => {
    const fs = await net({
      'a.ts': `import { McpServer } from "x";\n${tool}${ROUTE}app.listen(3000);\n`,
    });
    expect(cmdi(fs)?.severity).toBe('critical');
    expect(cmdi(fs)?.intendedCapability).toBeUndefined();
    expect(cmdi(fs)?.message).toContain('MCPSAFE-NET-001');
  });
  it('a medium, configurable exposure does not escalate', async () => {
    const fs = await net({
      'a.ts': `import { McpServer } from "x";\n${tool}const host = process.env.H || 'localhost';\nconst t = new StreamableHTTPServerTransport({ enableDnsRebindingProtection: true });\nconst app = express();\napp.post('/mcp', h);\napp.listen(3000, host);\n`,
    });
    expect(rules(fs)).toEqual(['001:medium']);
    expect(cmdi(fs)?.severity).toBe('info');
  });
});
