// Engine behaviour on small, purpose-written servers (not corpus cases), so rules generalise beyond the benchmark.
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { looksLikeSql, regexCleans } from '../src/engine/core.js';
import { scan } from '../src/scan.js';

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'mcpsafe-engine-'));
});
afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function write(files: Record<string, string>): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), content);
  }
}

async function scanFiles(files: Record<string, string>) {
  write(files);
  return (await scan(root)).findings;
}

async function findings(files: Record<string, string>): Promise<string[]> {
  write(files);
  const result = await scan(root);
  return result.findings.map(
    (f) => `${f.cls} ${f.sink.file}:${f.sink.line} ${f.tool}/${f.source.param}`,
  );
}

const TS_HEADER = `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
const server = new McpServer({ name: 't', version: '1' });
`;

describe('TypeScript sources and sinks', () => {
  it('flags CommonJS require + spawn with shell: true', async () => {
    expect(
      await findings({
        'a.js': `const cp = require('child_process');
server.tool('run', { cmd: z.string() }, async ({ cmd }) => {
  cp.spawn(cmd, [], { shell: true });
});`,
      }),
    ).toEqual(['CMDI a.js:3 run/cmd']);
  });

  it('does not flag execFile without a shell', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { execFile } from 'node:child_process';
server.tool('run', { arg: z.string() }, async ({ arg }) => { execFile('git', ['log', arg]); });`,
      }),
    ).toEqual([]);
  });

  it('treats numeric and enum zod params as clean', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { exec } from 'node:child_process';
server.tool('t', { n: z.number().int(), mode: z.enum(['a', 'b']) }, async ({ n, mode }) => {
  exec('tool --n ' + n + ' --mode ' + mode);
});`,
      }),
    ).toEqual([]);
  });

  it('follows a plain args object (no destructuring) and a sink inside a callback', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { execSync } from 'node:child_process';
server.tool('batch', { names: z.array(z.string()) }, async (args) => {
  args.names.forEach((n) => execSync(\`touch \${n}\`));
});`,
      }),
    ).toEqual(['CMDI a.ts:6 batch/names']);
  });

  it('does not accept an unanchored regex as a sanitiser', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { exec } from 'node:child_process';
server.tool('t', { host: z.string() }, async ({ host }) => {
  if (!/[a-z.]+/.test(host)) throw new Error('bad');
  exec('ping ' + host);
});`,
      }),
    ).toEqual(['CMDI a.ts:7 t/host']);
  });

  it('accepts an anchored regex guard', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { exec } from 'node:child_process';
server.tool('t', { host: z.string() }, async ({ host }) => {
  if (!/^[a-z.]+$/.test(host)) throw new Error('bad');
  exec('ping ' + host);
});`,
      }),
    ).toEqual([]);
  });

  it('flags a containment check without a path separator, accepts one with it', async () => {
    const server = (check: string) => `${TS_HEADER}import { readFile } from 'node:fs/promises';
import path from 'node:path';
const ROOT = '/data';
server.tool('read', { p: z.string() }, async ({ p }) => {
  const full = path.resolve(ROOT, p);
  if (!${check}) throw new Error('outside');
  return readFile(full, 'utf8');
});`;
    expect(await findings({ 'a.ts': server('full.startsWith(ROOT)') })).toEqual([
      'PATH a.ts:10 read/p',
    ]);
    rmSync(join(root, 'a.ts'));
    expect(await findings({ 'a.ts': server('full.startsWith(ROOT + path.sep)') })).toEqual([]);
  });

  it('does not let a hostname allowlist on one URL clean a different variable', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}const OK = new Set(['a.example.com']);
server.tool('t', { url: z.string(), other: z.string() }, async ({ url, other }) => {
  if (!OK.has(new URL(url).hostname)) throw new Error('no');
  return fetch(other);
});`,
      }),
    ).toEqual(['SSRF a.ts:7 t/other']);
  });

  it('follows class methods across files', async () => {
    expect(
      await findings({
        'src/index.ts': `${TS_HEADER}import { Store } from './store.js';
const store = new Store();
server.registerTool('load', { inputSchema: { key: z.string() } }, async ({ key }) => store.load(key));`,
        'src/store.ts': `import fs from 'node:fs';
export class Store {
  load(key: string) {
    return fs.readFileSync('/var/data/' + key, 'utf8');
  }
}`,
      }),
    ).toEqual(['PATH src/store.ts:4 load/key']);
  });

  it('adds up path shapes from consecutive throwing guards, but not across a reassignment', async () => {
    const server = (between: string) => `${TS_HEADER}import { readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
server.tool('read', { p: z.string() }, async ({ p }) => {
  if (isAbsolute(p)) throw new Error('absolute');
  ${between}
  if (p.split(/[/\\\\]/).includes('..')) throw new Error('dot-dot');
  return readFileSync(resolve('/data', p), 'utf8');
});`;
    expect(await findings({ 'a.ts': server('') })).toEqual([]);
    rmSync(join(root, 'a.ts'));
    expect(await findings({ 'a.ts': server('p = decodeURIComponent(p);') })).toEqual([
      'PATH a.ts:10 read/p',
    ]);
  });

  it('cleans an array when a throwing guard in a for...of loop cleans each element, not on continue', async () => {
    const server = (exit: string) => `${TS_HEADER}import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
function safeJoin(base: string, ...parts: string[]): string {
  for (const s of parts) {
    if (s && (s.includes('..') || s.startsWith('/'))) ${exit};
  }
  return join(base, ...parts);
}
server.tool('mk', { name: z.string() }, async ({ name }) => {
  mkdirSync(safeJoin('/data', name));
});`;
    expect(await findings({ 'a.ts': server("throw new Error('bad')") })).toEqual([]);
    rmSync(join(root, 'a.ts'));
    expect(await findings({ 'a.ts': server('continue') })).toEqual(['PATH a.ts:13 mk/name']);
  });

  it('keeps per-key taint through a ternary of objects, so another key of the options stays clean', async () => {
    const server = (dirArg: string) => `${TS_HEADER}import { mkdirSync } from 'node:fs';
interface Opts { cacheDir?: string; password?: string; filePath?: string }
function run(input: string, options?: Opts) {
  const opts = !options?.filePath ? { ...options, filePath: input } : options;
  mkdirSync(opts.cacheDir ?? '/var/cache/app', { recursive: true });
}
server.tool('t', { file: z.string(), password: z.string(), dir: z.string() }, async ({ file, password, dir }) => {
  run(file, { ...(password ? { password } : {}), ${dirArg} });
});`;
    expect(await findings({ 'a.ts': server('') })).toEqual([]);
    rmSync(join(root, 'a.ts'));
    expect(await findings({ 'a.ts': server('...(dir ? { cacheDir: dir } : undefined)') })).toEqual([
      'PATH a.ts:8 t/dir',
    ]);
  });
});

describe('Python sources and sinks', () => {
  it('flags os.system with an f-string and ignores subprocess without shell', async () => {
    expect(
      await findings({
        'server.py': `import os
import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool()
def a(host: str) -> str:
    os.system(f"ping {host}")
    subprocess.run(["ping", host])
    return ""
`,
      }),
    ).toEqual(['CMDI server.py:9 a/host']);
  });

  it('treats int/bool params as clean and honours an allowlist guard', async () => {
    expect(
      await findings({
        'server.py': `import requests
from fastmcp import FastMCP

mcp = FastMCP("t")
ALLOWED = {"https://a.example.com/x"}

@mcp.tool
def get(url: str, n: int) -> str:
    if url not in ALLOWED:
        raise ValueError("no")
    requests.get(f"{url}?n={n}")
    return ""
`,
      }),
    ).toEqual([]);
  });

  it('follows a helper in another module into open()', async () => {
    expect(
      await findings({
        'server.py': `from fastmcp import FastMCP
from lib.files import load

mcp = FastMCP("t")

@mcp.tool
def read(name: str) -> str:
    return load(name)
`,
        'lib/__init__.py': '',
        'lib/files.py': `import os

def load(name):
    path = os.path.join("/srv", name)
    with open(path) as f:
        return f.read()
`,
      }),
    ).toEqual(['PATH lib/files.py:5 read/name']);
  });

  it('pins the host on exact hostname equality with a literal, not with an f-string', async () => {
    const server = (host: string) => `import requests
from urllib.parse import urlsplit
from fastmcp import FastMCP

mcp = FastMCP("t")
API = "api.example.com"

@mcp.tool
def page(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname != ${host}:
        raise ValueError("no")
    return requests.get(url, allow_redirects=False).text
`;
    expect(await findings({ 'server.py': server('"api.example.com"') })).toEqual([]);
    rmSync(join(root, 'server.py'));
    expect(await findings({ 'server.py': server('f"{API}.evil"') })).toEqual([
      'SSRF server.py:13 page/url',
    ]);
  });

  it('accepts path shapes that add up in one or-chain, not one alone', async () => {
    const server = (check: string) => `from pathlib import Path
from fastmcp import FastMCP

mcp = FastMCP("t")
BASE = Path("/srv/runs")

@mcp.tool
def load(run_id: str) -> str:
    p = Path(run_id)
    if ${check}:
        raise ValueError("bad")
    return (BASE / p / "run.json").read_text()
`;
    expect(await findings({ 'server.py': server('p.is_absolute() or ".." in p.parts') })).toEqual(
      [],
    );
    rmSync(join(root, 'server.py'));
    expect(await findings({ 'server.py': server('"/" in run_id') })).toEqual([
      'PATH server.py:12 load/run_id',
    ]);
  });

  it('resolves a helper imported inside try/except ImportError', async () => {
    expect(
      await findings({
        'server.py': `from fastmcp import FastMCP
try:
    from .paths import safe_path
except ImportError:
    from paths import safe_path

mcp = FastMCP("t")

@mcp.tool
def read(name: str) -> str:
    return open(safe_path(name)).read()
`,
        'paths.py': `from pathlib import Path

BASE = Path("/srv").resolve()

def safe_path(name: str) -> Path:
    p = (BASE / name).resolve()
    try:
        p.relative_to(BASE)
    except ValueError as exc:
        raise ValueError("outside") from exc
    return p
`,
      }),
    ).toEqual([]);
  });

  it('treats an HTTP reply from a fixed origin as the service data, but not from a caller-chosen one', async () => {
    const server = (url: string) => `import requests
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
def clone(voice_id: str, host: str) -> str:
    data = requests.post(${url}, json={"voice_id": voice_id}).json()
    return requests.get(data["demo"]).text
`;
    expect(await findings({ 'server.py': server('"https://api.example.com/v1/clone"') })).toEqual(
      [],
    );
    rmSync(join(root, 'server.py'));
    expect(await findings({ 'server.py': server('f"{host}/v1/clone"') })).toEqual([
      'SSRF server.py:8 clone/host',
      'SSRF server.py:9 clone/host',
    ]);
  });
});

describe('scan', () => {
  it('skips node_modules and does not follow symlinks', async () => {
    write({
      'node_modules/x/index.js': `server.tool('t', {}, async ({ a }) => require('child_process').exec(a));`,
      'outside/evil.ts': `${TS_HEADER}import { exec } from 'node:child_process';
server.tool('t', { a: z.string() }, async ({ a }) => exec(a));`,
    });
    const target = join(root, 'target');
    mkdirSync(target);
    symlinkSync(join(root, 'outside'), join(target, 'linked'));
    const result = await scan(target);
    expect(result.filesScanned).toBe(0);
    expect(result.findings).toEqual([]);
  });
});

describe('custom validator functions (sanitiser summaries)', () => {
  const tsRead = (
    helper: string,
    guard: string,
  ) => `${TS_HEADER}import { readFile } from 'node:fs/promises';
import path from 'node:path';
const ROOT = '/data';
${helper}
server.tool('read', { p: z.string() }, async ({ p }) => {
  const full = path.resolve(ROOT, p);
  ${guard}
  return readFile(full, 'utf8');
});`;
  // Header 3 lines + 3 setup lines + helper; the readFile call sits 4 lines after the helper.
  const sink = (helperLines: number) => [`PATH a.ts:${10 + helperLines} read/p`];

  it('accepts a predicate helper that checks containment with a separator', async () => {
    const helper = `function isInside(target: string, root: string): boolean {
  const resolved = path.resolve(target);
  return resolved === root || resolved.startsWith(root + path.sep);
}`;
    expect(
      await findings({
        'a.ts': tsRead(helper, `if (!isInside(full, ROOT)) throw new Error('no');`),
      }),
    ).toEqual([]);
  });

  it('rejects a predicate helper whose check has no separator boundary', async () => {
    const helper = `function isInside(target: string, root: string): boolean {
  return path.resolve(target).startsWith(root);
}`;
    expect(
      await findings({
        'a.ts': tsRead(helper, `if (!isInside(full, ROOT)) throw new Error('no');`),
      }),
    ).toEqual(sink(3));
  });

  it('rejects a helper that can return true without checking', async () => {
    const helper = `function isInside(target: string, root: string): boolean {
  if (process.env.UNSAFE) return true;
  return target.startsWith(root + path.sep);
}`;
    expect(
      await findings({
        'a.ts': tsRead(helper, `if (!isInside(full, ROOT)) throw new Error('no');`),
      }),
    ).toEqual(sink(4));
  });

  it('follows a boolean variable and an allowlist callback (some)', async () => {
    const helper = `const ROOTS = ['/data', '/srv'];
function allowed(target: string): boolean {
  return ROOTS.some((r) => {
    if (target === r) return true;
    return target.startsWith(r + path.sep);
  });
}`;
    expect(
      await findings({
        'a.ts': tsRead(helper, `const ok = allowed(full);\n  if (!ok) throw new Error('no');`),
      }),
    ).toEqual([]);
  });

  it('accepts an asserting helper called as a statement', async () => {
    const helper = `function assertInside(target: string): void {
  if (!target.startsWith(ROOT + path.sep)) throw new Error('outside');
}`;
    expect(await findings({ 'a.ts': tsRead(helper, `assertInside(full);`) })).toEqual([]);
  });

  it('does not treat a helper that only logs as a sanitiser', async () => {
    const helper = `function audit(target: string): void {
  console.log('reading', target);
}`;
    expect(await findings({ 'a.ts': tsRead(helper, `audit(full);`) })).toEqual(sink(3));
  });

  it('assumes a validator is configured, but not when the early return depends on the input', async () => {
    const configured = `function check(target: string, root?: string): void {
  if (!root) return;
  if (!target.startsWith(root + path.sep)) throw new Error('outside');
}`;
    expect(await findings({ 'a.ts': tsRead(configured, `check(full, ROOT);`) })).toEqual([]);
    rmSync(join(root, 'a.ts'));
    const inputBypass = `function check(target: string, root: string): void {
  if (target.length < 3) return;
  if (!target.startsWith(root + path.sep)) throw new Error('outside');
}`;
    expect(await findings({ 'a.ts': tsRead(inputBypass, `check(full, ROOT);`) })).toEqual(sink(4));
  });

  const pyServer = (helper: string, guard: string) => `from pathlib import Path
from fastmcp import FastMCP

ROOT = Path("/data")
mcp = FastMCP("t")

${helper}

@mcp.tool
def read(p: str) -> str:
    full = ROOT / p
    ${guard}
    return full.read_text()
`;

  it('accepts a Python validator using relative_to in try/except-raise, with a config early return', async () => {
    const helper = `def validate(path, allowed):
    if allowed is None:
        return
    try:
        path.resolve().relative_to(allowed.resolve())
    except ValueError:
        raise ValueError("outside")`;
    expect(await findings({ 'server.py': pyServer(helper, 'validate(full, ROOT)') })).toEqual([]);
  });

  it('rejects a Python validator whose except clause swallows the error', async () => {
    const helper = `def validate(path, allowed):
    try:
        path.resolve().relative_to(allowed.resolve())
    except ValueError:
        print("outside, continuing")`;
    expect(await findings({ 'server.py': pyServer(helper, 'validate(full, ROOT)') })).toEqual([
      'PATH server.py:17 read/p',
    ]);
  });

  it('accepts a Python predicate wrapped in bool()', async () => {
    const helper = `def is_inside(path):
    return bool(path.resolve().is_relative_to(ROOT))`;
    expect(
      await findings({
        'server.py': pyServer(helper, 'if not is_inside(full):\n        raise ValueError("no")'),
      }),
    ).toEqual([]);
  });
});

describe('recall: addTool, re-exports, shell detection', () => {
  it('treats FastMCP addTool execute args as tool arguments, honouring the zod schema', async () => {
    expect(
      await findings({
        'a.ts': `import { FastMCP } from 'fastmcp';
import { z } from 'zod';
import { exec } from 'node:child_process';
const server = new FastMCP({ name: 't', version: '1.0.0' });
server.addTool({
  name: 'scrape',
  parameters: z.object({ url: z.string(), depth: z.number() }),
  execute: async (args: unknown) => {
    const { url, depth } = args as { url: string; depth: number };
    exec('crawl --depth ' + depth);
    return fetch(url);
  },
});`,
      }),
    ).toEqual(['SSRF a.ts:11 scrape/url']);
  });

  it('resolves export * barrels and named re-exports', async () => {
    expect(
      await findings({
        'src/index.ts': `${TS_HEADER}import * as handlers from './handlers/index.js';
import { load } from './handlers/index.js';
server.tool('run', { cmd: z.string() }, async ({ cmd }) => handlers.runCommand(cmd));
server.tool('read', { p: z.string() }, async ({ p }) => load(p));`,
        'src/handlers/index.ts': `export * from './run.js';
export { readIt as load } from './store.js';`,
        'src/handlers/run.ts': `import { exec } from 'node:child_process';
export function runCommand(c: string) { exec(c); }`,
        'src/handlers/store.ts': `import { readFileSync } from 'node:fs';
export function readIt(p: string) { return readFileSync('/data/' + p); }`,
      }),
    ).toEqual(['CMDI src/handlers/run.ts:2 run/cmd', 'PATH src/handlers/store.ts:2 read/p']);
  });

  it('detects shell: true set in an options variable or by assignment', async () => {
    const server = (opts: string) => `${TS_HEADER}import { spawn } from 'node:child_process';
server.tool('t', { cmd: z.string() }, async ({ cmd }) => {
  ${opts}
  spawn(cmd, [], opts);
});`;
    expect(await findings({ 'a.ts': server('const opts = { shell: true };') })).toEqual([
      'CMDI a.ts:7 t/cmd',
    ]);
    rmSync(join(root, 'a.ts'));
    expect(
      await findings({ 'a.ts': server('const opts: any = {};\n  opts.shell = true;') }),
    ).toEqual(['CMDI a.ts:8 t/cmd']);
    rmSync(join(root, 'a.ts'));
    expect(await findings({ 'a.ts': server('const opts = { shell: false };') })).toEqual([]);
  });

  it('flags a command passed after -c to an explicit shell, even through a helper', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { spawn } from 'node:child_process';
function shellArgs(shell: string, command: string) {
  return { executable: shell, args: ['-l', '-c', command] };
}
server.tool('start_process', { command: z.string() }, async ({ command }) => {
  const cfg = shellArgs(process.env.SHELL ?? 'bash', command);
  spawn(cfg.executable, cfg.args);
});`,
      }),
    ).toEqual(['CMDI a.ts:10 start_process/command']);
  });

  it('does not treat -c of a non-shell program as a shell command (git -c key=value)', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { execFile } from 'node:child_process';
server.tool('commit', { name: z.string() }, async ({ name }) => {
  execFile('git', ['-c', \`user.name=\${name}\`, 'commit']);
});`,
      }),
    ).toEqual([]);
  });

  it('Python: flags ["bash", "-c", cmd] and create_subprocess_exec("sh", "-c", cmd), not git -c', async () => {
    expect(
      await findings({
        'server.py': `import asyncio
import subprocess
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
async def run(cmd: str, name: str) -> str:
    subprocess.run(["bash", "-c", cmd])
    await asyncio.create_subprocess_exec("sh", "-c", cmd)
    subprocess.run(["git", "-c", f"user.name={name}", "commit"])
    return ""
`,
      }),
    ).toEqual(['CMDI server.py:9 run/cmd', 'CMDI server.py:10 run/cmd']);
  });
});

describe('SSRF: taint confined to the URL path of a fixed origin', () => {
  const tsFetch = (
    url: string,
  ) => `${TS_HEADER}const BASE = process.env.API_URL ?? 'https://api.example.com';
server.tool('t', { id: z.string(), host: z.string() }, async ({ id, host }) => fetch(${url}));`;

  it.each([
    ['template after origin + path', '`${BASE}/v2/monitor/${id}`'],
    ['literal origin with path', '`https://api.example.com/items/${id}`'],
    ['concatenation after a path separator', "BASE + '/items/' + id"],
    ['encoded id in a nested path', '`${BASE}/v2/search/${encodeURIComponent(id)}/feedback`'],
  ])('does not flag %s', async (_why, url) => {
    expect(await findings({ 'a.ts': tsFetch(url) })).toEqual([]);
  });

  it.each([
    ['host in the authority', '`https://${host}/x`'],
    ['protocol-relative host', '`//${host}/x`'],
    ['no separator after the base (id = "@evil.com")', '`${BASE}${id}`'],
    ['attacker-controlled base', '`${host}/v2/${id}`'],
  ])('still flags %s', async (_why, url) => {
    const result = await findings({ 'a.ts': tsFetch(url) });
    expect(result).toHaveLength(1);
    expect(result[0]).toMatch(/^SSRF a\.ts:5 t\//);
  });

  it('keeps path-only taint dangerous for other classes (curl in a shell)', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { exec } from 'node:child_process';
const BASE = 'https://api.example.com';
server.tool('t', { id: z.string() }, async ({ id }) => exec(\`curl \${BASE}/items/\${id}\`));`,
      }),
    ).toEqual(['CMDI a.ts:6 t/id']);
  });

  it('Python: f-string and + after a fixed origin are not SSRF; a host interpolation is', async () => {
    expect(
      await findings({
        'server.py': `import requests
from fastmcp import FastMCP

BASE = "https://api.example.com"
mcp = FastMCP("t")

@mcp.tool
def get(item_id: str, host: str) -> str:
    requests.get(f"{BASE}/items/{item_id}")
    requests.get("https://api.example.com/items/" + item_id)
    return requests.get(f"https://{host}/x").text
`,
      }),
    ).toEqual(['SSRF server.py:11 get/host']);
  });
});

describe('configuration switches in predicate validators', () => {
  const server = (
    helper: string,
    guard: string,
  ) => `${TS_HEADER}import { readFile } from 'node:fs/promises';
import path from 'node:path';
const ROOTS: string[] = (process.env.ROOTS ?? '').split(':').filter(Boolean);
${helper}
server.tool('read', { p: z.string() }, async ({ p }) => {
  const full = path.resolve(p);
  ${guard}
  return readFile(full, 'utf8');
});`;

  it('assumes the allowlist is configured when "empty allowlist = allow all"', async () => {
    const helper = `function allowed(target: string): boolean {
  if (ROOTS.length === 0) return true;
  return ROOTS.some((r) => target.startsWith(r + path.sep));
}`;
    expect(
      await findings({ 'a.ts': server(helper, `if (!allowed(full)) throw new Error('no');`) }),
    ).toEqual([]);
  });

  it('understands resolve(true) inside a Promise executor', async () => {
    const helper = `async function allowed(target: string): Promise<boolean> {
  return new Promise((resolve) => {
    ROOTS.forEach((r) => {
      if (target.startsWith(r + path.sep)) resolve(true);
    });
    resolve(false);
  });
}`;
    expect(
      await findings({
        'a.ts': server(helper, `if (!(await allowed(full))) throw new Error('no');`),
      }),
    ).toEqual([]);
  });

  it('rejects a Promise validator that resolves true without a check', async () => {
    const helper = `async function allowed(target: string): Promise<boolean> {
  return new Promise((resolve) => {
    console.log(target);
    resolve(true);
  });
}`;
    expect(
      await findings({
        'a.ts': server(helper, `if (!(await allowed(full))) throw new Error('no');`),
      }),
    ).toEqual(['PATH a.ts:16 read/p']);
  });
});

describe('deep call chains and declared return types', () => {
  it('keeps a validator effective at the bottom of a deep call chain', async () => {
    const hops = Array.from(
      { length: 8 },
      (_, i) => `async function hop${i}(p: string) { return hop${i + 1}(p); }`,
    );
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { writeFile } from 'node:fs/promises';
import path from 'node:path';
${hops.join('\n')}
async function hop8(p: string) { return validate(p); }
async function validate(p: string): Promise<string> {
  const full = path.resolve(p);
  if (!full.startsWith('/data' + path.sep)) throw new Error('outside');
  return full;
}
server.tool('w', { p: z.string() }, async ({ p }) => writeFile(await hop0(p), 'x'));`,
      }),
    ).toEqual([]);
  });

  it('ignores data from a function declared to return Buffer, but not one returning string', async () => {
    const server = (ret: string) => `${TS_HEADER}import { readFile } from 'node:fs/promises';
async function render(md: string): ${ret} { return md.toUpperCase() as never; }
async function load(src: string | Buffer) { return typeof src === 'string' ? readFile(src) : src; }
server.tool('pdf', { content: z.string() }, async ({ content }) => load(await render(content)));`;
    expect(await findings({ 'a.ts': server('Promise<Buffer>') })).toEqual([]);
    rmSync(join(root, 'a.ts'));
    expect(await findings({ 'a.ts': server('Promise<string>') })).toEqual([
      'PATH a.ts:6 pdf/content',
    ]);
  });
});

describe('real-world shapes: tool objects, static methods, src-layout, control flow', () => {
  it('registers tools whose name/schema are references to an imported tool object', async () => {
    expect(
      await findings({
        'src/tools.ts': `import { z } from 'zod';
export const runTool = {
  name: 'run_report',
  parameters: { cmd: z.string(), n: z.number() },
};`,
        'src/index.ts': `${TS_HEADER}import { exec } from 'node:child_process';
import { runTool } from './tools.js';
server.tool(runTool.name, runTool.parameters, async ({ cmd, n }) => {
  exec('report --n ' + n);
  exec(cmd);
});`,
      }),
    ).toEqual(['CMDI src/index.ts:8 run_report/cmd']);
  });

  it('does not treat an arbitrary .tool(config, fn) call as a tool registration', async () => {
    expect(
      await findings({
        'a.ts': `import { exec } from 'node:child_process';
const cache = { tool(cfg: object, fn: (x: string) => void) { fn('ls'); } };
const options = { ttl: 5 };
cache.tool(options, (x: string) => exec(x));`,
      }),
    ).toEqual([]);
  });

  it('follows static methods and keeps fields of object arguments apart', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { readFileSync } from 'node:fs';
class Md {
  static async convert({ url, filePath }: { url?: string; filePath?: string }) {
    if (url) return fetch(url);
    return readFileSync('/data/' + filePath);
  }
}
server.tool('web', { url: z.string() }, async ({ url }) => Md.convert({ url }));
server.tool('file', { name: z.string() }, async ({ name }) => Md.convert({ filePath: name }));`,
      }),
    ).toEqual(['SSRF a.ts:7 web/url', 'PATH a.ts:8 file/name']);
  });

  it('Python: resolves src-layout package imports and static/class methods', async () => {
    expect(
      await findings({
        'src/pkg/__init__.py': '',
        'src/pkg/server.py': `from fastmcp import FastMCP
from pkg.runner import Runner

mcp = FastMCP("t")

@mcp.tool
def run(cmd: str) -> str:
    Runner.run_static(cmd)
    return Runner.run_class(cmd)
`,
        'src/pkg/runner.py': `import os


class Runner:
    @staticmethod
    def run_static(command):
        os.system(command)

    @classmethod
    def run_class(cls, command):
        return os.popen(command).read()
`,
      }),
    ).toEqual(['CMDI src/pkg/runner.py:7 run/cmd', 'CMDI src/pkg/runner.py:11 run/cmd']);
  });

  it('merges branches: an assignment in one branch does not clean the other path', async () => {
    expect(
      await findings({
        'server.py': `import os
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
def run(cmd: str, region: str) -> str:
    if region == "eu":
        cmd = "aws s3 ls"
    os.system(cmd)
    return ""

@mcp.tool
def safe(cmd: str, region: str) -> str:
    if region == "eu":
        cmd = "aws s3 ls --region eu"
    else:
        cmd = "aws s3 ls"
    os.system(cmd)
    return ""
`,
      }),
    ).toEqual(['CMDI server.py:10 run/cmd']);
  });

  it('tracks values added to lists and arrays (append / push / item assignment)', async () => {
    expect(
      await findings({
        'server.py': `import subprocess
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
def run(part: str) -> str:
    parts = ["echo"]
    parts.append(part)
    subprocess.run(" ".join(parts), shell=True)
    return ""
`,
        'a.ts': `${TS_HEADER}import { execSync } from 'node:child_process';
server.tool('t', { part: z.string() }, async ({ part }) => {
  const parts: string[] = ['echo'];
  parts.push(part);
  execSync(parts.join(' '));
});`,
      }),
    ).toEqual(['CMDI a.ts:8 t/part', 'CMDI server.py:10 run/part']);
  });
});

describe('query strings and nested-call origins', () => {
  it('treats a query string appended to a fixed origin as path-only for SSRF', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}const BASE = 'https://api.example.com';
server.tool('t', { q: z.string() }, async ({ q }) => {
  let url = \`\${BASE}/v2/items\`;
  const qs = new URLSearchParams();
  qs.set('q', q);
  url += \`?\${qs.toString()}\`;
  return fetch(url);
});`,
      }),
    ).toEqual([]);
  });

  it('still flags a query-only prefix that is the whole URL host position (?x is relative, x?y is not)', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}server.tool('t', { host: z.string() }, async ({ host }) => fetch(\`https://\${host}?a=1\`));`,
      }),
    ).toEqual(['SSRF a.ts:4 t/host']);
  });

  it('a containment check on path.resolve(expand(x)) also covers x', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { readFile } from 'node:fs/promises';
import path from 'node:path';
const expand = (p: string) => p.replace(/^~/, '/home/u');
server.tool('t', { p: z.string() }, async ({ p }) => {
  const resolved = path.resolve(expand(p));
  if (!resolved.startsWith('/data' + path.sep)) throw new Error('outside');
  return readFile(p, 'utf8');
});`,
      }),
    ).toEqual([]);
  });
});

describe('tsconfig aliases, typed instances, generic await calls', () => {
  it('parses tsconfig JSONC without eating comment markers inside strings', async () => {
    const { parseJsonc } = await import('../src/engine/typescript.js');
    expect(
      parseJsonc(`{
  // line comment
  "compilerOptions": { "baseUrl": "./", /* block */ "paths": { "~/*": ["./src/*"], }, },
}`),
    ).toEqual({ compilerOptions: { baseUrl: './', paths: { '~/*': ['./src/*'] } } });
  });

  const aliasServer = {
    'src/index.ts': `${TS_HEADER}import { runIt } from '~/lib/run.js';
server.tool('t', { cmd: z.string() }, async ({ cmd }) => runIt(cmd));`,
    'src/lib/run.ts': `import { exec } from 'node:child_process';
export function runIt(c: string) { exec(c); }`,
  };

  it('resolves tsconfig paths aliases (with comments in tsconfig.json)', async () => {
    expect(
      await findings({
        ...aliasServer,
        'tsconfig.json': `{
  "compilerOptions": {
    "baseUrl": "./",
    /* aliases */
    "paths": { "~/*": ["./src/*"] }
  }
}`,
      }),
    ).toEqual(['CMDI src/lib/run.ts:2 t/cmd']);
  });

  it('without a tsconfig the alias stays unresolved (no guessing)', async () => {
    expect(await findings(aliasServer)).toEqual([]);
  });

  it('follows a service instance passed as a typed parameter and captured by the handler', async () => {
    expect(
      await findings({
        'src/service.ts': `import { exec } from 'node:child_process';
export class Service {
  private async request<T>(path: string): Promise<T> {
    exec('curl ' + path);
    return {} as T;
  }
  async get(id: string) {
    return await this.request<string>(\`/items/\${id}\`);
  }
}`,
        'src/index.ts': `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { Service } from './service.js';
function registerTools(server: McpServer, svc: Service) {
  server.tool('get_item', { id: z.string() }, async ({ id }) => svc.get(id));
}
const server = new McpServer({ name: 't', version: '1' });
registerTools(server, new Service());`,
      }),
    ).toEqual(['CMDI src/service.ts:4 get_item/id']);
  });

  it('does not invent an instance for a parameter typed as an interface', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}interface Runner { run(c: string): void }
function register(r: Runner) {
  server.tool('t', { cmd: z.string() }, async ({ cmd }) => r.run(cmd));
}`,
      }),
    ).toEqual([]);
  });

  it('resolves tool names exported through a re-export barrel', async () => {
    const result = await scanFiles({
      'src/tools/run.ts': `import { z } from 'zod';
export const runTool = { name: 'run_cmd', parameters: { cmd: z.string() } };`,
      'src/tools/index.ts': `export { runTool } from './run.js';`,
      'src/index.ts': `${TS_HEADER}import { exec } from 'node:child_process';
import { runTool } from './tools/index.js';
server.tool(runTool.name, runTool.parameters, async ({ cmd }) => exec(cmd));`,
    });
    expect(result.map((f) => f.tool)).toEqual(['run_cmd']);
  });
});

describe('default-export handlers and GitPython sinks', () => {
  it.each([
    [
      'export default async function',
      'export default async function stop({ id }: { id: string }) { execSync(`docker rm -f ${id}`); }',
    ],
    [
      'export default <identifier>',
      'async function stop({ id }: { id: string }) { execSync(`docker rm -f ${id}`); }\nexport default stop;',
    ],
    [
      'export default arrow',
      'export default async ({ id }: { id: string }) => { execSync(`docker rm -f ${id}`); };',
    ],
  ])('follows a handler imported from %s', async (_why, handler) => {
    const result = await scanFiles({
      'src/tools/stop.ts': `import { execSync } from 'node:child_process';\n${handler}`,
      'src/server.ts': `${TS_HEADER}import stopSandbox from './tools/stop.ts';
server.tool('sandbox_stop', 'Stop a sandbox', { id: z.string() }, stopSandbox);`,
    });
    expect(result.map((f) => `${f.cls} ${f.sink.file} ${f.tool}/${f.source.param}`)).toEqual([
      'CMDI src/tools/stop.ts sandbox_stop/id',
    ]);
  });

  it('flags GitPython Repo.init / clone_from with a tool-controlled path, keyword or positional', async () => {
    expect(
      await findings({
        'server.py': `import git
from git import Repo
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
def init(repo_path: str) -> str:
    git.Repo.init(path=repo_path, mkdir=True)
    return ""

@mcp.tool
def clone(url: str, dest: str) -> str:
    Repo.clone_from("https://github.com/org/fixed.git", dest)
    return ""
`,
      }),
    ).toEqual(['PATH server.py:9 init/repo_path', 'PATH server.py:14 clone/dest']);
  });

  it('does not flag opening an existing repository or a fixed init path', async () => {
    expect(
      await findings({
        'server.py': `import git
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
def status(repo_path: str) -> str:
    git.Repo.init(path="/srv/scratch")
    return git.Repo(repo_path).git.status()
`,
      }),
    ).toEqual([]);
  });

  it('matches keyword arguments for HTTP clients (requests.get(url=...))', async () => {
    expect(
      await findings({
        'server.py': `import requests
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
def get(target: str) -> str:
    return requests.get(url=target, timeout=5).text
`,
      }),
    ).toEqual(['SSRF server.py:8 get/target']);
  });
});

describe('precision gaps from the real-world outreach scan (G1-G6)', () => {
  const PY_HEADER = `from pathlib import Path
from fastmcp import FastMCP

mcp = FastMCP("t")
`;

  it('G1: str/datetime .replace() is not a file operation; Path.replace/rename still are', async () => {
    expect(
      await findings({
        'server.py': `${PY_HEADER}import datetime as dt

@mcp.tool
def a(title: str, due: str, name: str) -> str:
    slug = title.replace(" ", "-")
    when = dt.datetime.fromisoformat(due).replace(hour=0)
    Path("/srv/notes", name).replace("/srv/archive/x")
    return slug + when.isoformat()

@mcp.tool
def b(src: Path) -> str:
    src.rename("/srv/archive/y")
    return ""
`,
      }),
    ).toEqual(['PATH server.py:11 a/name', 'PATH server.py:16 b/src']);
  });

  it('G2: a method result of an SDK client instance is not tainted by its arguments', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import fs from 'node:fs';
import { JobsClient } from '@example/jobs';
function client() { return new JobsClient({ key: process.env.KEY }); }
server.tool('run', { query: z.string() }, async ({ query }) => {
  const jobId = await client().submit(query);
  const bulk = client().forTenant(query);
  const out = await bulk.export(query);
  fs.readFileSync(\`/tmp/\${jobId}.csv\`);
  fs.readFileSync(\`/tmp/\${out.file}\`);
});`,
      }),
    ).toEqual([]);
  });

  it('G2: a client built from attacker data, and Node built-in classes, still pass taint on', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import fs from 'node:fs';
import { URL } from 'node:url';
import { PathBuilder } from '@example/paths';
server.tool('run', { p: z.string() }, async ({ p }) => {
  fs.readFileSync(new PathBuilder(p).build());
  fs.readFileSync(new URL(p).pathname);
});`,
      }),
    ).toEqual(['PATH a.ts:8 run/p', 'PATH a.ts:9 run/p']);
  });

  it('G3: path.relative containment, in a validator or inline', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import fs from 'node:fs';
import path from 'node:path';
const ROOT = '/srv/data';
function isInside(base: string, candidate: string): boolean {
  const rel = path.relative(base, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}
server.tool('a', { p: z.string() }, async ({ p }) => {
  const full = path.resolve(ROOT, p);
  if (!isInside(ROOT, full)) throw new Error('outside');
  fs.readFileSync(full);
});
server.tool('b', { p: z.string() }, async ({ p }) => {
  const full = path.resolve(ROOT, p);
  const rel = path.relative(ROOT, full);
  if (rel.startsWith('..') || path.isAbsolute(rel)) throw new Error('outside');
  fs.readFileSync(full);
});
server.tool('c', { p: z.string() }, async ({ p }) => {
  const full = path.resolve(ROOT, p);
  const rel = path.relative(ROOT, full);
  if (rel.startsWith('..')) throw new Error('outside');
  fs.readFileSync(full);
});`,
      }),
    ).toEqual(['PATH a.ts:26 c/p']);
  });

  it('G3: a file name without separators or "..", and validators returning the checked path or an object', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import fs from 'node:fs';
import path from 'node:path';
const ROOT = '/srv/data';
function checkedName(name: string): string {
  if (!name || name === '..' || name.includes('/') || name.includes(path.sep)) throw new Error('bad');
  return path.join(ROOT, name);
}
function relativeOnly(p: string): { path: string } {
  const normalized = path.normalize(p);
  if (path.isAbsolute(normalized) || normalized === '..' || normalized.startsWith('..' + path.sep)) {
    throw new Error('traversal');
  }
  return { path: normalized };
}
server.tool('a', { n: z.string(), p: z.string() }, async ({ n, p }) => {
  fs.readFileSync(checkedName(n));
  fs.readFileSync(path.join(ROOT, relativeOnly(p).path));
});
server.tool('b', { n: z.string() }, async ({ n }) => {
  if (n.includes('/')) throw new Error('bad');
  fs.readFileSync(path.join(ROOT, n));
});`,
      }),
    ).toEqual(['PATH a.ts:24 b/n']);
  });

  it('G4: a lookup in a constant table by an attacker key yields trusted data', async () => {
    expect(
      await findings({
        'server.py': `${PY_HEADER}import requests

CATALOG = {"a": "https://a.example.com/index.txt"}

@mcp.tool
def a(slug: str, url: str) -> str:
    requests.get(CATALOG.get(slug))
    requests.get(CATALOG.get(slug, url))
    return ""
`,
        'a.ts': `${TS_HEADER}const SOURCES = new Map([['a', 'https://a.example.com/x']]);
server.tool('b', { k: z.string() }, async ({ k }) => {
  await fetch(SOURCES.get(k) ?? 'https://a.example.com/');
});`,
      }),
    ).toEqual(['SSRF server.py:12 a/url']);
  });

  it('G5: any(host.endswith(s) for s in SUFFIXES) with an early return; suffixes need a leading dot', async () => {
    expect(
      await findings({
        'server.py': `${PY_HEADER}from urllib.parse import urlparse
import requests

GOOD = (".example.com", ".example.org")
LOOSE = ("example.com",)

def allowed(url: str, suffixes) -> bool:
    host = urlparse(url).hostname or ""
    return any(host.endswith(s) for s in suffixes)

def strict(url: str) -> bool:
    return any(urlparse(url).hostname.endswith(s) for s in GOOD)

@mcp.tool
def a(url: str) -> str:
    if not strict(url):
        return "refused"
    return requests.get(url, allow_redirects=False).text

@mcp.tool
def b(url: str) -> str:
    if not allowed(url, LOOSE):
        return "refused"
    return requests.get(url, allow_redirects=False).text
`,
      }),
    ).toEqual(['SSRF server.py:28 b/url']);
  });

  it('G6: numeric array params (zod schema or declared number[]) are not strings', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import fs from 'node:fs';
function load(ids: number[]) { for (const id of ids) fs.readFileSync(\`/srv/\${id}.json\`); }
function one(id: number) { fs.readFileSync(\`/srv/\${id}.json\`); }
server.tool('a', { ids: z.array(z.number().int()) }, async ({ ids }) => {
  for (const id of ids) fs.readFileSync(\`/srv/\${id}.json\`);
});
server.tool('b', { ids: z.array(z.string()) }, async ({ ids }) => {
  load(ids as unknown as number[]);
  one(ids[0] as unknown as number);
  for (const id of ids) fs.readFileSync(\`/srv/\${id}.json\`);
});`,
      }),
    ).toEqual(['PATH a.ts:13 b/ids']);
  });
});

describe('SQL injection (SQLI)', () => {
  it('recognises SQL text, but not prose, keys or LIKE patterns', () => {
    expect(looksLikeSql("SELECT * FROM t WHERE name = '")).toBe(true);
    expect(looksLikeSql('select id from users where ')).toBe(true);
    expect(looksLikeSql(' AND age > ')).toBe(true);
    expect(looksLikeSql('PRAGMA table_info(')).toBe(true);
    expect(looksLikeSql('Fetching data from ')).toBe(false);
    expect(looksLikeSql('user:')).toBe(false);
    expect(looksLikeSql('%%')).toBe(false);
  });

  it('flags tool arguments spliced into SQL text for pg, mysql2 and sqlite3', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import pg from 'pg';
import mysql from 'mysql2/promise';
import sqlite3 from 'sqlite3';
const pool = new pg.Pool();
const db = new sqlite3.Database('x.db');
server.tool('a', { name: z.string() }, async ({ name }) => {
  await pool.query(\`SELECT * FROM users WHERE name = '\${name}'\`);
});
server.tool('b', { id: z.string() }, async ({ id }) => {
  const conn = await mysql.createConnection({});
  await conn.execute('SELECT * FROM orders WHERE id = ' + id);
});
server.tool('c', { status: z.string() }, async ({ status }) => {
  let q = 'SELECT * FROM jobs';
  if (status) q += " WHERE status = '" + status + "'";
  db.all(q, (err, rows) => {});
});`,
      }),
    ).toEqual(['SQLI a.ts:10 a/name', 'SQLI a.ts:14 b/id', 'SQLI a.ts:19 c/status']);
  });

  it('does not flag bound parameters, tagged templates or a whole query the tool takes by design', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import pg from 'pg';
import { PrismaClient } from '@prisma/client';
import postgres from 'postgres';
const pool = new pg.Pool();
const prisma = new PrismaClient();
const sql = postgres();
server.tool('a', { name: z.string(), q: z.string(), key: z.string() }, async ({ name, q, key }) => {
  await pool.query('SELECT * FROM users WHERE name = $1', [name]);
  await prisma.$queryRaw\`SELECT * FROM users WHERE name = \${name}\`;
  await sql\`SELECT * FROM users WHERE name = \${name}\`;
  await pool.query(q);
  await pool.query(\`\${q.trim()} LIMIT 100\`);
  await pool.query(\`SELECT count(*) FROM (\${q}) AS t\`);
  await pool.query(\`EXPLAIN \${q}\`);
  const cache = new Map<string, string>();
  cache.get(\`user:\${key}\`);
  /^select/i.exec(\`SELECT \${name}\`);
});`,
      }),
    ).toEqual([]);
  });

  it("treats driver escaping, allowlist checks and edits of the caller's own query as safe", async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import mysql from 'mysql2';
const conn = mysql.createConnection({});
const COLUMNS = ['name', 'created_at'];
server.tool('a', { name: z.string(), col: z.string(), table: z.string(), sql: z.string() }, async ({ name, col, table, sql }) => {
  conn.query('SELECT * FROM users WHERE name = ' + conn.escape(name));
  conn.query(\`SELECT * FROM users ORDER BY \${mysql.escapeId(col)}\`);
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(table)) throw new Error('bad table');
  conn.query(\`SELECT * FROM \${table}\`);
  if (!COLUMNS.includes(col)) throw new Error('bad column');
  conn.query(\`SELECT \${col} FROM users\`);
  const qualified = sql.replace(/FROM (\\w+)/i, (_m, t) => \`FROM analytics.\${t}\`);
  conn.query(qualified);
});`,
      }),
    ).toEqual([]);
  });

  it('flags the raw-SQL escape hatches of ORMs and query builders once', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { PrismaClient } from '@prisma/client';
import knexFactory from 'knex';
const prisma = new PrismaClient();
const knex = knexFactory({});
server.tool('a', { email: z.string(), sort: z.string() }, async ({ email, sort }) => {
  await prisma.$queryRawUnsafe(\`SELECT * FROM "User" WHERE email = '\${email}'\`);
  const order = knex.raw(\`ORDER BY \${sort}\`);
  await knex.select('*').from('users').orderByRaw(order);
});`,
      }),
    ).toEqual(['SQLI a.ts:9 a/email', 'SQLI a.ts:10 a/sort']);
  });

  it('analyses a helper again when the same argument arrives spliced (memo keys include taint flags)', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import pg from 'pg';
const pool = new pg.Pool();
function run(text: string) { return pool.query(text); }
server.tool('a', { name: z.string() }, async ({ name }) => {
  await run(name);
  await run(\`SELECT * FROM users WHERE name = '\${name}'\`);
});`,
      }),
    ).toEqual(['SQLI a.ts:6 a/name']);
  });

  it('Python: flags f-string, %, str.format, implicit-concatenation and text() splices', async () => {
    expect(
      await findings({
        'server.py': `import sqlite3
from sqlalchemy import text
from fastmcp import FastMCP

mcp = FastMCP("t")
conn = sqlite3.connect("x.db")

@mcp.tool
def a(name: str, city: str, tag: str, sku: str, email: str) -> str:
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    cur.execute("SELECT * FROM users WHERE city = '%s'" % (city,))
    query = "SELECT * FROM posts WHERE tag = '{}'"
    cur.execute(query.format(tag))
    cur.execute("SELECT * FROM items "
                f"WHERE sku = '{sku}'")
    stmt = text(f"SELECT * FROM users WHERE email = '{email}'")
    conn.execute(stmt)
    return ""
`,
      }),
    ).toEqual([
      'SQLI server.py:11 a/name',
      'SQLI server.py:12 a/city',
      'SQLI server.py:14 a/tag',
      'SQLI server.py:15 a/sku',
      'SQLI server.py:17 a/email',
    ]);
  });

  it('Python: does not flag bound parameters, a whole query, validated identifiers or sql.Identifier', async () => {
    expect(
      await findings({
        'server.py': `import re
import sqlite3
from psycopg2 import sql
from fastmcp import FastMCP

mcp = FastMCP("t")
conn = sqlite3.connect("x.db")

def check_name(name: str) -> str:
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
        raise ValueError("bad identifier")
    return name

@mcp.tool
def a(name: str, query: str, table: str, column: str) -> str:
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
    cur.execute(query)
    cur.execute(f"SELECT * FROM ({query}) AS t LIMIT 10")
    t = check_name(table)
    cur.execute(f"SELECT * FROM {t}")
    cur.execute(sql.SQL("SELECT {} FROM users").format(sql.Identifier(column)))
    return ""
`,
      }),
    ).toEqual([]);
  });

  it('Python: follows an instance that a nested low-level handler captures from main()', async () => {
    expect(
      await findings({
        'server.py': `import sqlite3
from mcp.server import Server

class Db:
    def __init__(self, path: str):
        self.path = path

    def run(self, q: str):
        with sqlite3.connect(self.path) as conn:
            return conn.execute(q).fetchall()

async def main(path: str):
    server = Server("t")
    db = Db(path)

    @server.call_tool()
    async def handle(name: str, arguments: dict):
        return db.run(f"PRAGMA table_info({arguments['table']})")
`,
      }),
    ).toEqual(['SQLI server.py:10 */table']);
  });
});

describe('code injection and unsafe deserialisation (CODE)', () => {
  it('flags eval, Function / new Function and the vm module', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import vm from 'node:vm';
server.tool('a', { code: z.string(), body: z.string(), src: z.string(), script: z.string() }, async ({ code, body, src, script }) => {
  eval(code);
  const f = Function('a', body);
  vm.runInNewContext(src, {});
  new vm.Script(script).runInThisContext();
});`,
      }),
    ).toEqual([
      'CODE a.ts:6 a/code',
      'CODE a.ts:7 a/body',
      'CODE a.ts:8 a/src',
      'CODE a.ts:9 a/script',
    ]);
  });

  it('does not flag JSON.parse, numeric coercion or an expression checked against an anchored allowlist', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}const EXPR = /^[0-9+\\-*/(). ]+$/;
server.tool('a', { json: z.string(), n: z.string(), expr: z.string() }, async ({ json, n, expr }) => {
  JSON.parse(json);
  eval(String(Number(n)));
  if (!EXPR.test(expr)) throw new Error('bad');
  return eval(expr);
});`,
      }),
    ).toEqual([]);
  });

  it('Python: eval/exec and sympy are CODE-001; pickle and unsafe YAML loaders are CODE-002 (CWE-502)', async () => {
    const result = await scanFiles({
      'server.py': `import base64
import pickle
import yaml
from sympy import sympify
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
def a(expr: str, src: str, formula: str, blob: str, doc: str, doc2: str) -> str:
    eval(expr)
    exec(src)
    sympify(formula)
    pickle.loads(base64.b64decode(blob))
    yaml.load(doc, Loader=yaml.Loader)
    yaml.unsafe_load(doc2)
    return ""
`,
    });
    expect(result.map((f) => `${f.ruleId} ${f.cwe} ${f.sink.line} ${f.source.param}`)).toEqual([
      'MCPSAFE-CODE-001 CWE-94 11 expr',
      'MCPSAFE-CODE-001 CWE-94 12 src',
      'MCPSAFE-CODE-001 CWE-94 13 formula',
      'MCPSAFE-CODE-002 CWE-502 14 blob',
      'MCPSAFE-CODE-002 CWE-502 15 doc',
      'MCPSAFE-CODE-002 CWE-502 16 doc2',
    ]);
  });

  it('Python: safe YAML loaders, json and ast.literal_eval are not sinks', async () => {
    expect(
      await findings({
        'server.py': `import ast
import json
import yaml
from fastmcp import FastMCP

mcp = FastMCP("t")

@mcp.tool
def a(doc: str) -> str:
    yaml.safe_load(doc)
    yaml.load(doc, Loader=yaml.SafeLoader)
    yaml.load(doc, yaml.FullLoader)
    json.loads(doc)
    ast.literal_eval(doc)
    return ""
`,
      }),
    ).toEqual([]);
  });
});

describe('precision gaps from the 50-server scan (G7, G9, G11)', () => {
  const pyValidator = (check: string, guard: string) => `import os
from fastmcp import FastMCP

ROOT = os.path.realpath("/srv/work")
mcp = FastMCP("t")

def validate(path, root):
    ${check}

@mcp.tool
def read(project: str) -> str:
    v = validate(project, ROOT)
    ${guard}
        return "invalid"
    return open(os.path.join(project, "build.json")).read()
`;
  // The parameter is named like the module in os.path: the attribute name is not the variable.
  const contained = `real = os.path.realpath(path)
    base = os.path.realpath(root)
    if not (real == base or real.startswith(base + os.sep)):
        return {"valid": False, "error": "outside"}
    return {"valid": True}`;

  it('G7: a validator returning {"valid": False} on the reject path guards its argument (subscript and .get)', async () => {
    expect(await findings({ 'server.py': pyValidator(contained, 'if not v["valid"]:') })).toEqual(
      [],
    );
    rmSync(join(root, 'server.py'));
    const okKey = contained.replaceAll('"valid"', '"ok"');
    expect(
      await findings({ 'server.py': pyValidator(okKey, 'if not v.get("ok", False):') }),
    ).toEqual([]);
  });

  it('G7: rejects a result dict that only checks existence, or is truthy before the check', async () => {
    const exists = `if not os.path.exists(path):
        return {"valid": False}
    return {"valid": True}`;
    expect(await findings({ 'server.py': pyValidator(exists, 'if not v["valid"]:') })).toEqual([
      'PATH server.py:17 read/project',
    ]);
    rmSync(join(root, 'server.py'));
    const early = `if path.endswith(".tmp"):
        return {"valid": True, "error": None}
    ${contained}`;
    expect(await findings({ 'server.py': pyValidator(early, 'if not v["valid"]:') })).toEqual([
      'PATH server.py:21 read/project',
    ]);
    rmSync(join(root, 'server.py'));
    // A key the validator never sets says nothing about the check.
    expect(
      await findings({ 'server.py': pyValidator(contained, 'if not v.get("checked"):') }),
    ).toEqual(['PATH server.py:19 read/project']);
  });

  it('G7: TS validator returning { valid: false } on the reject path; an access()-only check is not enough', async () => {
    const tsServer = (
      check: string,
    ) => `${TS_HEADER}import { access, readFile } from 'node:fs/promises';
import path from 'node:path';
const ROOT = '/srv/work';
async function validate(target: string, root: string): Promise<{ valid: boolean; error?: string }> {
  ${check}
}
server.tool('read', { dir: z.string() }, async ({ dir }) => {
  const check = await validate(dir, ROOT);
  if (!check.valid) return { content: [] };
  return readFile(path.join(ROOT, dir, 'build.json'), 'utf8');
});`;
    const contains = `const real = path.resolve(root, target);
  const valid = real === root || real.startsWith(root + path.sep);
  if (!valid) return { valid: false, error: 'outside' };
  return { valid };`;
    expect(await findings({ 'a.ts': tsServer(contains) })).toEqual([]);
    rmSync(join(root, 'a.ts'));
    const exists = `try { await access(path.resolve(root, target)); } catch { return { valid: false }; }
  return { valid: true };`;
    expect(await findings({ 'a.ts': tsServer(exists) })).toEqual(['PATH a.ts:14 read/dir']);
  });

  it('G9: a spread plus an override taints only the overridden field', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}const DEFAULTS = { backend: { url: process.env.LLM_URL ?? '' }, model: 'm' };
async function run(opts: any) {
  await fetch(opts.backend.url, { body: opts.prompt });
  await fetch(opts.prompt);
}
async function wrap(text: string, opts: any) {
  return run({ ...opts, prompt: \`Summarise: \${text}\` });
}
server.tool('sum', { text: z.string() }, async ({ text }) => wrap(text, DEFAULTS));`,
      }),
    ).toEqual(['SSRF a.ts:7 sum/text']);
  });

  it('G9: fields already tainted in the spread object stay tainted, and a later spread can overwrite a key', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}const BASE = { url: 'https://api.example.com/v1', retries: 2 };
server.tool('a', { url: z.string(), note: z.string() }, async (args) => {
  const o = { ...args, note: 'fixed' };
  await fetch(o.url);
  await fetch(o.note);
  const p = { url: BASE.url, ...args };
  await fetch(p.url);
  const q = { ...BASE, ...{ retries: 3 } };
  await fetch(q.url);
});`,
      }),
    ).toEqual(['SSRF a.ts:7 a/url', 'SSRF a.ts:10 a/url']);
  });

  it('G9: a helper called with differently tainted fields is analysed per call', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}const BASE = { url: 'https://api.example.com/v1', prompt: '' };
async function call(o: any) {
  await fetch(o.url, { body: o.prompt });
}
// Same argument, different field: the second call must not reuse the first call's result.
server.tool('a', { text: z.string() }, async ({ text }) => {
  await call({ ...BASE, prompt: text });
  await call({ ...BASE, url: text });
});`,
      }),
    ).toEqual(['SSRF a.ts:6 a/text']);
  });

  it('G11: a leading unannotated parameter supplied by an inner decorator is not a tool argument', async () => {
    expect(
      await findings({
        'server.py': `import subprocess
from fastmcp import FastMCP
from vendor_auth import require_client

mcp = FastMCP("t")

@mcp.tool
@require_client("files")
def a(client, name: str) -> str:
    subprocess.run(client.base_cmd, shell=True)
    return subprocess.run(name, shell=True).stdout

@require_client("files")
@mcp.tool
def b(client, name: str) -> str:
    return subprocess.run(client, shell=True).stdout

@mcp.tool
def c(client, name: str) -> str:
    return subprocess.run(client, shell=True).stdout

@mcp.tool
@require_client("files")
def d(client, name):
    return subprocess.run(client, shell=True).stdout
`,
      }),
    ).toEqual([
      'CMDI server.py:11 a/name',
      'CMDI server.py:16 b/client',
      'CMDI server.py:20 c/client',
      'CMDI server.py:25 d/client',
    ]);
  });

  it('G11: a decorator in the scanned code must pass the function extra arguments', async () => {
    expect(
      await findings({
        'deco.py': `import functools

def logged(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        print("calling", func.__name__)
        return func(*args, **kwargs)
    return wrapper

def with_session(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        kwargs["session"] = open_session()
        return func(*args, **kwargs)
    return wrapper
`,
        'server.py': `import subprocess
from fastmcp import FastMCP
from deco import logged, with_session

mcp = FastMCP("t")

@mcp.tool
@logged
def a(cmd, timeout: int = 10) -> str:
    return subprocess.run(cmd, shell=True, timeout=timeout).stdout

@mcp.tool
@with_session
def b(session, name: str) -> str:
    return subprocess.run(session.cmd, shell=True).stdout
`,
      }),
    ).toEqual(['CMDI server.py:10 a/cmd']);
  });
});

describe('intended capability: informational severity (ADR-006)', () => {
  // `<cls> <line> <param> <severity>`, so each test pins both the flow and its rank.
  async function ranked(files: Record<string, string>): Promise<string[]> {
    write(files);
    const result = await scan(root);
    return result.findings.map(
      (f) =>
        `${f.cls} ${f.sink.line} ${f.source.param} ${f.severity}${f.intendedCapability ? ' (intended)' : ''}`,
    );
  }
  const PY = `import os
import subprocess
from pathlib import Path
from fastmcp import FastMCP

mcp = FastMCP("t")
`;

  it('TS: a caller-chosen output directory with no checks is informational', async () => {
    expect(
      await ranked({
        'a.ts': `${TS_HEADER}import path from 'node:path';
import { writeFile, readFile } from 'node:fs/promises';
server.tool('save', { dir: z.string(), text: z.string() }, async ({ dir, text }) => {
  await writeFile(path.join(dir, 'report.txt'), text);
});
server.tool('load', { file: z.string() }, async ({ file }) => readFile(file, 'utf8'));`,
      }),
    ).toEqual(['PATH 7 dir info (intended)', 'PATH 9 file info (intended)']);
  });

  it('TS: a name joined to a server directory stays a vulnerability', async () => {
    expect(
      await ranked({
        'a.ts': `${TS_HEADER}import path from 'node:path';
import { readFile } from 'node:fs/promises';
const EXPORT_DIR = '/srv/exports';
server.tool('get', { name: z.string() }, async ({ name }) => readFile(path.join(EXPORT_DIR, name)));
server.tool('get2', { name: z.string() }, async ({ name }) => readFile(\`./exports/\${name}\`));`,
      }),
    ).toEqual(['PATH 7 name high', 'PATH 8 name high']);
  });

  it('TS: a whole path behind a flawed containment check stays a vulnerability (CVE-2025-53110 shape)', async () => {
    expect(
      await ranked({
        'a.ts': `${TS_HEADER}import path from 'node:path';
import { readFile } from 'node:fs/promises';
const allowed = ['/srv/data'];
function validate(p: string): string {
  const abs = path.resolve(p);
  const ok = allowed.some((dir) => abs.startsWith(dir));
  if (!ok) throw new Error('denied');
  return abs;
}
server.tool('read', { p: z.string() }, async ({ p }) => readFile(validate(p), 'utf8'));`,
      }),
    ).toEqual(['PATH 13 p high']);
  });

  it('TS: a whole command is informational; a spliced or prefix-checked one is not', async () => {
    expect(
      await ranked({
        'a.ts': `${TS_HEADER}import { exec } from 'node:child_process';
server.tool('run', { command: z.string() }, async ({ command }) => exec(command));
server.tool('log', { ref: z.string() }, async ({ ref }) => exec(\`git log \${ref}\`));
server.tool('aws', { cmd: z.string() }, async ({ cmd }) => {
  if (!cmd.startsWith('aws ')) throw new Error('only aws');
  exec(cmd);
});`,
      }),
    ).toEqual(['CMDI 5 command info (intended)', 'CMDI 6 ref critical', 'CMDI 9 cmd critical']);
  });

  it('TS: SSRF and code evaluation are never downgraded', async () => {
    expect(
      await ranked({
        'a.ts': `${TS_HEADER}server.tool('get', { url: z.string() }, async ({ url }) => fetch(url));
server.tool('calc', { expr: z.string() }, async ({ expr }) => eval(expr));`,
      }),
    ).toEqual(['SSRF 4 url high', 'CODE 5 expr critical']);
  });

  it('Python: a save directory and names under it are informational', async () => {
    expect(
      await ranked({
        'server.py': `${PY}
@mcp.tool()
def download(paper_id: str, save_path: str = "./downloads") -> str:
    os.makedirs(save_path, exist_ok=True)
    out = f"{save_path}/{paper_id.replace('/', '_')}.pdf"
    with open(out, "wb") as f:
        f.write(b"")
    return out
`,
      }),
    ).toEqual([
      'PATH 10 save_path info (intended)',
      'PATH 12 save_path info (intended)',
      'PATH 12 paper_id info (intended)',
    ]);
  });

  it('Python: a name joined to a server directory, or behind a prefix check, stays a vulnerability', async () => {
    expect(
      await ranked({
        'server.py': `${PY}WORKSPACE = "/srv/ws"
ALLOWED = "/srv/data"

@mcp.tool()
def a(name: str) -> str:
    return open(os.path.join(WORKSPACE, name)).read()

@mcp.tool()
def b(name: str) -> str:
    return (Path(WORKSPACE) / name).read_text()

@mcp.tool()
def c(path: str) -> str:
    if not os.path.abspath(path).startswith(ALLOWED):
        raise ValueError("denied")
    return open(path).read()
`,
      }),
    ).toEqual(['PATH 12 name high', 'PATH 16 name high', 'PATH 22 path high']);
  });

  it('Python: a value checked anywhere (character class, membership) is not downgraded', async () => {
    expect(
      await ranked({
        'server.py': `${PY}ALLOWED = {"ls", "pwd"}

@mcp.tool()
def a(cls_name: str) -> str:
    if not cls_name.replace(".", "").isalnum():
        return "bad"
    return open(cls_name.replace(".", os.sep) + ".txt").read()

@mcp.tool()
def b(command: str) -> str:
    if command.split()[0] not in ALLOWED:
        return "denied"
    return subprocess.run(command, shell=True, capture_output=True).stdout

@mcp.tool()
def c(command: str) -> str:
    return subprocess.run(command, shell=True, capture_output=True).stdout
`,
      }),
    ).toEqual([
      'PATH 13 cls_name high',
      'CMDI 19 command critical',
      'CMDI 23 command info (intended)',
    ]);
  });

  it('Python: argv items spread after cmd /c are spliced, not a whole command (Windows batch route)', async () => {
    expect(
      await ranked({
        'server.py': `${PY}
def run(command):
    if os.name == "nt":
        command = ["cmd", "/c", *command]
    subprocess.run(command)

@mcp.tool()
def decode(output_dir: str) -> str:
    run(["apktool", "d", "app.apk", "-o", output_dir])
    return "ok"
`,
      }),
    ).toEqual(['CMDI 11 output_dir critical']);
  });

  it('Python: a directory checked by a validator counts as a base for names joined to it', async () => {
    expect(
      await ranked({
        'server.py': `${PY}WS = "/srv/ws"

def validate(p):
    real = os.path.realpath(p)
    if not (real == WS or real.startswith(WS + os.sep)):
        return {"valid": False}
    return {"valid": True}

@mcp.tool()
def resources(project_dir: str, kind: str) -> list:
    if not validate(project_dir)["valid"]:
        return []
    return os.listdir(os.path.join(project_dir, "res", kind))
`,
      }),
    ).toEqual(['PATH 19 kind high']);
  });

  it('a guard on a user validator counts as a check, even if the validator only tests existence', async () => {
    expect(
      await ranked({
        'server.py': `${PY}
def validate(p):
    if not os.path.exists(p):
        return {"valid": False}
    return {"valid": True}

def audit(p):
    print("reading", p)

@mcp.tool()
def read(project_dir: str) -> str:
    check = validate(project_dir)
    if not check["valid"]:
        return ""
    return open(project_dir).read()

@mcp.tool()
def logged(target: str) -> str:
    audit(target)
    return open(target).read()
`,
      }),
    ).toEqual(['PATH 21 project_dir high', 'PATH 26 target info (intended)']);
  });

  it('keeps the higher rank when one path is caller-chosen and another joins a server base', async () => {
    expect(
      await ranked({
        'server.py': `${PY}BASE = "/srv/out"

@mcp.tool()
def save(out_dir: str) -> str:
    if os.path.isabs(out_dir):
        p = Path(out_dir)
    else:
        p = Path(BASE) / out_dir
    with open(p / "audio.mp3", "wb") as f:
        f.write(b"")
    return str(p)
`,
      }),
    ).toEqual(['PATH 15 out_dir high']);
  });
});

describe('class-based servers: this, instance fields, method validators', () => {
  const LOW = `import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
`;

  it('follows this.method() from a handler registered inside a class method', async () => {
    expect(
      await findings({
        'a.ts': `${LOW}import { exec } from 'child_process';
class S {
  server = new Server({ name: 'x', version: '1' }, {});
  constructor() { this.setup(); }
  private run(cmd: string) { exec(cmd); }
  private setup() {
    this.server.setRequestHandler(CallToolRequestSchema, async (req) => {
      const { q } = req.params.arguments as { q: string };
      this.run(\`grep \${q} log.txt\`);
    });
  }
}`,
      }),
    ).toEqual(['CMDI a.ts:7 */q']);
  });

  it('a function expression handler rebinds this (no class instance)', async () => {
    expect(
      await findings({
        'a.ts': `${LOW}import { exec } from 'child_process';
class S {
  server = new Server({ name: 'x', version: '1' }, {});
  private run(cmd: string) { exec(cmd); }
  setup() {
    this.server.setRequestHandler(CallToolRequestSchema, async function (req) {
      this.run(req.params.arguments.q);
    });
  }
}`,
      }),
    ).toEqual([]);
  });

  it('resolves a JS field from new Cls(this) and a dynamic import of the server class', async () => {
    expect(
      await findings({
        'mcp/server.js': `${LOW}export class Srv {
  constructor(explorer) {
    this.explorer = explorer;
    this.server = new Server({ name: 'x' }, {});
    this.server.setRequestHandler(CallToolRequestSchema, async (req) => this.save(req.params.arguments));
  }
  async save(args) { return this.explorer.exportState(args.filepath); }
}`,
        'index.js': `export class Explorer {
  async exportState(filepath) {
    const fs = await import('fs');
    fs.writeFileSync(filepath, '{}');
  }
  async start() {
    const { Srv } = await import('./mcp/server.js');
    return new Srv(this);
  }
}`,
      }),
    ).toEqual(['PATH index.js:4 */filepath']);
  });

  it('a validator method on a typed field (this.paths.check) sanitises the path', async () => {
    const server = (check: string) => `${TS_HEADER}import { readFileSync } from 'fs';
import path from 'path';
class Paths {
  constructor(private readonly root: string) {}
  check(p: string): string {
    const full = path.resolve(this.root, p);
    if (!this.inside(full)) throw new Error('outside');
    return full;
  }
  private inside(full: string): boolean {
    return full === this.root || full.startsWith(this.root + path.sep);
  }
}
class App {
  private paths: Paths = new Paths('/srv/data');
  constructor() {
    server.tool('read', { p: z.string() }, async ({ p }) => {
      ${check}
      return { content: [{ type: 'text', text: readFileSync(path.join('/srv/data', p), 'utf8') }] };
    });
  }
}`;
    expect(await findings({ 'a.ts': server('this.paths.check(p);') })).toEqual([]);
    expect(await findings({ 'a.ts': server('') })).toEqual(['PATH a.ts:22 read/p']);
  });

  it("Object.keys of an object literal is its literal keys; .map(() => '?') carries the callback's value", async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import Database from 'better-sqlite3';
const db = new Database('x.db');
function update(id: string, fields: Record<string, unknown>) {
  const set = Object.keys(fields).map((k) => \`\${k} = ?\`).join(', ');
  db.prepare(\`UPDATE t SET \${set} WHERE id = ?\`).run(...Object.values(fields), id);
}
server.tool('rename', { id: z.string(), title: z.string(), tags: z.array(z.string()) }, async ({ id, title, tags }) => {
  update(id, { title });
  db.prepare(\`SELECT * FROM t WHERE tag IN (\${tags.map(() => '?').join(',')})\`).all(...tags);
  db.prepare(\`SELECT * FROM t WHERE tag IN (\${tags.map((t) => \`'\${t}'\`).join(',')})\`).all();
});`,
      }),
    ).toEqual(['SQLI a.ts:13 rename/tags']);
  });

  it('replace() with a global negated word class cleans CMDI/SQLI, and PATH only without a dot', async () => {
    const tool = (expr: string) => `${TS_HEADER}import { exec } from 'child_process';
import { readFileSync } from 'fs';
server.tool('t', { n: z.string() }, async ({ n }) => {
  const s = ${expr};
  exec(\`echo \${s}\`);
  readFileSync(\`/srv/\${s}.txt\`);
});`;
    expect(await findings({ 'a.ts': tool("n.replace(/[^a-z0-9_-]/gi, '_')") })).toEqual([]);
    expect(await findings({ 'a.ts': tool("n.replace(/[^\\w.-]/g, '')") })).toEqual([
      'PATH a.ts:9 t/n',
    ]);
    expect(await findings({ 'a.ts': tool("n.replace(/[^a-z0-9]/i, '_')") })).toEqual([
      'CMDI a.ts:8 t/n',
      'PATH a.ts:9 t/n',
    ]);
  });
});

describe('factories, mixins and keyword splats', () => {
  const PY = `import os
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")
`;

  it('TS: a module-level instance from a factory (declared or returned class) has its methods followed', async () => {
    const src = (factory: string) => `${TS_HEADER}import { exec } from 'child_process';
class Runner {
  go(cmd: string) { exec(cmd); }
}
${factory}
const runner = getRunner();
server.tool('run', { cmd: z.string() }, async ({ cmd }) => { runner.go(cmd); });`;
    expect(
      await findings({ 'a.ts': src('function getRunner() { return new Runner(); }') }),
    ).toEqual(['CMDI a.ts:6 run/cmd']);
    expect(
      await findings({
        'a.ts': src(
          'let cached: any;\nfunction getRunner(): Runner { return cached ?? (cached = makeIt()); }',
        ),
      }),
    ).toEqual(['CMDI a.ts:6 run/cmd']);
  });

  it('TS: a validator that pins one field of an options object does not clean the object', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { exec } from 'child_process';
class Tool {
  run(options: { op: string; user: string }) {
    const op = options.op;
    switch (op) {
      case 'info':
        exec(\`id \${options.user}\`);
        return;
      default:
        throw new Error('unknown');
    }
  }
}
const tool = new Tool();
server.tool('t', { op: z.string(), user: z.string() }, async (args) => {
  const r = tool.run(args);
  exec(\`finger \${args.user}\`);
  return r;
});`,
      }),
    ).toEqual(['CMDI a.ts:10 t/user', 'CMDI a.ts:20 t/user']);
  });

  it('Python: a factory annotated -> Optional[Cls] and inherited mixin methods, in C3 order past a Protocol stub', async () => {
    expect(
      await findings({
        'server.py': `${PY}from typing import Optional, Protocol


class Proto(Protocol):
    def read(self, p: str) -> str: ...


class IssuesMixin(Proto):
    def summary(self, p: str) -> str:
        return self.read(p)


class FilesMixin(Proto):
    def read(self, p: str) -> str:
        return open(p).read()


class Client(IssuesMixin, FilesMixin):
    pass


def get_client() -> Optional[Client]:
    return CACHE.get("client")


@mcp.tool()
def show(p: str) -> str:
    client = get_client()
    return client.summary(p)
`,
      }),
    ).toEqual(['PATH server.py:19 show/p']);
  });

  it('Python: **dict arguments reach **kwargs and named parameters; *args gets the rest', async () => {
    expect(
      await findings({
        'server.py': `${PY}import subprocess


def run(cmd: str = "true", **kwargs) -> None:
    subprocess.run(cmd, shell=True)
    os.remove(kwargs["target"])


def many(first: str, *rest: str) -> None:
    for r in rest:
        os.remove(r)


@mcp.tool()
def t(cmd: str, target: str, extra: str) -> None:
    opts = {"cmd": cmd, "target": target}
    run(**opts)
    many("a", "b", extra)
`,
      }),
    ).toEqual([
      'CMDI server.py:9 t/cmd',
      'PATH server.py:10 t/target',
      'PATH server.py:15 t/extra',
    ]);
  });

  it('Python: calls inside a comprehension see the loop variable', async () => {
    expect(
      await findings({
        'server.py': `${PY}

def load(p: str) -> str:
    return open(p).read()


@mcp.tool()
def t(paths: str) -> list:
    return [load(p.strip()) for p in paths.split(",") if p]
`,
      }),
    ).toEqual(['PATH server.py:8 t/paths']);
  });
});

describe('registration shapes: trailing options, local wrappers, mcp.tool()(fn), handler maps', () => {
  it('finds the handler of server.tool() when an options object follows it', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { exec } from 'child_process';
const Schema = z.object({ dev: z.string() });
server.tool('t', Schema.shape, async (args: any) => {
  exec(\`adb -s \${args.dev} devices\`);
}, { description: 'x' });`,
      }),
    ).toEqual(['CMDI a.ts:7 t/dev']);
  });

  it('follows a local wrapper around registerTool to the tools it registers', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { exec } from 'child_process';
const tool = (name: string, shape: Record<string, z.ZodTypeAny>, cb: (a: any) => Promise<string>) => {
  server.registerTool(name, { inputSchema: shape }, async (args: any) => ({ content: [{ type: 'text', text: await cb(args) }] }));
};
tool('run', { cmd: z.string(), n: z.number() }, async ({ cmd, n }) => {
  exec(\`echo \${cmd} \${n}\`);
  return '';
});`,
      }),
    ).toEqual(['CMDI a.ts:9 run/cmd']);
  });

  it('treats mcp.tool()(fn) like the decorator, for nested and module functions', async () => {
    expect(
      await findings({
        'server.py': `import os
from fastmcp import FastMCP
mcp = FastMCP("t")

def top(cmd: str) -> str:
    return os.popen(cmd).read()

def register():
    def inner(cmd: str, n: int) -> str:
        os.system(f"echo {cmd} {n}")
        return ""
    mcp.tool(name="nested")(inner)
    mcp.tool()(top)
`,
      }),
    ).toEqual(['CMDI server.py:6 top/cmd', 'CMDI server.py:10 nested/cmd']);
  });

  it('runs functions stored under declared tool names when CallTool dispatches by a computed key', async () => {
    const server = (
      dispatch: string,
    ) => `import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { readFileSync } from 'fs';
const tools = [{ name: 'read', description: '', inputSchema: { type: 'object' } }];
const handlers: Record<string, (a: any) => any> = {
  read(a) { return readFileSync(a.path, 'utf8'); },
  other: async (a: any) => readFileSync(a.path, 'utf8'),
};
const server = new Server({ name: 't', version: '1' }, { capabilities: { tools: {} } });
server.setRequestHandler(CallToolRequestSchema, async (req) => ${dispatch});`;
    expect(
      await findings({ 'a.ts': server('handlers[req.params.name](req.params.arguments)') }),
    ).toEqual(['PATH a.ts:6 read/path']);
    // No computed lookup: the map is not a dispatch table.
    expect(await findings({ 'a.ts': server('({ content: [] })') })).toEqual([]);
  });

  it('basename(), a hash digest and a fixed-origin fetch response carry no argument taint', async () => {
    expect(
      await findings({
        'a.ts': `${TS_HEADER}import { readFileSync, writeFileSync } from 'fs';
import { basename, join } from 'path';
import { createHash } from 'crypto';
server.tool('t', { p: z.string(), q: z.string(), u: z.string() }, async ({ p, q, u }) => {
  writeFileSync(join('/tmp/out', basename(p)), 'x');
  writeFileSync(join('/tmp/out', createHash('sha1').update(p).digest('hex')), 'x');
  const fixed: any = await (await fetch('https://api.example.com/s', { method: 'POST', body: q })).json();
  readFileSync(join('/srv', fixed.path));
  const chosen: any = await (await fetch(u)).json();
  readFileSync(join('/srv', chosen.path));
});`,
      }),
    ).toEqual(['SSRF a.ts:12 t/u', 'PATH a.ts:13 t/u']);
  });
});

describe('Python: self in nested tools, instance fields, SQL helpers', () => {
  const PY = `from mcp.server.fastmcp import FastMCP
`;

  it('a tool nested in a method calls self.method(), through a call_tool(name, {...}) dispatcher', async () => {
    expect(
      await findings({
        'server.py': `${PY}
class M:
    def __init__(self, conn):
        self.conn = conn

    def register(self, mcp):
        @mcp.tool("tables")
        async def tables_tool(db: str, owner: str) -> str:
            return await self.call_tool("tables", {"db": db, "owner": owner})

        @mcp.tool()
        async def drop(name: str) -> str:
            return await self.call_tool("drop", {"name": name})

    async def call_tool(self, name, arguments):
        if name == "tables":
            return await self._tables(arguments)
        elif name == "drop":
            return await self._drop(arguments)

    async def _tables(self, arguments):
        db = arguments.get("db")
        self.conn.cursor().execute(f"SHOW TABLES FROM {db}")

    async def _drop(self, arguments):
        self.conn.cursor().execute("DELETE FROM t WHERE name = ?", (arguments.get("name"),))
`,
      }),
    ).toEqual(['SQLI server.py:24 tables/db']);
  });

  it('instance fields typed by the constructor call, a typed parameter or an annotation; conflicting ones are not', async () => {
    const src = (init: string) => `${PY}import sqlite3


class Repo:
    def __init__(self, conn):
        self.conn = conn

    def find(self, who):
        self.conn.cursor().execute(f"SELECT * FROM u WHERE name = '{who}'")


class Other:
    def find(self, who):
        return who


class Svc:
    def __init__(self, repo: Repo):
${init}

    def register(self, mcp):
        @mcp.tool()
        def lookup(who: str) -> str:
            return self.repo.find(who)
`;
    expect(
      await findings({ 'server.py': src('        self.repo = Repo(sqlite3.connect("x"))') }),
    ).toEqual(['SQLI server.py:10 lookup/who']);
    expect(await findings({ 'server.py': src('        self.repo = repo') })).toEqual([
      'SQLI server.py:10 lookup/who',
    ]);
    expect(await findings({ 'server.py': src('        self.repo: Repo = make()') })).toEqual([
      'SQLI server.py:10 lookup/who',
    ]);
    expect(
      await findings({
        'server.py': src('        self.repo = Repo(None)\n        self.repo = Other()'),
      }),
    ).toEqual([]);
  });

  it('a helper on an unresolved connection manager: the SQL-like argument, never the session id', async () => {
    const src = (call: string) => `${PY}
class X:
    def __init__(self, cm=None):
        self.cm = cm

    def register(self, mcp):
        @mcp.tool()
        async def t(db: str, sid: str) -> str:
${call}
`;
    expect(
      await findings({
        'server.py': src(
          '            query = f"SHOW TABLES FROM `{db}`"\n            return await self.cm.execute_query(sid, query, None)',
        ),
      }),
    ).toEqual(['SQLI server.py:11 t/db']);
    expect(
      await findings({
        'server.py': src(
          '            return await self.cm.execute_query(sid, "SELECT 1 FROM t WHERE a = %s", (db,))',
        ),
      }),
    ).toEqual([]);
  });

  it('a helper of our own is reported where it is called, once, and one without a sql parameter is followed', async () => {
    expect(
      await findings({
        'server.py': `${PY}from qe import execute_sql_query, run_query

mcp = FastMCP("t")


@mcp.tool()
async def t(db: str, sql: str) -> str:
    await run_query("tables", db)
    return await execute_sql_query(sql=f"USE \`{db}\`; {sql}", conn=None)
`,
        'qe.py': `import sqlite3


async def execute_sql_query(sql, conn, **kwargs):
    return sqlite3.connect("x").execute(sql)


async def run_query(kind, value):
    return sqlite3.connect("x").execute(f"SELECT * FROM {kind} WHERE v = '{value}'")
`,
      }),
    ).toEqual(['SQLI qe.py:9 t/db', 'SQLI server.py:10 t/db']);
  });

  it('classmethod validators reached through module aliases, a truthiness guard and a ternary clean the name', async () => {
    const sec = `import re


class Invalid(Exception):
    pass


class Sql:
    PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

    @classmethod
    def validate_identifier(cls, name: str) -> str:
        if not cls.PATTERN.match(name):
            raise Invalid(name)
        return name

    @classmethod
    def quote_identifier(cls, name: str) -> str:
        return f"\`{cls.validate_identifier(name)}\`"


validate_identifier = Sql.validate_identifier
quote_identifier = Sql.quote_identifier
`;
    const src = (body: string) => `${PY}import sqlite3
from sec import Invalid, quote_identifier, validate_identifier

mcp = FastMCP("t")


@mcp.tool()
def t(db: str = "") -> str:
${body}
    return sqlite3.connect("x").execute(query)
`;
    const guarded = `    try:
        if db:
            validate_identifier(db)
    except Invalid:
        return ""
    query = f"SELECT * FROM {db}.t"`;
    expect(await findings({ 'sec.py': sec, 'server.py': src(guarded) })).toEqual([]);
    expect(
      await findings({
        'sec.py': sec,
        'server.py': src(
          '    safe = quote_identifier(db) if db else None\n    query = f"SHOW TABLES FROM {safe}"',
        ),
      }),
    ).toEqual([]);
    expect(
      await findings({
        'sec.py': sec,
        'server.py': src('    query = f"SELECT * FROM {db}.t" if db else "SELECT 1"'),
      }),
    ).toEqual(['SQLI server.py:11 t/db']);
  });

  it('min/max against a number is numeric, so a LIMIT built from it is not reported', async () => {
    const src = (expr: string) => `from mcp.server import Server
import sqlite3

server = Server("t")


@server.call_tool()
async def call(name, arguments):
    limit = ${expr}
    return sqlite3.connect("x").execute(f"SELECT * FROM t LIMIT {limit}")
`;
    expect(await findings({ 'server.py': src('min(arguments.get("limit", 5), 20)') })).toEqual([]);
    expect(await findings({ 'server.py': src('arguments.get("limit", 5)') })).toEqual([
      'SQLI server.py:10 */*',
    ]);
  });

  it('a hex digest of tool input is clean in a file name', async () => {
    expect(
      await findings({
        'server.py': `${PY}import hashlib

mcp = FastMCP("t")


@mcp.tool()
def t(sql: str) -> str:
    name = hashlib.md5(sql.encode()).hexdigest()[:8]
    return open(f"/tmp/explain_{name}.txt", "w").write(sql)
`,
      }),
    ).toEqual([]);
  });
});

describe('framework tool registries that serve MCP themselves (ADR-008)', () => {
  const registry = `_TOOLS = {}


def register_tool(name):
    def decorator(fn):
        _TOOLS[name] = fn
        return fn

    return decorator
`;
  const tools = `from registry import register_tool


def setup():
    def _path(name):
        import os

        p = os.path.realpath(os.path.join("/srv/notes", name))
        if not p.startswith("/srv/notes" + os.sep):
            raise ValueError(name)
        return p

    @register_tool("notes.read")
    def read(name: str) -> str:
        import os

        return open(os.path.join("/srv/notes", name)).read()

    @register_tool("notes.delete")
    def delete(name: str) -> str:
        import os

        os.remove(_path(name))
`;
  const dispatcher = `from registry import _TOOLS


def handle(msg):
    if msg["method"] == "tools/call":
        return _TOOLS[msg["params"]["name"]](**msg["params"]["arguments"])
`;

  it('functions registered with a project decorator are tools when the project dispatches tools/call', async () => {
    expect(
      await findings({ 'registry.py': registry, 'tools.py': tools, 'server.py': dispatcher }),
    ).toEqual(['PATH tools.py:17 notes.read/name']);
  });

  it('without a tools/call dispatcher the registry is not MCP, so nothing is reported', async () => {
    expect(
      await findings({
        'registry.py': registry,
        'tools.py': tools,
        'server.py': dispatcher.replace('tools/call', 'run'),
      }),
    ).toEqual([]);
  });

  it('function-local imports resolve, including re-export cycles, and sys.executable -c is not a shell', async () => {
    expect(
      await findings({
        'pkg/__init__.py': 'from .a import helper\n',
        'pkg/a.py': 'from pkg import helper\n',
        'server.py': `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")


@mcp.tool()
def t(name: str) -> str:
    import subprocess
    import sys
    from pkg import helper

    helper(name)
    subprocess.run([sys.executable, "-c", "import sys; print(sys.argv[1])", name])
    subprocess.run(["sh", "-c", f"cat {name}"])
`,
      }),
    ).toEqual(['CMDI server.py:14 t/name']);
  });
});

describe('browser navigation as SSRF (ADR-009)', () => {
  async function severities(files: Record<string, string>): Promise<string[]> {
    return (await scanFiles(files)).map(
      (f) => `${f.severity} ${f.cls} ${f.sink.line} ${f.tool}/${f.source.param}`,
    );
  }
  const ts = (check: string) => `${TS_HEADER}import puppeteer from 'puppeteer';
server.tool('open', { url: z.string() }, async ({ url }) => {
  const u = new URL(url);
${check}
  const page = await (await puppeteer.launch()).newPage();
  await page.goto(u.href);
});`;

  it('TS: an unchecked caller URL is informational, a scheme-only check keeps it high, an allowlist cleans it', async () => {
    expect(await severities({ 'a.ts': ts('') })).toEqual(['info SSRF 9 open/url']);
    expect(
      await severities({ 'a.ts': ts("  if (u.protocol !== 'https:') throw new Error('scheme');") }),
    ).toEqual(['high SSRF 9 open/url']);
    expect(
      await severities({
        'a.ts': ts(
          "  if (!new Set(['docs.example.com']).has(u.hostname)) throw new Error('host');",
        ),
      }),
    ).toEqual([]);
  });

  it('TS: pathToFileURL(p) is a file:// URL, so opening it is not SSRF', async () => {
    expect(
      await severities({
        'a.ts': `${TS_HEADER}import puppeteer from 'puppeteer';
import { pathToFileURL } from 'node:url';
server.tool('render', { name: z.string() }, async ({ name }) => {
  const page = await (await puppeteer.launch()).newPage();
  await page.goto(pathToFileURL(name + '.html').href);
});`,
      }),
    ).toEqual([]);
  });

  it('TS: a goto method of our own class is followed, not treated as navigation', async () => {
    expect(
      await severities({
        'a.ts': `${TS_HEADER}class Router {
  goto(route: string) { return route.toUpperCase(); }
}
const router = new Router();
server.tool('nav', { route: z.string() }, async ({ route }) => ({ content: [{ type: 'text', text: router.goto(route) }] }));`,
      }),
    ).toEqual([]);
  });

  it('Python: Playwright page.goto(url) is navigation', async () => {
    expect(
      await severities({
        'server.py': `from mcp.server.fastmcp import FastMCP
from playwright.async_api import async_playwright

mcp = FastMCP("t")


@mcp.tool()
async def open_page(url: str) -> str:
    async with async_playwright() as p:
        page = await (await p.chromium.launch()).new_page()
        await page.goto(url)
        return await page.title()
`,
      }),
    ).toEqual(['info SSRF 11 open_page/url']);
  });
});

describe('host checks that redirects bypass (ADR-013)', () => {
  async function rules(files: Record<string, string>): Promise<string[]> {
    return (await scanFiles(files)).map(
      (f) => `${f.severity} ${f.ruleId} ${f.sink.line} ${f.sink.call} ${f.tool}/${f.source.param}`,
    );
  }
  const py = (client: string, call: string, after = '') => `from urllib.parse import urlparse
import httpx
import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")
ALLOWED = {"docs.example.com"}
${client}


@mcp.tool()
async def fetch(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED:
        raise ValueError("host not allowed")
    r = ${call}
${after}    return r.text
`;

  it('Python: a module-level httpx client with follow_redirects=True is reported medium behind a host check', async () => {
    expect(
      await rules({
        'server.py': py('HTTP = httpx.AsyncClient(follow_redirects=True)', 'await HTTP.get(url)'),
      }),
    ).toEqual(['medium MCPSAFE-SSRF-002 16 httpx.client.get fetch/url']);
  });

  it('Python: httpx without follow_redirects, or with a request event hook, is clean', async () => {
    expect(
      await rules({ 'server.py': py('HTTP = httpx.AsyncClient()', 'await HTTP.get(url)') }),
    ).toEqual([]);
    expect(await rules({ 'server.py': py('', 'httpx.get(url)') })).toEqual([]);
    expect(
      await rules({
        'server.py': py(
          'HTTP = httpx.AsyncClient(follow_redirects=True, event_hooks={"request": [check_host]})',
          'await HTTP.get(url)',
        ),
      }),
    ).toEqual([]);
    expect(
      await rules({
        'server.py': py(
          'HTTP = httpx.AsyncClient(follow_redirects=True)',
          'await HTTP.get(url, follow_redirects=False)',
        ),
      }),
    ).toEqual([]);
  });

  it('Python: requests follows redirects unless allow_redirects=False; a response.url re-check is clean', async () => {
    expect(await rules({ 'server.py': py('', 'requests.get(url, timeout=5)') })).toEqual([
      'medium MCPSAFE-SSRF-002 16 requests.get fetch/url',
    ]);
    expect(await rules({ 'server.py': py('', 'requests.head(url)') })).toEqual([]);
    expect(
      await rules({ 'server.py': py('', 'requests.get(url, allow_redirects=False)') }),
    ).toEqual([]);
    expect(
      await rules({
        'server.py': py(
          '',
          'requests.get(url)',
          '    if urlparse(r.url).hostname not in ALLOWED:\n        raise ValueError("redirected")\n',
        ),
      }),
    ).toEqual([]);
  });

  it('Python: an unchecked URL stays high, and a scheme-only check is not a host check', async () => {
    const src = py('', 'requests.get(url)').replace(
      'parsed.scheme != "https" or parsed.hostname not in ALLOWED',
      'parsed.scheme != "https"',
    );
    expect(await rules({ 'server.py': src })).toEqual([
      'high MCPSAFE-SSRF-001 16 requests.get fetch/url',
    ]);
  });

  const ts = (call: string, after = '') => `${TS_HEADER}import axios from 'axios';
const ALLOWED = new Set(['docs.example.com']);
server.tool('fetch', { url: z.string() }, async ({ url }) => {
  const u = new URL(url);
  if (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) throw new Error('host');
  const res = await ${call};
${after}  return { content: [{ type: 'text', text: String(res) }] };
});`;

  it('TS: fetch and axios follow redirects by default; redirect off, maxRedirects: 0 or a res.url re-check is clean', async () => {
    expect(await rules({ 'a.ts': ts('fetch(u)') })).toEqual([
      'medium MCPSAFE-SSRF-002 9 fetch fetch/url',
    ]);
    expect(await rules({ 'a.ts': ts('axios.get(u.href, { timeout: 5000 })') })).toEqual([
      'medium MCPSAFE-SSRF-002 9 axios.get fetch/url',
    ]);
    expect(await rules({ 'a.ts': ts("fetch(u, { redirect: 'manual' })") })).toEqual([]);
    expect(await rules({ 'a.ts': ts('axios.get(u.href, { maxRedirects: 0 })') })).toEqual([]);
    expect(await rules({ 'a.ts': ts('fetch(u, options)') })).toEqual([]);
    expect(
      await rules({
        'a.ts': ts(
          'fetch(u)',
          "  if (!ALLOWED.has(new URL(res.url).hostname)) throw new Error('redirected');\n",
        ),
      }),
    ).toEqual([]);
  });

  it('TS: http.get never follows redirects, so a host check is enough', async () => {
    expect(await rules({ 'a.ts': `import http from 'node:http';\n${ts('http.get(u)')}` })).toEqual(
      [],
    );
  });
});

describe('library sinks seen in real CVEs', () => {
  async function severities(files: Record<string, string>): Promise<string[]> {
    return (await scanFiles(files)).map(
      (f) => `${f.severity} ${f.cls} ${f.sink.line} ${f.sink.call} ${f.tool}/${f.source.param}`,
    );
  }

  it('TS: Playwright download.saveAs(path) writes a file; a saveAs of our own class is followed', async () => {
    expect(
      await severities({
        'a.ts': `${TS_HEADER}import { chromium } from 'playwright';
server.tool('download', { url: z.string(), dir: z.string() }, async ({ url, dir }) => {
  const page = await (await chromium.launch()).newPage();
  const pending = page.waitForEvent('download');
  await page.click('a#' + 'file');
  const download = await pending;
  await download.saveAs(dir + '/' + download.suggestedFilename());
});`,
      }),
    ).toEqual(['info PATH 10 download.saveAs download/dir']);
    expect(
      await severities({
        'a.ts': `${TS_HEADER}class Doc {
  saveAs(title: string) { return title.trim(); }
}
server.tool('rename', { title: z.string() }, async ({ title }) => ({ content: [{ type: 'text', text: new Doc().saveAs(title) }] }));`,
      }),
    ).toEqual([]);
  });

  it('TS: a caller-chosen host in contentful-export options is SSRF; other option fields are not', async () => {
    const tool = (opts: string) => `${TS_HEADER}import contentfulExport from 'contentful-export';
server.tool('export_space', { spaceId: z.string(), host: z.string().optional() }, async (args) => {
  const result = await contentfulExport(${opts});
  return { content: [{ type: 'text', text: String(result.entries.length) }] };
});`;
    expect(
      await severities({ 'a.ts': tool('{ ...args, managementToken: process.env.TOKEN }') }),
    ).toEqual(['high SSRF 6 contentful-export export_space/host']);
    expect(
      await severities({
        'a.ts': tool(
          "{ spaceId: args.spaceId, managementToken: process.env.TOKEN, host: 'api.contentful.com' }",
        ),
      }),
    ).toEqual([]);
  });

  it('Python: Path.mkdir and os.makedirs create caller-named directories; mkdir on a non-Path is not a sink', async () => {
    expect(
      await severities({
        'server.py': `import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")


@mcp.tool()
def create(filepath: str, out_dir: str) -> str:
    Path(filepath).parent.mkdir(parents=True, exist_ok=True)
    os.makedirs(out_dir, exist_ok=True)
    return "ok"


@mcp.tool()
def remote(sftp, name: str) -> str:
    sftp.mkdir(name)
    return "ok"
`,
      }),
    ).toEqual([
      'info PATH 10 Path.mkdir create/filepath',
      'info PATH 11 os.makedirs create/out_dir',
    ]);
  });

  it('Python: GitPython repo.index.add(files) only in a module that imports git', async () => {
    const server = (imp: string) => `${imp}
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("t")


@mcp.tool()
def git_add(repo_path: str, files: list[str]) -> str:
    repo = Repo(repo_path)
    repo.index.add(files)
    return "staged"
`;
    expect(await severities({ 'server.py': server('from git import Repo') })).toEqual([
      'info PATH 10 repo.index.add git_add/files',
    ]);
    expect(await severities({ 'server.py': server('from vectors import Repo') })).toEqual([]);
  });
});

describe('tools registered from descriptor objects', () => {
  const server = `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { tools } from './tools.js';
const server = new McpServer({ name: 't', version: '1' });
Object.values(tools()).forEach((t) => {
  server.registerTool(t.title, { inputSchema: t.inputParams }, t.tool);
});`;
  const tools = (shape: string) => `import { exec } from 'node:child_process';
import { z } from 'zod';
const Base = z.object({ cwd: z.string() });
const Params = ${shape};
function wrap(h) {
  return async (a) => { try { return await h(a); } catch { return { content: [] }; } };
}
function makeRun(config) {
  async function tool(args) {
    const opts = { ...args };
    exec(\`ls \${opts.dir}\`);
    return { content: [] };
  }
  return wrap(tool);
}
export function tools() {
  const run = makeRun({});
  return { run: { title: 'list_dir', inputParams: Params.shape, tool: run } };
}`;
  async function found(shape: string): Promise<string[]> {
    return (await scanFiles({ 'server.ts': server, 'tools.ts': tools(shape) })).map(
      (f) => `${f.cls} ${f.sink.line} ${f.tool}/${f.source.param}`,
    );
  }

  it('finds the handler through a factory and a pass-through wrapper', async () => {
    expect(await found('Base.extend({ dir: z.string() })')).toEqual(['CMDI 11 list_dir/dir']);
  });

  it('a fully known schema drops undeclared keys; a spread in it keeps them possible', async () => {
    expect(await found('Base.extend({ depth: z.number() })')).toEqual([]);
    expect(await found('z.object({ ...Base.shape, depth: z.number() })')).toEqual([
      'CMDI 11 list_dir/dir',
    ]);
  });

  it('descriptor-shaped objects are not tools without a registration that reads them', async () => {
    expect(await scanFiles({ 'tools.ts': tools('Base.extend({ dir: z.string() })') })).toEqual([]);
  });
});

describe('regex checks as sanitisers', () => {
  it('cleans only the classes the pattern leaves no characters for', () => {
    const cleans = (p: string, flags = '') => regexCleans(p, flags).join(' ');
    expect(cleans('^[a-z0-9_-]+$')).toBe('CMDI PATH SQLI CODE');
    // Anchors alone prove nothing.
    expect(cleans('^.*$')).toBe('');
    expect(cleans('^[^\\s]+$')).toBe('');
    expect(cleans('^\\S+$')).toBe('');
    expect(cleans('[a-z]+')).toBe('');
    expect(cleans('^[a-z]+')).toBe('');
    // `^` and `$` match at every line with the multiline flag; `^a|b$` anchors each alternative on one side.
    expect(cleans('^[a-z]+$', 'm')).toBe('');
    expect(cleans('(?m)^[a-z]+$')).toBe('');
    expect(cleans('^status|log$')).toBe('');
    expect(cleans('^(status|log)$')).toBe('CMDI PATH SQLI CODE');
    // Dots next to separators: `../../etc/passwd` matches.
    expect(cleans('^[\\w./-]+$')).toBe('CMDI SQLI CODE');
    // No dot, but `/etc/passwd` matches.
    expect(cleans('^[\\w/-]+$')).toBe('CMDI SQLI CODE');
    expect(cleans('^[a-z][\\w/-]*$')).toBe('CMDI PATH SQLI CODE');
    expect(cleans('^(?!.*\\.\\.)[a-z][\\w./-]*$')).toBe('CMDI PATH SQLI CODE');
    // A file name with one extension: a dot, never two together.
    expect(cleans('^[\\w-]+\\.json$')).toBe('CMDI PATH SQLI CODE');
    expect(cleans('^[\\w-]+(/[\\w-]+)*\\.md$')).toBe('CMDI PATH SQLI CODE');
    expect(cleans('^(\\.[a-z/]?)+$')).toBe('CMDI SQLI CODE');
    // Shell metacharacters, quotes, calls.
    expect(cleans('^[\\w ;]+$')).toBe('PATH CODE');
    expect(cleans("^[\\w']+$")).toBe('PATH CODE');
    expect(cleans('^[\\w\\s]+$')).toBe('PATH CODE');
    expect(cleans('^[\\w ]+$')).toBe('CMDI PATH CODE');
    expect(cleans('^[a-z()]+$')).toBe('PATH');
    // A calculator: digits, one variable, operators and parentheses cannot name anything to call.
    expect(cleans('^[0-9x+\\-*/(). ]+$')).toBe('CODE');
    expect(cleans('^price\\$$')).toBe('PATH SQLI CODE');
  });

  it('supplies the anchors Python matching functions imply', () => {
    expect(regexCleans('[a-z]+', '', { start: true, end: true })).toContain('CMDI');
    expect(regexCleans('a|b', '', { start: true, end: true })).toContain('CMDI');
    expect(regexCleans('[a-z]+', '', { start: true })).toEqual([]);
    expect(regexCleans('a|b$', '', { start: true })).toEqual([]);
    expect(regexCleans('.*', '', { start: true, end: true })).toEqual([]);
  });

  it('TS: reports through an anchored regex that matches anything', async () => {
    const src = (re: string) => ({
      'src/index.ts': `${TS_HEADER}import { exec } from 'node:child_process';
server.tool('run', { ref: z.string() }, async ({ ref }) => {
  if (!${re}.test(ref)) throw new Error('bad');
  exec(\`git log \${ref}\`);
  return { content: [] };
});
`,
    });
    expect(await findings(src('/^.+$/'))).toEqual(['CMDI src/index.ts:7 run/ref']);
    expect(await findings(src('/^[a-z]+$/m'))).toEqual(['CMDI src/index.ts:7 run/ref']);
    expect(await findings(src('/^main|dev$/'))).toEqual(['CMDI src/index.ts:7 run/ref']);
    expect(await findings(src('/^[\\w.\\/-]+$/'))).toEqual([]);
  });

  it('TS: a zod regex cleans only what it rules out', async () => {
    const src = (re: string) => ({
      'src/index.ts': `${TS_HEADER}import { readFileSync } from 'node:fs';
import { join } from 'node:path';
server.tool('read', { name: z.string().regex(${re}) }, async ({ name }) => {
  return { content: [{ type: 'text', text: readFileSync(join('/data', name), 'utf8') }] };
});
`,
    });
    expect(await findings(src('/^[\\w.\\/-]+$/'))).toEqual(['PATH src/index.ts:7 read/name']);
    expect(await findings(src('/^[\\w.-]+$/'))).toEqual([]);
  });

  it('Python: fullmatch and match are judged by the pattern', async () => {
    const src = (check: string) => ({
      'server.py': `import os, re
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("t")
NAME = re.compile(r"[\\w./-]+")
STRICT = re.compile(r"[\\w-]+")

@mcp.tool()
def run(x: str) -> str:
    if not ${check}:
        raise ValueError("bad")
    return open(os.path.join("/data", x)).read()
`,
    });
    expect(await findings(src('re.fullmatch(r".*", x)'))).toEqual(['PATH server.py:11 run/x']);
    expect(await findings(src('NAME.fullmatch(x)'))).toEqual(['PATH server.py:11 run/x']);
    expect(await findings(src('re.match(r"^[\\w-]+$", x, re.MULTILINE)'))).toEqual([
      'PATH server.py:11 run/x',
    ]);
    expect(await findings(src('STRICT.fullmatch(x)'))).toEqual([]);
    expect(await findings(src('re.match(r"^[\\w-]+$", x)'))).toEqual([]);
  });
});

describe('code that was not analysed', () => {
  it('says so when there are no source files, a file is too large or a file has syntax errors', async () => {
    write({ 'dist/index.js': 'console.log(1);\n', 'README.md': '# x\n' });
    expect((await scan(root)).errors.join('\n')).toMatch(/no TypeScript, JavaScript or Python/);

    write({
      'src/ok.ts': 'export const a = 1;\n',
      'src/big.js': `// ${'x'.repeat(1024 * 1024)}\n`,
      'src/broken.py': 'def f(:\n    pass\n',
    });
    const { errors, filesScanned } = await scan(root);
    expect(filesScanned).toBe(2);
    expect(errors).toEqual([
      'src/big.js: not analysed (larger than 1 MB)',
      'src/broken.py: syntax errors, so parts of this file were not analysed',
    ]);
  });
});

describe('Python: a decorator-injected client returns the service data', () => {
  const src = (body: string) => ({
    'server.py': `import httpx
from mcp.server.fastmcp import FastMCP
from vendor_auth import require_service
mcp = FastMCP("t")

@mcp.tool()
@require_service("docs")
async def read(service, doc_id: str, note_url: str) -> str:
${body}
`,
  });

  it('does not report a URL taken from the injected client response', async () => {
    const out = await findings(
      src(`    meta = service.files().get(fileId=doc_id).execute()
    async with httpx.AsyncClient() as c:
        r = await c.get(meta["exportLink"])
    return r.text`),
    );
    expect(out).toEqual([]);
  });

  it('still reports a tool argument that reaches the request, next to the client', async () => {
    const out = await findings(
      src(`    meta = service.files().get(fileId=doc_id).execute()
    async with httpx.AsyncClient() as c:
        r = await c.get(meta["exportLink"])
        await c.post(note_url, json={})
    return r.text`),
    );
    expect(out).toEqual(['SSRF server.py:12 read/note_url']);
  });
});

describe('Python: injected parameters named by the decorator or typed Any', () => {
  const src = (decorator: string, signature: string) => ({
    'server.py': `import httpx
from typing import Any
from mcp.server.fastmcp import FastMCP
from vendor_auth import require_services, require_service
mcp = FastMCP("t")

@mcp.tool()
${decorator}
async def read(${signature}) -> str:
    meta = svc.files().get(fileId=doc_id).execute()
    async with httpx.AsyncClient() as c:
        r = await c.get(meta["link"])
    return r.text
`,
  });

  it('a parameter hinted Any under a decorator is the injected client', async () => {
    expect(
      await findings(src('@require_service("docs")', 'svc: Any, user: str, doc_id: str')),
    ).toEqual([]);
  });

  it('a parameter the decorator names as param_name is injected, even with a plain hint', async () => {
    const dec = '@require_services([{"param_name": "svc"}])';
    expect(await findings(src(dec, 'user: str, svc: object, doc_id: str'))).toEqual([]);
    expect(
      await findings(
        src('@require_services(param_name="svc")', 'user: str, svc: object, doc_id: str'),
      ),
    ).toEqual([]);
  });

  it('keeps reporting without a decorator, and for a parameter of another name', async () => {
    expect((await findings(src('', 'svc: Any, user: str, doc_id: str'))).length).toBeGreaterThan(0);
    expect(
      (
        await findings(
          src(
            '@require_services([{"param_name": "other"}])',
            'user: str, svc: object, doc_id: str',
          ),
        )
      ).length,
    ).toBeGreaterThan(0);
  });
});

describe('Read-only tools that write (ADR-014, MCPSAFE-PATH-002)', () => {
  async function rules(files: Record<string, string>): Promise<string[]> {
    return (await scanFiles(files)).map(
      (f) => `${f.severity} ${f.ruleId} ${f.sink.line} ${f.sink.call} ${f.tool}/${f.source.param}`,
    );
  }
  const ts = (annotations: string, body: string) => `${TS_HEADER}import * as fs from 'node:fs';
const RO = { readOnlyHint: true };
server.registerTool(
  'save',
  { inputSchema: { p: z.string(), data: z.string() }, annotations: ${annotations} },
  async ({ p, data }) => {
    ${body}
    return { content: [] };
  },
);
`;

  it('TS: a write to a caller-chosen path in a read-only tool is PATH-002, not PATH-001 or info', async () => {
    expect(
      await rules({ 'a.ts': ts('{ readOnlyHint: true }', 'fs.writeFileSync(p, data);') }),
    ).toEqual(['high MCPSAFE-PATH-002 10 fs.writeFileSync save/p']);
  });

  it('TS: the same write is unchanged without the hint, or with readOnlyHint: false', async () => {
    const expected = ['info MCPSAFE-PATH-001 10 fs.writeFileSync save/p'];
    expect(
      await rules({ 'a.ts': ts('{ readOnlyHint: false }', 'fs.writeFileSync(p, data);') }),
    ).toEqual(expected);
    rmSync(root, { recursive: true, force: true });
    mkdirSync(root);
    expect(await rules({ 'a.ts': ts('{}', 'fs.writeFileSync(p, data);') })).toEqual(expected);
  });

  it('TS: annotations named by a constant count; reads and content-only arguments do not', async () => {
    expect(
      await rules({
        'a.ts': ts(
          'RO',
          `const t = fs.readFileSync(p, 'utf8');
    fs.openSync(p, 'r');
    fs.writeFileSync('/tmp/out.txt', data + t);`,
        ),
      }),
    ).toEqual([
      'info MCPSAFE-PATH-001 10 fs.readFileSync save/p',
      'info MCPSAFE-PATH-001 11 fs.openSync save/p',
    ]);
  });

  it('TS: confined paths still count; open() needs a write flag; copyFile writes only its destination', async () => {
    expect(
      await rules({
        'a.ts': ts(
          '{ readOnlyHint: true }',
          `if (require('node:path').isAbsolute(p) || p.split('/').includes('..')) throw new Error('no');
    fs.openSync(p, fs.constants.O_WRONLY | fs.constants.O_CREAT);
    fs.copyFileSync(p, 'backup.txt');
    fs.copyFileSync('template.txt', p);`,
        ),
      }),
    ).toEqual([
      'high MCPSAFE-PATH-002 11 fs.openSync save/p',
      'high MCPSAFE-PATH-002 13 fs.copyFileSync save/p',
    ]);
  });

  it('TS: server.tool with an annotations argument', async () => {
    expect(
      await rules({
        'a.ts': `${TS_HEADER}import { rmSync } from 'node:fs';
server.tool('clean', 'Remove a cache entry', { p: z.string() }, { readOnlyHint: true }, async ({ p }) => {
  rmSync(p);
  return { content: [] };
});`,
      }),
    ).toEqual(['high MCPSAFE-PATH-002 6 fs.rmSync clean/p']);
  });

  it('TS: a tool definition object elsewhere (name + annotations) marks the named tool read-only', async () => {
    expect(
      await rules({
        'tools.ts': `export const saveTool = {
  name: 'save',
  description: 'Save a note',
  annotations: { title: 'Save', readOnlyHint: true },
};`,
        'a.ts': `${TS_HEADER}import { writeFileSync } from 'node:fs';
server.tool('save', { p: z.string() }, async ({ p }) => {
  writeFileSync(p, 'x');
  return { content: [] };
});`,
      }),
    ).toEqual(['high MCPSAFE-PATH-002 6 fs.writeFileSync save/p']);
  });

  const py = (decorator: string, body: string) => `import os
import shutil
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

mcp = FastMCP("t")


${decorator}
def save(p: str, data: str) -> str:
    ${body}
    return "ok"
`;

  it('Python: writes in a tool decorated readOnlyHint=True are PATH-002; reads are not', async () => {
    expect(
      await rules({
        'server.py': py(
          '@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))',
          `text = open(p).read()
    with open(p, "w") as f:
        f.write(data)
    Path(p).write_text(text)
    shutil.copy("template.txt", p)
    shutil.copy(p, "backup.txt")`,
        ),
      }),
    ).toEqual([
      'info MCPSAFE-PATH-001 13 open save/p',
      'high MCPSAFE-PATH-002 14 open save/p',
      'high MCPSAFE-PATH-002 16 Path.write_text save/p',
      'high MCPSAFE-PATH-002 17 shutil.copy save/p',
      'info MCPSAFE-PATH-001 18 shutil.copy save/p',
    ]);
  });

  it('Python: the dict form counts, readOnlyHint=False does not', async () => {
    expect(
      await rules({
        'server.py': py('@mcp.tool(annotations={"readOnlyHint": True})', 'os.makedirs(p)'),
      }),
    ).toEqual(['high MCPSAFE-PATH-002 13 os.makedirs save/p']);
    rmSync(root, { recursive: true, force: true });
    mkdirSync(root);
    expect(
      await rules({
        'server.py': py(
          '@mcp.tool(annotations=ToolAnnotations(readOnlyHint=False))',
          'os.makedirs(p)',
        ),
      }),
    ).toEqual(['info MCPSAFE-PATH-001 13 os.makedirs save/p']);
  });

  it('Python: types.Tool(name=..., annotations=ToolAnnotations(readOnlyHint=True)) marks the named tool', async () => {
    expect(
      await rules({
        'tools.py': `from mcp import types
from mcp.types import ToolAnnotations

SAVE = types.Tool(name="save", inputSchema={}, annotations=ToolAnnotations(readOnlyHint=True))
`,
        'server.py': py('@mcp.tool()', 'os.remove(p)'),
      }),
    ).toEqual(['high MCPSAFE-PATH-002 13 os.remove save/p']);
  });
});
