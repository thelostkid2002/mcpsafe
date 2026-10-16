// Engine behaviour on small, purpose-written servers (not corpus cases), so rules generalise beyond the benchmark.
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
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
