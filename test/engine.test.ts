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
