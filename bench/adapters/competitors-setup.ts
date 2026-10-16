// npm run bench:setup:competitors [-- redteam|valtik] [--update]
// Fetches pinned inputs, verifies their SHA-256, builds each competitor's Docker image and records the image ID and
// resolved dependency versions in its lock file. Network is used here only; scans run with --network none.
// If `docker pull` hangs with Docker Desktop, its credential helper is a known cause: retry with
// DOCKER_CONFIG pointing at a directory containing `{}` as config.json (public images need no credentials).
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const CACHE = fileURLToPath(new URL('../.cache/competitors/', import.meta.url));
const update = process.argv.includes('--update');
const only = process.argv.slice(2).filter((a) => !a.startsWith('--'));

const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const docker = (args: string[], opts: { input?: Buffer } = {}) =>
  execFileSync('docker', args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, ...opts });

async function download(url: string): Promise<Buffer> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`download failed (${res.status}): ${url}`);
  return Buffer.from(await res.arrayBuffer());
}

/** Pins a hash on first run; afterwards a different hash is an error unless --update. */
function pin(label: string, current: string | null, actual: string): string {
  if (current && current !== actual && !update) {
    throw new Error(
      `${label} changed (${current.slice(0, 12)} -> ${actual.slice(0, 12)}); re-run with --update to re-pin`,
    );
  }
  return actual;
}

function ensureBase(base: string): void {
  try {
    docker(['image', 'inspect', base]);
  } catch {
    console.error(`Pulling ${base}...`);
    docker(['pull', base]);
  }
}

function build(
  dir: string,
  image: string,
  buildArgs: Record<string, string>,
  context = dir,
): string {
  docker([
    'build',
    '--file',
    join(dir, 'Dockerfile'),
    '--tag',
    image,
    ...Object.entries(buildArgs).flatMap(([k, v]) => ['--build-arg', `${k}=${v}`]),
    context,
  ]);
  return docker(['image', 'inspect', '--format', '{{.Id}}', image]).trim();
}

function readInImage(image: string, path: string): string {
  return docker(['run', '--rm', '--network', 'none', '--entrypoint', 'cat', image, path]);
}

async function setupRedteam(): Promise<void> {
  const lockPath = join(HERE, 'redteam', 'redteam.lock.json');
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
  // CWE map from the tool's own rule metadata, read from the pinned sdist.
  const sdist = await download(lock.sdistUrl);
  if (sha256(sdist) !== lock.sdistSha256)
    throw new Error('redteam sdist hash does not match the lock');
  const work = join(tmpdir(), `mcpsafe-redteam-${process.pid}`);
  mkdirSync(work, { recursive: true });
  execFileSync('tar', ['-xz', '-C', work, '--strip-components=1'], { input: sdist });
  const cweMap: Record<string, string | null> = {};
  for (const lang of readdirSync(join(work, 'rules'))) {
    for (const f of readdirSync(join(work, 'rules', lang))) {
      const doc = parseYaml(readFileSync(join(work, 'rules', lang, f), 'utf8')) as {
        rules?: { metadata?: { rule_id?: string; cwe?: string } }[];
      };
      for (const r of doc.rules ?? []) {
        const id = r.metadata?.rule_id;
        if (!id) continue;
        const cwe = /CWE-\d+/.exec(String(r.metadata?.cwe ?? ''))?.[0] ?? null;
        if (cweMap[id] && cwe && cweMap[id] !== cwe) throw new Error(`conflicting CWEs for ${id}`);
        cweMap[id] = cweMap[id] ?? cwe;
      }
    }
  }
  rmSync(work, { recursive: true, force: true });
  if (lock.cweMap && JSON.stringify(lock.cweMap) !== JSON.stringify(cweMap) && !update) {
    throw new Error('redteam CWE map differs from the lock; re-run with --update');
  }
  ensureBase(lock.base);
  console.error(`Building ${lock.image}...`);
  const imageId = build(join(HERE, 'redteam'), lock.image, {
    BASE: lock.base,
    REDTEAM_VERSION: lock.version,
    SEMGREP_VERSION: lock.semgrepVersion,
  });
  const freeze = readInImage(lock.image, '/opt/pip-freeze.txt').trim().split('\n');
  writeFileSync(
    lockPath,
    `${JSON.stringify({ ...lock, cweMap, imageId, pipFreeze: freeze }, null, 2)}\n`,
  );
  console.error(
    `Ready: ${lock.image} ${imageId.slice(0, 19)} (${Object.keys(cweMap).length} rule IDs mapped)`,
  );
}

async function setupValtik(): Promise<void> {
  const lockPath = join(HERE, 'valtik', 'valtik.lock.json');
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
  const tarball = await download(lock.tarballUrl);
  const tarballSha256 = pin('valtik source tarball', lock.tarballSha256, sha256(tarball));
  const context = join(CACHE, 'valtik');
  mkdirSync(context, { recursive: true });
  writeFileSync(join(context, 'valtik.tar.gz'), tarball);
  ensureBase(lock.base);
  console.error(`Building ${lock.image}...`);
  const imageId = build(join(HERE, 'valtik'), lock.image, { BASE: lock.base }, context);
  const npmLs = JSON.parse(readInImage(lock.image, '/opt/npm-ls.json')) as {
    dependencies?: Record<string, { version: string }>;
  };
  const deps = Object.fromEntries(
    Object.entries(npmLs.dependencies ?? {}).map(([k, v]) => [k, v.version]),
  );
  writeFileSync(
    lockPath,
    `${JSON.stringify({ ...lock, tarballSha256, imageId, dependencies: deps }, null, 2)}\n`,
  );
  console.error(`Ready: ${lock.image} ${imageId.slice(0, 19)}`);
}

const steps: Record<string, () => Promise<void>> = { redteam: setupRedteam, valtik: setupValtik };
for (const name of only.length ? only : Object.keys(steps)) {
  const step = steps[name];
  if (!step)
    throw new Error(`unknown competitor '${name}' (expected: ${Object.keys(steps).join(', ')})`);
  await step();
}
