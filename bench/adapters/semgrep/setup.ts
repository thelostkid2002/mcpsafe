// npm run bench:setup:semgrep [-- --update]
// Pulls the pinned image and downloads the pinned ruleset. Network is used here, at setup time only;
// scans run with --network none. Without --update, a ruleset that changed upstream is an error, not a silent change.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { LOCK, LOCK_PATH, RULES_PATH, sha256 } from './config.js';

const update = process.argv.includes('--update');

console.error(`Pulling ${LOCK.image}...`);
execFileSync('docker', ['pull', LOCK.image], { stdio: 'inherit' });

console.error(`Downloading ${LOCK.ruleset} from ${LOCK.rulesUrl}...`);
const res = await fetch(LOCK.rulesUrl);
if (!res.ok) throw new Error(`rules download failed: HTTP ${res.status}`);
const bytes = Buffer.from(await res.arrayBuffer());
const hash = sha256(bytes);
// The endpoint serves JSON to clients that accept compression (as fetch does), YAML otherwise; both parse as YAML.
const ruleCount = (parseYaml(bytes.toString('utf8')) as { rules?: unknown[] }).rules?.length ?? 0;
if (ruleCount === 0) throw new Error('downloaded ruleset contains no rules');

if (LOCK.rulesSha256 && LOCK.rulesSha256 !== hash && !update) {
  console.error(
    `Upstream ${LOCK.ruleset} changed (${LOCK.rulesSha256.slice(0, 12)} -> ${hash.slice(0, 12)}). ` +
      'Re-run with --update to re-pin; scores from different rule versions are not comparable.',
  );
  process.exit(1);
}

mkdirSync(dirname(RULES_PATH), { recursive: true });
writeFileSync(RULES_PATH, bytes);
if (LOCK.rulesSha256 !== hash) {
  const next = {
    ...LOCK,
    rulesSha256: hash,
    rulesFetchedAt: new Date().toISOString().slice(0, 10),
  };
  writeFileSync(LOCK_PATH, `${JSON.stringify(next, null, 2)}\n`);
  console.error(`Pinned ${LOCK.ruleset} at ${hash.slice(0, 12)} in ${LOCK_PATH}`);
}
console.error(
  `Ready: semgrep ${LOCK.version}, ${ruleCount} rules from ${LOCK.ruleset} (${hash.slice(0, 12)}).`,
);
