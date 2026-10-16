// npm run corpus:check — validate every case in corpus/. Exit 1 on any error.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { langForPath, parse } from '../src/parse/loader.js';
import { loadCorpus, type Case } from './corpus.js';

const corpusDir = fileURLToPath(new URL('../corpus/', import.meta.url));
const { cases, errors } = loadCorpus(corpusDir);

// Cases must be syntactically valid, or every scanner looks bad for the wrong reason.
async function checkSyntax(c: Case): Promise<void> {
  const files = readdirSync(c.serverDir, { recursive: true, encoding: 'utf8' });
  for (const file of files.sort()) {
    const lang = langForPath(file);
    if (!lang) continue;
    const path = join(c.serverDir, file);
    const tree = await parse(readFileSync(path, 'utf8'), lang);
    if (tree.rootNode.hasError) {
      errors.push(`${c.split}/${c.meta.id}: syntax error in ${relative(c.serverDir, path)}`);
    }
    tree.delete();
  }
}

for (const c of cases) await checkSyntax(c);
for (const e of errors) console.error(`error: ${e}`);

const vulnerable = cases.filter((c) => c.meta.labels.length > 0);
const labels = vulnerable.reduce((n, c) => n + c.meta.labels.length, 0);
const bySplit = cases.reduce<Record<string, number>>((acc, c) => {
  acc[c.split] = (acc[c.split] ?? 0) + 1;
  return acc;
}, {});
console.log(
  `${cases.length} cases (${Object.entries(bySplit)
    .map(([s, n]) => `${s}: ${n}`)
    .join(', ')}), ${vulnerable.length} vulnerable, ${labels} labels, ${errors.length} errors`,
);
process.exitCode = errors.length > 0 ? 1 : 0;
