import { readFileSync } from 'node:fs';

// Resolves to the repo-root package.json from both src/ (dev) and dist/ (built).
const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
  version: string;
};

export const VERSION = pkg.version;

/** Git commit stamped at build time (dist/build-info.json); absent when running from source. */
function buildCommit(): string | undefined {
  try {
    const info = JSON.parse(
      readFileSync(new URL('./build-info.json', import.meta.url), 'utf8'),
    ) as {
      commit?: string;
      dirty?: boolean;
    };
    return info.commit ? `${info.commit}${info.dirty ? '-dirty' : ''}` : undefined;
  } catch {
    return undefined;
  }
}

/** Version plus build commit when known, e.g. "0.0.0 (d58528c)". For bug reports. */
export const VERSION_LONG = ((commit) => (commit ? `${VERSION} (${commit})` : VERSION))(
  buildCommit(),
);
