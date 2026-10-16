# Vendored tree-sitter grammars

Prebuilt `.wasm` grammars, committed so that scans are offline and reproducible and users never run a native
build (the grammar npm packages run `node-gyp-build` on install). See ADR-001.

`manifest.json` pins the source package, ABI version and SHA-256 of each file. `test/parse.test.ts` fails if a
file drifts from its hash or its ABI falls outside what the pinned `web-tree-sitter` accepts.

## Updating a grammar
1. `npm pack tree-sitter-<lang>@<version>` in a scratch directory (this downloads the tarball and runs no scripts).
2. Extract it and copy `package/tree-sitter-<lang>.wasm` (and `LICENSE` into `licenses/`) here.
3. Update `manifest.json`: package, `abi` (`#define LANGUAGE_VERSION` in `package/src/parser.c`), `sha256`
   (`shasum -a 256 <file>`).
4. `npm test`. Bumping `web-tree-sitter` follows the same check.

All grammars are MIT-licensed; see `licenses/`.
