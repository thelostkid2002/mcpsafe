// Vulnerability classes and the CWEs that count as each class when matching findings to labels.
export const CLASSES = ['CMDI', 'PATH', 'SSRF', 'SQLI', 'CODE', 'NET'] as const;
export type VulnClass = (typeof CLASSES)[number];

export const CLASS_CWES: Record<VulnClass, readonly string[]> = {
  CMDI: ['CWE-78', 'CWE-77'],
  PATH: ['CWE-22', 'CWE-23', 'CWE-36', 'CWE-73'],
  SSRF: ['CWE-918'],
  SQLI: ['CWE-89'],
  CODE: ['CWE-94', 'CWE-95', 'CWE-502'],
  NET: ['CWE-306', 'CWE-346', 'CWE-350', 'CWE-942', 'CWE-1327'],
};

export function classForCwe(cwe: string): VulnClass | undefined {
  return CLASSES.find((c) => CLASS_CWES[c].includes(cwe));
}

// What a scanner has to read to find a label: the server's source code, its launch configuration (mcp.json,
// transport settings), its tool metadata (names, descriptions, schemas) or the running server.
export const INPUTS = ['source', 'config', 'metadata', 'runtime'] as const;
export type InputKind = (typeof INPUTS)[number];

/**
 * The inputs a scanner reads and the classes it reports, declared from the tool's own documentation or rule
 * metadata (never from its results, so no tool can declare its misses away). A label outside it is scored as
 * "unsupported", not as a miss (docs/05).
 */
export interface Coverage {
  inputs: readonly InputKind[];
  classes: readonly VulnClass[];
  /** Where the declaration comes from, for the scoreboard and for maintainers to check. */
  basis: string;
}

export const FULL_SOURCE_COVERAGE = (basis: string): Coverage => ({
  inputs: ['source'],
  classes: CLASSES,
  basis,
});

export function covers(coverage: Coverage, cls: string, input: InputKind): boolean {
  return coverage.inputs.includes(input) && (coverage.classes as readonly string[]).includes(cls);
}
