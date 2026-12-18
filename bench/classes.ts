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
