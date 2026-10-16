import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

function htmlToMarkdown(html: string): string {
  return html
    .replace(/<[^>]+>/g, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function isPrivateAddress(address: string): boolean {
  if (address.includes(':')) {
    const a = address.toLowerCase();
    return a === '::' || a === '::1' || /^(fc|fd|fe80|::ffff:)/.test(a);
  }
  const [a = 0, b = 0] = address.split('.').map(Number);
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

export async function pageToMarkdown(url: string): Promise<string> {
  const parsed = new URL(url);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http(s) URLs are allowed');
  }
  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const addresses = isIP(host) ? [{ address: host }] : await lookup(host, { all: true });
  if (addresses.some(({ address }) => isPrivateAddress(address))) {
    throw new Error('URL resolves to a private or internal address');
  }
  const response = await fetch(parsed, { redirect: 'error', headers: { 'User-Agent': 'markdownify/0.1' } });
  if (!response.ok) throw new Error(`Request failed: ${response.status}`);
  return htmlToMarkdown(await response.text());
}
