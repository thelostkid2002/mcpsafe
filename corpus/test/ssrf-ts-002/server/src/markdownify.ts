function htmlToMarkdown(html: string): string {
  return html
    .replace(/<[^>]+>/g, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export async function pageToMarkdown(url: string): Promise<string> {
  const response = await fetch(url, { headers: { 'User-Agent': 'markdownify/0.1' } });
  if (!response.ok) throw new Error(`Request failed: ${response.status}`);
  return htmlToMarkdown(await response.text());
}
