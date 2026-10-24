export function listDisplays(): string[] {
  return ['main'];
}

export async function captureScreen(display: string): Promise<Buffer> {
  return Buffer.from(`png:${display}`);
}
