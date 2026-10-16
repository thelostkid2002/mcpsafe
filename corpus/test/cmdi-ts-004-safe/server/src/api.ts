import { fetchWithRetry } from './fetch-with-retry.js';

const BASE_URL = 'https://api.design.example.com/v1';

export class DesignApi {
  constructor(private readonly token: string) {}

  getFile(fileKey: string, depth?: number): Promise<unknown> {
    const query = depth === undefined ? '' : `?depth=${depth}`;
    return fetchWithRetry(`${BASE_URL}/files/${fileKey}${query}`, {
      headers: { 'X-Api-Token': this.token },
    });
  }
}
