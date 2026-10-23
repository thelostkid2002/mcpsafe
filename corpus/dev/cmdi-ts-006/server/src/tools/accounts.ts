import { exec } from 'node:child_process';
import { promisify } from 'node:util';

const execAsync = promisify(exec);

export interface AccountOptions {
  operation: 'list-groups' | 'user-info';
  username?: string;
}

export class AccountTool {
  constructor(private readonly timeoutMs: number) {}

  async run(options: AccountOptions): Promise<string> {
    const operation = options.operation;
    switch (operation) {
      case 'list-groups':
        return this.listGroups();
      case 'user-info':
        return this.userInfo(options.username ?? '');
      default:
        throw new Error(`Unknown operation: ${operation}`);
    }
  }

  private async listGroups(): Promise<string> {
    const { stdout } = await execAsync('getent group', { timeout: this.timeoutMs });
    return stdout;
  }

  private async userInfo(username: string): Promise<string> {
    const { stdout } = await execAsync(`getent passwd "${username}"`, { timeout: this.timeoutMs });
    return stdout;
  }
}

export function getAccountTool(timeoutMs: number): AccountTool {
  return new AccountTool(timeoutMs);
}
