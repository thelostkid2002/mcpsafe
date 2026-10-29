import { createJobTools } from './register.js';

export class CmsMcpTools {
  constructor(private readonly config: { managementToken: string }) {}

  getJobTools() {
    return createJobTools(this.config);
  }
}
