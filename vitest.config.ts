import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    // Corpus cases are deliberately vulnerable code: never collect or run them as tests.
    exclude: ['corpus/**', 'node_modules/**', 'dist/**', 'bench/.cache/**'],
  },
});
