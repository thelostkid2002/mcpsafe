import eslint from '@eslint/js';
import tseslint from 'typescript-eslint';
import prettier from 'eslint-config-prettier';

export default tseslint.config(
  // Corpus cases are deliberately vulnerable code and are never linted or executed.
  {
    ignores: [
      'dist/',
      'coverage/',
      'corpus/',
      'bench/results/',
      'bench/.cache/',
      'node_modules/',
      'test/fixtures/',
    ],
  },
  eslint.configs.recommended,
  ...tseslint.configs.strict,
  prettier,
);
