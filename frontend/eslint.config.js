import tseslint from 'typescript-eslint';
export default [
  {
    files: ['src/**/*.{ts,tsx}'],
    plugins: { '@typescript-eslint': tseslint.plugin },
    languageOptions: { parser: tseslint.parser },
    rules: {
      ...tseslint.configs.recommended.at(-1).rules,
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-unused-vars': ['error', { args: 'none' }],
      'no-debugger': 'error',
      'no-unreachable': 'error',
      'no-constant-condition': 'error',
    },
  },
];
