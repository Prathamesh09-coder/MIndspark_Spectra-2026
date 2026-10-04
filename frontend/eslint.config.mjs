import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    ignores: [".next/**", "node_modules/**", "public/**", "**/*.d.ts", ".next*/**"],
  },
  ...tseslint.configs.recommended,
  {
    rules: {
      "@typescript-eslint/no-explicit-any": "off",
      "@typescript-eslint/no-unused-vars": "off",
      "@typescript-eslint/no-empty-object-type": "off",
      "@typescript-eslint/no-require-imports": "off",
      "no-unused-vars": "off",
      "no-undef": "off",
      "no-empty": "warn",
    },
  }
);
