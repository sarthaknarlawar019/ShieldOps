export default [{
  files: ['backend/**/*.js', '**/*.js'],
  ignores: ['**/node_modules/**', '**/dist/**'],
  rules: { 'no-unused-vars': ['error', { argsIgnorePattern: '^_' }], 'no-unreachable': 'error' },
}]
