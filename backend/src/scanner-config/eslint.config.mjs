import parser from '@typescript-eslint/parser'

import { readFileSync } from 'node:fs'

// Never import code or plugins from a scanned repository. Accept additive
// built-in JSON rule settings without allowing the baseline to be disabled.
function rulesFrom(file) {
  try {
    const data = JSON.parse(readFileSync(file, 'utf8'))
    const rules = (file === 'package.json' ? data.eslintConfig : data)?.rules || {}
    return Object.fromEntries(Object.entries(rules).filter(([key, setting]) =>
      /^[a-z][a-z0-9-]*$/.test(key) && [1, 2, 'error', 'warn'].includes(setting)))
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return {}
  }
}

export default [{ ignores: ['**/dist/**', '**/build/**', '**/coverage/**', '**/.next/**'] }, {
  files: ['**/*.{js,mjs,cjs,jsx,ts,tsx,cts,mts}'],
  languageOptions: { parser, parserOptions: { ecmaFeatures: { jsx: true } } },
  rules: { ...rulesFrom('package.json'), ...rulesFrom('.eslintrc.json'), 'no-debugger': 'error', 'no-unreachable': 'error', 'no-dupe-keys': 'error', 'no-unsafe-finally': 'error' },
}]
