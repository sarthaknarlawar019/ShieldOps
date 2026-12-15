import { randomBytes } from 'node:crypto'
import { readFile, writeFile } from 'node:fs/promises'
import { parseEnv } from 'node:util'

const path = new URL('../.env', import.meta.url)
const defaults = new Map([
  ['OPERATOR_EMAIL', () => 'operator@shieldops.local'],
  ['OPERATOR_PASSWORD', () => randomBytes(20).toString('hex')],
  ['JWT_SECRET', () => randomBytes(48).toString('hex')],
  ['SIGNUP_CODE', () => randomBytes(24).toString('hex')],
])

const existing = await readFile(path, 'utf8').catch((error) => {
  if (error.code === 'ENOENT') return null
  throw error
})
const settings = parseEnv(existing || '')
let content = existing || ''
for (const [name, makeValue] of defaults) {
  if (settings[name]) continue
  const setting = `${name}=${makeValue()}`
  const empty = new RegExp(`^[ \\t]*(?:export[ \\t]+)?${name}[ \\t]*=[ \\t]*(?:""|'')?[ \\t]*(?:#[^\\r\\n]*)?(?=\\r?$)`, 'm')
  if (empty.test(content)) content = content.replace(empty, setting)
  else content = `${content}${content && !content.endsWith('\n') ? '\n' : ''}${setting}\n`
}
if (content !== existing) {
  await writeFile(path, content, existing === null ? { flag: 'wx', mode: 0o600 } : undefined)
  console.log('Credentials are ready. Open .env locally for the operator password.')
} else {
  console.log('Using the existing .env.')
}
