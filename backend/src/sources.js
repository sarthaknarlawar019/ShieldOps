const repositoryName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/

export function githubUrl(input) {
  const match = /^(?:https:\/\/github\.com\/)?([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9][A-Za-z0-9._-]{0,99})$/.exec(input)
  if (!match) throw new Error('Use a GitHub owner/repository')
  const name = match[2].replace(/\.git$/i, '')
  return `https://github.com/${match[1].toLowerCase()}/${name.toLowerCase()}.git`
}

export function githubCloneEnv(repository, env = process.env) {
  const token = env.SHIELDOPS_GITHUB_TOKEN
  if (!token || !repository.id || repository.id !== env.SHIELDOPS_GITHUB_REPOSITORY_ID) return {}
  const credentials = Buffer.from('x-access-token:' + token).toString('base64')
  return {
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'http.' + githubUrl(repository.source) + '.extraHeader',
    GIT_CONFIG_VALUE_0: 'Authorization: Basic ' + credentials,
  }
}

export function sourceFor(kind, input) {
  if (kind === 'github') return githubUrl(input).slice('https://github.com/'.length, -4)
  if (!repositoryName.test(input) || input.endsWith('.') || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(input)) {
    throw new Error('Use one folder name inside SOURCE_DIR')
  }
  return input
}

export function branchFor(input) {
  if (!input) return undefined
  if (input.length > 100 || !input.split('/').every((part) => repositoryName.test(part) && !part.endsWith('.') && !part.endsWith('.lock') && !part.includes('..'))) {
    throw new Error('Enter a Git branch such as main or release/1.0')
  }
  return input
}
