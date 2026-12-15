export const messages = {
  access: 'Git snapshot failed. GitHub denied access or the repository was not found. Verify owner/repository and private repository credentials.',
  branch: 'Git snapshot failed. Branch not found. Check the branch name or leave it blank for the default branch.',
  empty: 'Git snapshot failed. No checked-out commit. Check the default branch and ensure the repository has a commit.',
  network: 'Git snapshot failed. Check worker connectivity to GitHub and TLS certificates.',
  timeout: 'Git snapshot timed out. Check the connection and repository size.',
  storage: 'Git snapshot failed. The worker ran out of temporary storage.',
  clone: 'Git snapshot failed. Check the repository address and worker Git installation.',
}

export function gitFailure(stderr = '') {
  if (/username|authentication failed|repository not found|access denied|error: (401|403|404)/i.test(stderr)) return messages.access
  if (/remote branch .* not found|couldn.t find remote ref/i.test(stderr)) return messages.branch
  if (/unknown revision|ambiguous argument 'HEAD'/i.test(stderr)) return messages.empty
  if (/no space left/i.test(stderr)) return messages.storage
  if (/could not resolve|failed to connect|certificate|TLS|connection reset/i.test(stderr)) return messages.network
  if (/timed out/i.test(stderr)) return messages.timeout
  return messages.clone
}

// Only return known messages across the queue boundary. Git and filesystem
// diagnostics can contain private paths, remote output or credentials.
const safe = new Set([...Object.values(messages),
  'Repository exceeds the file limit', 'Repository exceeds 256 MiB',
  'Repository contains a symbolic link or unsupported file',
  'Git snapshot failed. Check local branch, commit, history size and standalone .git directory.',
  'Git snapshot requires a Git repository for branch selection.',
])

export function inspectionFailure(message) {
  if (safe.has(message)) return message
  if (/timed out/i.test(message)) return 'Inspection timed out. Check worker availability and repository size.'
  return 'Inspection failed. Check the worker and source path, then retry.'
}
