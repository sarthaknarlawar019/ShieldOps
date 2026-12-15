import test from 'node:test'
import assert from 'node:assert/strict'
import { githubCloneEnv } from '../src/sources.js'
import { gitFailure, inspectionFailure } from '../src/snapshot-errors.js'

test('Git credentials apply only to the selected registration and URL', () => {
  const env = { SHIELDOPS_GITHUB_TOKEN: 'example', SHIELDOPS_GITHUB_REPOSITORY_ID: 'abc' }
  const repo = { id: 'abc', source: 'org/project' }
  assert.deepEqual(githubCloneEnv({ ...repo, id: 'def' }, env), {})
  assert.deepEqual(githubCloneEnv(repo, {}), {})
  const config = githubCloneEnv(repo, env)
  assert.equal(config.GIT_CONFIG_KEY_0, 'http.https://github.com/org/project.git.extraHeader')
  assert.match(config.GIT_CONFIG_VALUE_0, /^Authorization: Basic /)
})

test('inspection exposes only recognized errors', () => {
  assert.match(inspectionFailure(gitFailure('fatal: could not read Username for https://github.com')), /denied access/)
  assert.match(inspectionFailure(gitFailure('Remote branch master not found in upstream origin')), /Branch not found/)
  assert.match(inspectionFailure(gitFailure('timed out')), /timed out/)
  assert.doesNotMatch(inspectionFailure('Git snapshot failed. secret'), /secret/)
  assert.doesNotMatch(inspectionFailure(gitFailure('unexpected secret')), /secret/)
})
