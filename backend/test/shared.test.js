import test from 'node:test'
import assert from 'node:assert/strict'
import { runSonarQube } from '../src/sonarqube.js'
import { validateTarget } from '../src/history.js'
import { remediationOrder } from '../src/evidence.js'
import { packageKey } from '../src/findings.js'

test('shared SonarQube only reads the authorized project and checks revision', async () => {
  const source = 'example/shared'
  Object.assign(process.env, { SONAR_ENABLED:'true', SONAR_HOST_URL:'http://sonar.invalid', SONAR_REPOSITORY:source, SONAR_TOKEN:'fixture', SONAR_PROJECT_KEY:'shared' })
  const calls = []
  const send = async (url, options) => {
    calls.push(url.pathname)
    assert.equal(options.method || 'GET','GET')
    assert.equal(options.body,undefined)
    const data = {
      '/api/components/show':{component:{key:'shared'}},
      '/api/project_analyses/search':{analyses:[{key:'analysis',revision:'abc'}]},
      '/api/qualitygates/project_status':{projectStatus:{status:'OK'}},
      '/api/issues/search':{issues:[],paging:{total:0}},
    }
    return Response.json(data[url.pathname])
  }
  const input = { source, revision:'abc', signal:AbortSignal.timeout(1000), send }
  assert.equal((await runSonarQube(input)).analysisId,'analysis')
  assert.ok(calls.includes('/api/issues/search'))
  await assert.rejects(runSonarQube({...input,revision:'wrong'}),/another revision/)
  await assert.rejects(runSonarQube({...input,source:'elsewhere'}),/not enabled/)
})

test('cleanup rejects unsafe paths and refs', () => {
  const target = { path:'src/config.js', branch:'main', commit:'a'.repeat(40), revision:'b'.repeat(40) }
  assert.equal(validateTarget(target),'refs/heads/main')
  for (const path of ['../x','.git/config','/file','x//file','C:/other']) assert.throws(()=>validateTarget({...target,path}))
  assert.throws(()=>validateTarget({...target,branch:'--all'}))
})

test('correlates scanner metadata with import and SBOM relationships', async () => {
  const order = await remediationOrder({
    findings:[{fingerprint:'a',severity:'HIGH',packageName:'demo',installedVersion:'1'}, {fingerprint:'b',severity:'LOW',imports:[packageKey('demo')]}],
    sbom:{components:[{name:'demo',version:'1','bom-ref':'library'}],dependencies:[{ref:'root',dependsOn:['library']}]},
  })
  assert.equal(order[0].confidence,'multiple signals')
  assert.match(order[0].evidence.join(' '),/1 upstream/)
})
