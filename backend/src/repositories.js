import { Report, Repository, RepositoryDeletion, Review, Scan } from './models.js'
import { reportQueue, scanQueue } from './queue.js'

const writes = new Map()

// The API is a single service. The persisted deletion marker also protects workers and recovery after a restart.
export async function withRepositoryWrite(repository, write) {
  const key = String(repository).toLowerCase()
  const previous = writes.get(key)
  let release
  const turn = new Promise((resolve) => { release = resolve })
  writes.set(key, turn)
  await previous
  try {
    return await write()
  } finally {
    release()
    if (writes.get(key) === turn) writes.delete(key)
  }
}

export const canDeleteRepository = (repository, actor) => Boolean(actor.email && repository.owner === actor.email)

export async function removeRepository(id, actor, confirmation) {
  const repository = await Repository.findOne({ _id: id, ...actor.ownership }).select('+owner').orFail()
  if (!canDeleteRepository(repository, actor)) return { status: 403, error: 'Only the repository owner can delete it' }
  if (confirmation !== repository.name) return { status: 400, error: 'Enter the repository name exactly to confirm deletion' }

  const scans = await Scan.find({ repository: id }).select('status +cleanupPlan').lean()
  if (scans.some(scan => Object.values(scan.cleanupPlan || {}).some(plan => plan?.action && Date.now() - plan.startedAt < 360000))) {
    return { status: 409, error: 'Wait for the Git cleanup operation to finish.' }
  }
  const scanIds = scans.map((scan) => scan._id)
  const reports = await Report.find({ scan: { $in: scanIds } }).select('status').lean()
  const active = (record) => ['queued', 'running'].includes(record.status)
  const jobs = [[scanQueue, scans], [reportQueue, reports]]
  for (const [queue, records] of jobs) {
    const ids = new Set(records.map((record) => String(record._id)))
    if ((await queue.getActive(0, -1)).some((job) => ids.has(job.id))) {
      return { status: 409, error: 'A worker is still finishing or canceling a job for this repository' }
    }
    for (const record of records.filter(active)) {
      const state = await queue.getJobState(String(record._id))
      if (!['completed', 'failed', 'unknown'].includes(state)) {
        return { status: 409, error: 'Wait for this repository’s queued or running scans and reports to finish' }
      }
    }
  }

  if (!repository.deletingAt) {
    repository.deletingAt = new Date()
    await repository.save()
  }
  try {
    for (const [queue, records] of jobs) {
      for (const record of records) {
        const job = await queue.getJob(String(record._id))
        if (job) await job.remove({ removeChildren: false })
      }
    }
    await Report.deleteMany({ scan: { $in: scanIds } })
    await Review.deleteMany({ repository: id })
    await Scan.deleteMany({ repository: id })
    await RepositoryDeletion.updateOne({ _id: repository._id }, {
      $setOnInsert: { name: repository.name, actor: actor.email, deletedAt: new Date() },
    }, { upsert: true })
    await repository.deleteOne()
  } catch {
    return { status: 503, error: 'Repository deletion is pending. Retry Delete repository to finish cleanup.' }
  }
  return { status: 200, name: repository.name }
}
