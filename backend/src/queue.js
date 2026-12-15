import { Queue, QueueEvents } from 'bullmq'
import { config, pingMongo } from './config.js'

const connection = { ...config.redis, maxRetriesPerRequest: 1 }
export const scanQueue = new Queue('scans', { connection })
export const reportQueue = new Queue('reports', { connection })
export const inspectionQueue = new Queue('inspections', { connection })
let events
export async function inspectRepository(repository, ownership) {
  if (!events) {
    events = new QueueEvents('inspections', { connection: { ...config.redis, maxRetriesPerRequest: null } })
    events.on('error', (error) => console.error('Inspection connection error', error.code))
  }
  const job = await inspectionQueue.add('inspect', { repository, ...ownership }, {
    removeOnComplete: { age: 120, count: 50 }, removeOnFail: { count: 10 },
  })
  return job.waitUntilFinished(events, 45000)
}

for (const queue of [scanQueue, reportQueue, inspectionQueue]) {
  queue.on('error', (error) => console.error(`${queue.name} connection error`, error.code || error.name))
}
export const jobOptions = { removeOnComplete: { count: 500 }, removeOnFail: { count: 500 } }

async function ready(probe) {
  let timer
  try {
    return await Promise.race([probe(), new Promise((resolve) => { timer = setTimeout(resolve, 1800, false) })])
  } catch {
    return false
  } finally {
    clearTimeout(timer)
  }
}

export async function dependencyHealth() {
  const [mongo, redis] = await Promise.all([ready(pingMongo), ready(async () => {
    const client = await scanQueue.client
    return client.status === 'ready' && await client.ping() === 'PONG'
  })])
  return { mongo, redis }
}
