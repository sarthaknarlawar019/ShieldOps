import { model, Schema } from 'mongoose'

const options = { timestamps: true, versionKey: false }
const { Mixed, ObjectId } = Schema.Types

export const User = model('User', new Schema({
  email: { type: String, required: true, unique: true },
  salt: { type: String, required: true, select: false },
  passwordHash: { type: String, required: true, select: false },
}, options))

const repositorySchema = new Schema({
  name: { type: String, required: true },
  source: { type: String, required: true },
  kind: { type: String, required: true },
  branch: String,
  ownerId: { type: String, immutable: true, select: false, index: true },
  owner: { type: String, select: false, immutable: true },
  localAccount: { type: String, select: false, immutable: true },
  deletingAt: Date,
  threshold: { type: String, default: 'HIGH' },
}, options)
repositorySchema.index({ owner: 1, source: 1 }, { unique: true })
export const Repository = model('Repository', repositorySchema)

// Build the replacement before retiring only the old global uniqueness constraint.
export async function initializeRepositories() {
  await Promise.all([Repository.init(), User.init()])
  // Bind only accounts that existed when the repository was registered.
  const operator = (process.env.OPERATOR_EMAIL || 'operator@shieldops.local').trim().toLowerCase()
  const legacy = { ownerId: { $exists: false }, owner: { $type: 'string', $ne: '' } }
  for await (const repo of Repository.find(legacy).select('+owner +localAccount').lean().cursor()) {
    const user = await User.findOne({ email: repo.owner }).select('createdAt').lean()
    if (repo.owner === operator && user) continue
    const account = repo.owner === operator ? 'operator' : user?._id
    if (user && !repo.localAccount && !(user.createdAt <= repo.createdAt)) continue
    if (!account || (repo.localAccount && repo.localAccount !== String(account))) continue
    await Repository.collection.updateOne({ ...legacy, _id: repo._id, owner: repo.owner }, { $set: { ownerId: String(account) } })
  }
  const indexes = await Repository.listIndexes()
  const unique = (keys, name) => indexes.some((index) =>
    (!name || index.name === name) && index.unique && JSON.stringify(index.key) === JSON.stringify(keys))
  if (unique({ owner: 1, source: 1 }) && unique({ source: 1 }, 'source_1')) {
    await Repository.collection.dropIndex('source_1')
  }
}

export const RepositoryDeletion = model('RepositoryDeletion', new Schema({
  _id: ObjectId,
  name: String,
  actor: String,
  deletedAt: Date,
}, { versionKey: false }))

const scanSchema = new Schema({
  repository: { type: ObjectId, ref: 'Repository', required: true, index: true },
  tools: [String], status: String, revision: String, progress: Number, error: String,
  posture: Mixed, cleanupPlan: { type: Mixed, select: false }, cleanup: { type: Mixed, select: false }, inventory: Mixed, execution: { type: String, select: false },
  results: { type: [Mixed], default: [] },
  findings: { type: [Mixed], default: [], select: false },
  sbom: { type: Mixed, select: false },
}, options)
scanSchema.index({ repository: 1, createdAt: -1 })
export const Scan = model('Scan', scanSchema)

const reviewSchema = new Schema({
  repository: { type: ObjectId, required: true },
  fingerprint: { type: String, required: true },
  action: { type: String, required: true },
  reviewer: String, decision: String, note: String, expires: Date, original: String, proposed: String, verifiedScan: ObjectId, approvedAt: Date, appliedAt: Date, sourceScan: ObjectId,
}, options)
reviewSchema.index({ repository: 1, fingerprint: 1, action: 1 }, { unique: true })
export const Review = model('Review', reviewSchema)

export const Report = model('Report', new Schema({
  scan: { type: ObjectId, ref: 'Scan', required: true, index: true },
  format: String, status: String, error: String, pdf: { type: Buffer, select: false },
}, options))
