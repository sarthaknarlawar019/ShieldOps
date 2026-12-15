import mongoose from 'mongoose'

const port = Number(process.env.PORT || process.env.SHIELDOPS_PORT || 3001)

export const config = {
  port,
  host: process.env.API_HOST || '127.0.0.1',
  mongo: process.env.MONGO_URL || `mongodb://127.0.0.1:${process.env.DEV_MONGO_PORT || 27018}/shieldops`,
  redis: {
    host: process.env.REDIS_HOST || '127.0.0.1',
    port: Number(process.env.REDIS_PORT || process.env.DEV_REDIS_PORT || 6379),
    password: process.env.REDIS_PASSWORD || undefined,
  },
  sourceDir: process.env.SOURCE_DIR || '../repositories',
  secureCookies: process.env.SECURE_COOKIES === 'true',
  publicUrl: new URL(process.env.PUBLIC_URL || `http://127.0.0.1:${port}`),
}

export const connectDatabase = () => mongoose.connect(config.mongo, { serverSelectionTimeoutMS: 5000 })

export async function pingMongo() {
  if (mongoose.connection.readyState !== 1) return false
  return (await mongoose.connection.db.command({ ping: 1 }, { timeoutMS: 1500 })).ok === 1
}
