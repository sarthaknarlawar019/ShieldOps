import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import { rateLimit } from 'express-rate-limit'
import jwt from 'jsonwebtoken'
import { z } from 'zod'
import { config } from './config.js'
import { User } from './models.js'

const credentials = z.object({
  email: z.string().trim().toLowerCase().pipe(z.email().max(254)),
  password: z.string().max(256),
})
const registration = credentials.extend({
  password: credentials.shape.password.min(12),
  code: z.string().min(1).max(256).optional(),
})
const expires = 8 * 60 * 60
const issuer = 'shieldops'
const cookie = { httpOnly: true, secure: config.secureCookies, sameSite: 'strict', path: '/api' }
const derive = promisify(scrypt)
const dummySalt = randomBytes(16)
const dummyHash = randomBytes(64)
const digest = (value) => createHash('sha256').update(value).digest()
const matches = (input, expected) => timingSafeEqual(digest(input), digest(expected))
const passwordHash = (password, salt) => derive(password, salt, 64, { N: 65536, r: 8, p: 2, maxmem: 96 * 1024 * 1024 })

export function mountAuth(api) {
  const password = process.env.OPERATOR_PASSWORD
  const secret = process.env.JWT_SECRET
  const code = process.env.SIGNUP_CODE
  const signupMode = process.env.SIGNUP_MODE || (config.secureCookies ? (code ? 'invite' : 'disabled') : 'open')
  const operator = (process.env.OPERATOR_EMAIL || 'operator@shieldops.local').trim().toLowerCase()
  if (!password || password.length < 12 || !secret || secret.length < 32 || password === secret) {
    throw new Error('Configure OPERATOR_PASSWORD (12+ chars) and a separate JWT_SECRET (32+ chars)')
  }
  if (!['open', 'invite', 'disabled'].includes(signupMode)) {
    throw new Error('Set SIGNUP_MODE to open, invite, or disabled')
  }
  if (signupMode === 'invite' && (!code || code.length < 24 || code === secret || code === password)) {
    throw new Error('Configure a separate SIGNUP_CODE of at least 24 characters')
  }

  function createSession(res, email, subject, status = 200) {
    const token = jwt.sign({}, secret, { algorithm: 'HS256', subject, issuer, expiresIn: expires })
    res.cookie('shieldops_session', token, { ...cookie, maxAge: expires * 1000 }).status(status).json({ email })
  }

  const limit = (count) => rateLimit({
    windowMs: 15 * 60 * 1000, limit: count, standardHeaders: 'draft-8', legacyHeaders: false,
    message: { error: 'Too many attempts. Try again in 15 minutes.' },
  })
  api.post('/login', limit(15), async (req, res) => {
    const input = credentials.parse(req.body)
    if (input.email === operator && matches(input.password, password)) {
      return createSession(res, operator, operator)
    }
    const user = input.email === operator ? null : await User.findOne({ email: input.email }).select('+salt +passwordHash')
    const salt = user ? Buffer.from(user.salt, 'hex') : dummySalt
    const stored = user ? Buffer.from(user.passwordHash, 'hex') : dummyHash
    const derived = await passwordHash(input.password, salt)
    if (!timingSafeEqual(derived, stored) || !user) return res.status(401).json({ error: 'Invalid credentials' })
    createSession(res, user.email, `account:${user.id}`)
  })

  api.get('/signup', (_req, res) => res.json({ mode: signupMode }))
  api.post('/signup', limit(8), async (req, res) => {
    if (signupMode === 'disabled') return res.status(403).json({ error: 'Sign-up is disabled for this workspace' })
    const input = registration.parse(req.body)
    if (signupMode === 'invite' && (!input.code || !matches(input.code, code))) {
      return res.status(403).json({ error: 'Enter your workspace invitation code' })
    }
    if (input.email === operator || await User.exists({ email: input.email })) {
      return res.status(409).json({ error: 'An account already uses this email' })
    }
    const salt = randomBytes(16)
    const derived = await passwordHash(input.password, salt)
    const user = await User.create({ email: input.email, salt: salt.toString('hex'), passwordHash: derived.toString('hex') })
    createSession(res, user.email, `account:${user.id}`, 201)
  })

  api.use(async (req, res, next) => {
    const authorization = req.get('Authorization')
    const token = authorization?.startsWith('Bearer ') ? authorization.slice(7) : req.headers.cookie?.match(/(?:^|;\s*)shieldops_session=([^;]+)/)?.[1]
    let subject
    try {
      subject = jwt.verify(token, secret, { algorithms: ['HS256'], issuer }).sub
    } catch {
      return res.status(401).json({ error: 'Log in to continue' })
    }
    if (subject === operator) {
      res.locals.email = operator
      res.locals.account = 'operator'
    }
    else if (typeof subject === 'string' && /^account:[a-f0-9]{24}$/.test(subject)) {
      const user = await User.findById(subject.slice(8)).select('email').lean()
      if (user && user.email !== operator) Object.assign(res.locals, { email: user.email, account: user._id })
    }
    if (!res.locals.email) return res.status(401).json({ error: 'Log in to continue' })
    next()
  })

  api.get('/session', (_req, res) => res.json({ email: res.locals.email, account: res.locals.account }))
  api.post('/logout', (_req, res) => res.clearCookie('shieldops_session', cookie).json({ ok: true }))
}
