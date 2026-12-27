/**
 * Node 存储与同步桥接（供 pages/api/copilot/*、pages/api/billing/*、pages/api/seo/* 在 Next 服务下使用）
 * 绝不被 functions/api/* (Cloudflare Workers) 引用。
 *
 * 持久化优先级：
 * 1. 共享 Redis（COPILOT_REDIS_URL / REDIS_URL / KV_URL，通过 ioredis + Lua 原子脚本）
 * 2. 共享 Upstash / Vercel KV REST（KV_REST_API_URL + KV_REST_API_TOKEN 或 UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN）
 * 3. 本地开发/自托管可写磁盘（results/copilot/runtime-kv.json）
 *    - Serverless 环境（Vercel / AWS Lambda）无共享后端时，对 durable 写入强制 fail-closed，绝不静默丢弃付费订单记录。
 */

import fs from 'node:fs'
import path from 'node:path'
import Redis from 'ioredis'
import { DurableStorageError, registerNodeBridge } from '../storage.js'

const RUNTIME_KV_PATH = path.resolve(process.cwd(), 'results', 'copilot', 'runtime-kv.json')
const PUBLIC_INDEX_PATH = path.resolve(process.cwd(), 'public', 'copilot-index.json')
const PRIVATE_INDEX_PATH = path.resolve(process.cwd(), 'results', 'copilot', 'private-index.json')
const REDIS_KEY_PREFIX = 'tangly:kv:'

let registered = false
let kvStateCache = null
const redisClients = new Map()

function resolveEnv(env) {
  return env && typeof env === 'object' ? env : process.env
}

function getRedisUrl(env) {
  const e = resolveEnv(env)
  return String(e.COPILOT_REDIS_URL || e.REDIS_URL || e.KV_URL || '').trim()
}

function getUpstashConfig(env) {
  const e = resolveEnv(env)
  const url = String(e.KV_REST_API_URL || e.UPSTASH_REDIS_REST_URL || '').trim().replace(/\/$/, '')
  const token = String(e.KV_REST_API_TOKEN || e.UPSTASH_REDIS_REST_TOKEN || '').trim()
  if (url && token) {
    return { url, token }
  }
  return null
}

function isServerlessRuntime(env) {
  const e = resolveEnv(env)
  return Boolean(e.VERCEL || e.VERCEL_ENV || e.AWS_LAMBDA_FUNCTION_NAME)
}

function hasSharedBackend(env) {
  return Boolean(getRedisUrl(env) || getUpstashConfig(env))
}

function getRedisClient(redisUrl) {
  if (!redisClients.has(redisUrl)) {
    const client = new Redis(redisUrl, {
      maxRetriesPerRequest: 2,
      enableReadyCheck: true,
      lazyConnect: false
    })
    client.on('error', () => {
      // handled per-command by awaiting callers
    })
    redisClients.set(redisUrl, client)
  }
  return redisClients.get(redisUrl)
}

async function upstashCommand(cfg, commandArgs) {
  const resp = await fetch(cfg.url, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${cfg.token}`,
      'content-type': 'application/json'
    },
    body: JSON.stringify(commandArgs)
  })
  const data = await resp.json().catch(() => null)
  if (!resp.ok || data?.error) {
    throw new DurableStorageError(
      `共享 KV REST 存储请求失败：${data?.error || `HTTP ${resp.status}`}`,
      'DURABLE_STORAGE_WRITE_FAILED'
    )
  }
  return data?.result ?? null
}

function loadKvState() {
  if (fs.existsSync(RUNTIME_KV_PATH)) {
    try {
      kvStateCache = JSON.parse(fs.readFileSync(RUNTIME_KV_PATH, 'utf8'))
      return kvStateCache
    } catch {
      kvStateCache = kvStateCache || {}
      return kvStateCache
    }
  }
  if (!kvStateCache) {
    kvStateCache = {}
  }
  return kvStateCache
}

function flushKvState(state, { durable = false } = {}) {
  try {
    fs.mkdirSync(path.dirname(RUNTIME_KV_PATH), { recursive: true })
    const tmpPath = `${RUNTIME_KV_PATH}.${process.pid}.${Date.now()}.tmp`
    fs.writeFileSync(tmpPath, JSON.stringify(state, null, 2))
    fs.renameSync(tmpPath, RUNTIME_KV_PATH)
  } catch (err) {
    if (durable) {
      throw new DurableStorageError(
        `本地持久化存储不可写（${err?.code || err?.message || 'write error'}），无法确认付费数据落盘。`,
        'DURABLE_STORAGE_WRITE_FAILED'
      )
    }
    // non-durable cache/metrics degrade gracefully on read-only filesystems
  }
}

export function ensureNodeStorageBridge(syncCallback = null) {
  if (registered && !syncCallback) return
  registered = true

  registerNodeBridge({
    hasSharedBackend(env) {
      return hasSharedBackend(env)
    },

    hasDurableBackend(env) {
      if (hasSharedBackend(env)) return true
      if (isServerlessRuntime(env)) return false
      return true
    },

    async kvGetJson(key, { env } = {}) {
      const redisUrl = getRedisUrl(env)
      if (redisUrl) {
        const client = getRedisClient(redisUrl)
        const raw = await client.get(`${REDIS_KEY_PREFIX}${key}`)
        return raw ? JSON.parse(raw) : null
      }

      const upstash = getUpstashConfig(env)
      if (upstash) {
        const raw = await upstashCommand(upstash, ['GET', `${REDIS_KEY_PREFIX}${key}`])
        return raw ? JSON.parse(raw) : null
      }

      const state = loadKvState()
      const entry = state[key]
      if (!entry) return null
      if (entry.expiresAt && entry.expiresAt <= Date.now()) {
        delete state[key]
        flushKvState(state, { durable: false })
        return null
      }
      return entry.value ?? null
    },

    async kvPutJson(key, value, ttlSeconds = 0, { env, durable = false } = {}) {
      const payload = JSON.stringify(value)
      const redisUrl = getRedisUrl(env)
      if (redisUrl) {
        try {
          const client = getRedisClient(redisUrl)
          if (ttlSeconds > 0) {
            await client.set(`${REDIS_KEY_PREFIX}${key}`, payload, 'EX', Math.ceil(ttlSeconds))
          } else {
            await client.set(`${REDIS_KEY_PREFIX}${key}`, payload)
          }
          return
        } catch (err) {
          if (durable) {
            throw new DurableStorageError(
              `Redis 持久化写入失败：${err?.message || 'redis error'}`,
              'DURABLE_STORAGE_WRITE_FAILED'
            )
          }
          return
        }
      }

      const upstash = getUpstashConfig(env)
      if (upstash) {
        try {
          const cmd =
            ttlSeconds > 0
              ? ['SET', `${REDIS_KEY_PREFIX}${key}`, payload, 'EX', Math.ceil(ttlSeconds)]
              : ['SET', `${REDIS_KEY_PREFIX}${key}`, payload]
          await upstashCommand(upstash, cmd)
          return
        } catch (err) {
          if (durable) throw err
          return
        }
      }

      if (durable && isServerlessRuntime(env)) {
        throw new DurableStorageError(
          'Serverless 部署环境必须配置 REDIS_URL / KV_URL 或 KV_REST_API_URL 才能持久化付费账单记录，已拒绝落盘到只读/临时文件系统。',
          'DURABLE_STORAGE_UNAVAILABLE'
        )
      }

      const state = loadKvState()
      state[key] = {
        value,
        expiresAt: ttlSeconds > 0 ? Date.now() + ttlSeconds * 1000 : 0
      }
      flushKvState(state, { durable })
    },

    async kvEvalJson(luaScript, keys = [], args = [], { env, durable = false } = {}) {
      const prefixedKeys = keys.map(k => `${REDIS_KEY_PREFIX}${k}`)
      const redisUrl = getRedisUrl(env)
      if (redisUrl) {
        try {
          const client = getRedisClient(redisUrl)
          const raw = await client.eval(luaScript, prefixedKeys.length, ...prefixedKeys, ...args)
          return typeof raw === 'string' ? JSON.parse(raw) : raw
        } catch (err) {
          if (durable) {
            throw new DurableStorageError(
              `Redis 原子操作失败：${err?.message || 'eval error'}`,
              'DURABLE_STORAGE_WRITE_FAILED'
            )
          }
          throw err
        }
      }

      const upstash = getUpstashConfig(env)
      if (upstash) {
        const raw = await upstashCommand(upstash, [
          'EVAL',
          luaScript,
          prefixedKeys.length,
          ...prefixedKeys,
          ...args
        ])
        return typeof raw === 'string' ? JSON.parse(raw) : raw
      }

      throw new DurableStorageError(
        '未配置支持原子脚本的共享 KV 后端。',
        'DURABLE_STORAGE_UNAVAILABLE'
      )
    },

    loadPublicIndex() {
      if (fs.existsSync(PUBLIC_INDEX_PATH)) {
        try {
          return JSON.parse(fs.readFileSync(PUBLIC_INDEX_PATH, 'utf8'))
        } catch {
          return null
        }
      }
      return null
    },

    loadPrivateIndex() {
      if (fs.existsSync(PRIVATE_INDEX_PATH)) {
        try {
          return JSON.parse(fs.readFileSync(PRIVATE_INDEX_PATH, 'utf8'))
        } catch {
          return null
        }
      }
      return null
    },

    runSync: syncCallback || undefined
  })
}
