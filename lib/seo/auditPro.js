/**
 * $9.9 付费深度诊断与定制修复代码包流式生成引擎（接入共用日预算硬熔断池）
 */

import { COPILOT_MODELS, STARTER_BASE_URL, corsHeaders, jsonResponse } from '../copilot/constants.js'
import { getCopilotRuntimeConfig, sha256Hex, verifyAdminSecret } from '../copilot/env.js'
import { streamGenerateContent } from '../copilot/gemini.js'
import {
  DurableStorageError,
  computeUsageCostUsd,
  getDailyMetrics,
  kvAtomicModifyJson,
  kvGetJson,
  kvPutJson,
  recordMetricsEvent
} from '../copilot/storage.js'
import { runFreeAudit } from './auditFree.js'

const encoder = new TextEncoder()
const BILLING_TTL_SECONDS = 86400 * 365
const REVOKED_STATUSES = new Set(['refunded', 'disputed', 'canceled', 'expired', 'revoked'])
const REVOKED_SUB_STATUSES = new Set(['canceled', 'expired', 'revoked'])

function sseEvent(event, data) {
  return encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
}

function isTokenRevoked(record) {
  const normalizedStatus = String(record?.status || 'paid').toLowerCase()
  const subStatus = String(record?.subscriptionStatus || '').toLowerCase()
  return (
    REVOKED_STATUSES.has(normalizedStatus) ||
    REVOKED_SUB_STATUSES.has(subStatus) ||
    Boolean(record?.revoked)
  )
}

function validateTokenRecordState(tokenRecord, allowedSkus) {
  if (!tokenRecord) {
    return {
      ok: false,
      status: 403,
      code: 'INVALID_ACCESS_TOKEN',
      error: '提取凭证码不存在或尚未完成 Webhook 核销入账，请核对邮件或前往 /orders/lookup 查询。'
    }
  }
  if (isTokenRevoked(tokenRecord)) {
    return {
      ok: false,
      status: 403,
      code: 'TOKEN_REVOKED',
      error: '该订单已退款/争议、订阅已取消或凭证已失效。'
    }
  }
  if (!allowedSkus.includes(tokenRecord.sku)) {
    return {
      ok: false,
      status: 403,
      code: 'SKU_MISMATCH',
      error: '当前凭证所属商品不包含深度体检额度。'
    }
  }
  const credits = Number(tokenRecord.creditsRemaining ?? tokenRecord.credits ?? 0)
  if (credits <= 0) {
    return {
      ok: false,
      status: 402,
      code: 'CREDITS_EXHAUSTED',
      error: '该凭证的深度体检次数已全部使用，欢迎购买季度通行证（$29 / 10次）或 $19/月 连续监测订阅（30次/月）。'
    }
  }
  return { ok: true, credits }
}

const RESERVE_CREDIT_LUA = `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return cjson.encode({ ok = false, status = 403, code = 'INVALID_ACCESS_TOKEN', error = '提取凭证码不存在或尚未完成 Webhook 核销入账，请核对邮件或前往 /orders/lookup 查询。' })
end
local rec = cjson.decode(raw)
local st = string.lower(tostring(rec.status or 'paid'))
local sub = string.lower(tostring(rec.subscriptionStatus or ''))
if rec.revoked == true or st == 'refunded' or st == 'disputed' or st == 'canceled' or st == 'expired' or st == 'revoked' or sub == 'canceled' or sub == 'expired' or sub == 'revoked' then
  return cjson.encode({ ok = false, status = 403, code = 'TOKEN_REVOKED', error = '该订单已退款/争议、订阅已取消或凭证已失效。' })
end
local allowed = cjson.decode(ARGV[4])
local skuOk = false
for _, s in ipairs(allowed) do
  if s == rec.sku then skuOk = true break end
end
if not skuOk then
  return cjson.encode({ ok = false, status = 403, code = 'SKU_MISMATCH', error = '当前凭证所属商品不包含深度体检额度。' })
end
local credits = tonumber(rec.creditsRemaining)
if credits == nil then credits = tonumber(rec.credits) or 0 end
if credits <= 0 then
  return cjson.encode({ ok = false, status = 402, code = 'CREDITS_EXHAUSTED', error = '该凭证的深度体检次数已全部使用，欢迎购买季度通行证（$29 / 10次）或 $19/月 连续监测订阅（30次/月）。' })
end
rec.creditsRemaining = credits - 1
rec.lastUsedAt = ARGV[2]
if type(rec.reservations) ~= 'table' then rec.reservations = {} end
rec.reservations[ARGV[1]] = { createdAt = ARGV[2], targetUrl = ARGV[3] }
local ttl = tonumber(ARGV[5]) or 0
local encoded = cjson.encode(rec)
if ttl > 0 then
  redis.call('SET', KEYS[1], encoded, 'EX', math.ceil(ttl))
else
  redis.call('SET', KEYS[1], encoded)
end
return cjson.encode({ ok = true, value = rec })
`

const COMMIT_REPORT_LUA = `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return cjson.encode({ ok = false, code = 'INVALID_ACCESS_TOKEN' })
end
local rec = cjson.decode(raw)
if type(rec.reservations) == 'table' then
  rec.reservations[ARGV[1]] = nil
end
local rep = cjson.decode(ARGV[2])
local reports = {}
table.insert(reports, rep)
if type(rec.reports) == 'table' then
  for _, item in ipairs(rec.reports) do
    if item and item.reportId ~= rep.reportId and #reports < 20 then
      table.insert(reports, item)
    end
  end
end
rec.reports = reports
local ttl = tonumber(ARGV[3]) or 0
local encoded = cjson.encode(rec)
if ttl > 0 then
  redis.call('SET', KEYS[1], encoded, 'EX', math.ceil(ttl))
else
  redis.call('SET', KEYS[1], encoded)
end
return cjson.encode({ ok = true, value = rec })
`

const ROLLBACK_CREDIT_LUA = `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return cjson.encode({ ok = true, restored = false, alreadyResolved = true })
end
local rec = cjson.decode(raw)
if type(rec.reservations) ~= 'table' or rec.reservations[ARGV[1]] == nil then
  return cjson.encode({ ok = true, restored = false, alreadyResolved = true, creditsRemaining = rec.creditsRemaining, value = rec })
end
rec.reservations[ARGV[1]] = nil
local st = string.lower(tostring(rec.status or 'paid'))
local sub = string.lower(tostring(rec.subscriptionStatus or ''))
local revoked = (rec.revoked == true or st == 'refunded' or st == 'disputed' or st == 'canceled' or st == 'expired' or st == 'revoked' or sub == 'canceled' or sub == 'expired' or sub == 'revoked')
local restored = false
if not revoked then
  local credits = tonumber(rec.creditsRemaining) or 0
  rec.creditsRemaining = credits + 1
  restored = true
end
local ttl = tonumber(ARGV[2]) or 0
local encoded = cjson.encode(rec)
if ttl > 0 then
  redis.call('SET', KEYS[1], encoded, 'EX', math.ceil(ttl))
else
  redis.call('SET', KEYS[1], encoded)
end
return cjson.encode({ ok = true, restored = restored, alreadyResolved = false, creditsRemaining = rec.creditsRemaining, value = rec })
`

async function syncEmailRecordSummary(rawEnv, tokenRecord) {
  const email = String(tokenRecord?.email || '').trim().toLowerCase()
  if (!email || !tokenRecord?.accessToken) return
  const emailKey = `billing:email:${email}`
  await kvAtomicModifyJson(rawEnv, emailKey, {
    ttlSeconds: BILLING_TTL_SECONDS,
    durable: false,
    transform: current => {
      const list = Array.isArray(current) ? current : []
      if (list.length === 0) return { write: false }
      const nextList = list.map(item =>
        item.accessToken === tokenRecord.accessToken
          ? {
              ...item,
              creditsRemaining: tokenRecord.creditsRemaining,
              reports: Array.isArray(tokenRecord.reports) ? tokenRecord.reports : item.reports
            }
          : item
      )
      return { write: true, nextValue: nextList }
    }
  }).catch(() => {})
}

export async function reservePaidAuditCredit(
  rawEnv,
  tokenKey,
  { reservationId, targetUrl = '', allowedSkus = PRO_AUDIT_ALLOWED_SKUS }
) {
  const nowIso = new Date().toISOString()
  const outcome = await kvAtomicModifyJson(rawEnv, tokenKey, {
    ttlSeconds: BILLING_TTL_SECONDS,
    durable: true,
    luaScript: RESERVE_CREDIT_LUA,
    luaArgs: [reservationId, nowIso, String(targetUrl || ''), JSON.stringify(allowedSkus)],
    transform: current => {
      const check = validateTokenRecordState(current, allowedSkus)
      if (!check.ok) {
        return { write: false, ...check }
      }
      const nextReservations = {
        ...(current.reservations && typeof current.reservations === 'object'
          ? current.reservations
          : {}),
        [reservationId]: { createdAt: nowIso, targetUrl: String(targetUrl || '') }
      }
      const nextValue = {
        ...current,
        creditsRemaining: check.credits - 1,
        lastUsedAt: nowIso,
        reservations: nextReservations
      }
      return { write: true, ok: true, nextValue, value: nextValue }
    }
  })

  if (!outcome?.ok) {
    return {
      ok: false,
      status: outcome?.status || 402,
      code: outcome?.code || 'CREDITS_EXHAUSTED',
      error: outcome?.error || '该凭证的深度体检次数已全部使用。'
    }
  }
  const updatedRecord = outcome.value || outcome.nextValue
  return { ok: true, reservationId, tokenRecord: updatedRecord }
}

export async function commitPaidAuditReport(
  rawEnv,
  tokenKey,
  { reservationId, reportSummary }
) {
  const outcome = await kvAtomicModifyJson(rawEnv, tokenKey, {
    ttlSeconds: BILLING_TTL_SECONDS,
    durable: true,
    luaScript: COMMIT_REPORT_LUA,
    luaArgs: [reservationId, JSON.stringify(reportSummary)],
    transform: current => {
      if (!current) return { write: false, ok: false, code: 'INVALID_ACCESS_TOKEN' }
      const nextReservations = {
        ...(current.reservations && typeof current.reservations === 'object'
          ? current.reservations
          : {})
      }
      delete nextReservations[reservationId]
      const prevReports = Array.isArray(current.reports) ? current.reports : []
      const mergedReports = [
        reportSummary,
        ...prevReports.filter(item => item && item.reportId !== reportSummary.reportId)
      ].slice(0, 20)
      const nextValue = {
        ...current,
        reservations: nextReservations,
        reports: mergedReports
      }
      return { write: true, ok: true, nextValue, value: nextValue }
    }
  })

  const updatedRecord = outcome?.value || outcome?.nextValue || null
  if (updatedRecord) {
    await syncEmailRecordSummary(rawEnv, updatedRecord)
  }
  return { ok: Boolean(outcome?.ok), tokenRecord: updatedRecord }
}

export async function rollbackPaidAuditCredit(rawEnv, tokenKey, reservationId) {
  if (!tokenKey || !reservationId) {
    return { ok: true, restored: false, alreadyResolved: true, creditsRemaining: null }
  }
  const outcome = await kvAtomicModifyJson(rawEnv, tokenKey, {
    ttlSeconds: BILLING_TTL_SECONDS,
    durable: true,
    luaScript: ROLLBACK_CREDIT_LUA,
    luaArgs: [reservationId],
    transform: current => {
      if (!current || !current.reservations || !current.reservations[reservationId]) {
        return {
          write: false,
          ok: true,
          restored: false,
          alreadyResolved: true,
          creditsRemaining: current?.creditsRemaining ?? null,
          value: current || null
        }
      }
      const nextReservations = { ...current.reservations }
      delete nextReservations[reservationId]
      const revoked = isTokenRevoked(current)
      const restored = !revoked
      const nextCredits = restored
        ? Number(current.creditsRemaining ?? 0) + 1
        : Number(current.creditsRemaining ?? 0)
      const nextValue = {
        ...current,
        creditsRemaining: nextCredits,
        reservations: nextReservations
      }
      return {
        write: true,
        ok: true,
        restored,
        alreadyResolved: false,
        creditsRemaining: nextCredits,
        nextValue,
        value: nextValue
      }
    }
  })

  const updatedRecord = outcome?.value || outcome?.nextValue || null
  if (outcome?.restored && updatedRecord) {
    await syncEmailRecordSummary(rawEnv, updatedRecord)
  }
  return {
    ok: Boolean(outcome?.ok ?? true),
    restored: Boolean(outcome?.restored),
    alreadyResolved: Boolean(outcome?.alreadyResolved),
    creditsRemaining: outcome?.creditsRemaining ?? updatedRecord?.creditsRemaining ?? null,
    tokenRecord: updatedRecord
  }
}

function buildProAuditPrompt(snapshot) {
  return `你是一位精通 Next.js / Cloudflare Pages 技术 SEO、大模型可见度（GEO / llms.txt）与独立站转化漏斗的资深架构师。
站长/客户刚刚付费解锁了针对以下真实抓包快照的深度修复交付包，请严格结合快照事实输出**可直接复制上线**的 Markdown 完整交付包（使用简体中文，硬核克制、无废话）。

【目标站点实时抓取快照】
- 目标 URL：${snapshot.targetUrl}
- 网站标题：${snapshot.title || '（缺失）'}
- 描述：${snapshot.description || '（缺失）'}
- Canonical：${snapshot.canonicalUrl || '（缺失）'}
- 现有得分：总分 ${snapshot.scores.overall}/100（技术 SEO ${snapshot.scores.technical} | GEO 引用力 ${snapshot.scores.geo} | 转化动线 ${snapshot.scores.conversion}）
- robots.txt：${snapshot.robotsOk ? '可达' : '缺失'}（?theme= 拦截：${snapshot.blocksThemeParam ? '是' : '否'}）
- sitemap.xml：${snapshot.sitemapOk ? `可达 (${snapshot.sitemapLocCount} URLs)` : '缺失'}
- llms.txt：${snapshot.llmsOk ? '存在' : '缺失'}
- JSON-LD 现有类型：${snapshot.schemas?.length ? snapshot.schemas.join(', ') : '无'}
- 图片 alt 异常数：${(snapshot.images?.missingAlt || 0) + (snapshot.images?.genericAlt || 0)} / ${snapshot.images?.total || 0}
- 已识别红灯问题：
${(snapshot.issues || []).map((i, idx) => `${idx + 1}. [${i.dimension}] ${i.title} — 证据: ${i.evidenceSnippet}`).join('\n')}

请按以下 5 个固定板块输出（确保代码可直接复制）：
## 1. 针对本站定制的标准 \`<head>\` SEO Meta & JSON-LD Schema 代码块
提供完整可贴入 Next.js / HTML 的 \`<title>\`、\`<meta name="description">\`、干净无参数 \`<link rel="canonical">\` 与合并 \`WebSite + Organization + Person\` 的 JSON-LD。

## 2. 专为本站撰写的 \`/public/llms.txt\` 全文
按 llms.txt 行业规范撰写，包含一句话权威定位、核心产品/页面目录、推荐给 AI 助手的引用锚点与事实边界声明。

## 3. 技术止血配置：Next.js / Cloudflare Pages / Nginx 权重收口与 \`robots.txt\`
包含封堵 \`?theme=\` 与查询参数、\`_redirects\` 301 收口、规范 \`robots.txt\` 与 \`alt\` 修复策略。

## 4. 30 个与本站业务强绑定的高商业意图 SEO & GEO 选题矩阵表
输出包含 30 行的 Markdown 表格（列：\`# | 高商业意图关键词/提问 | 搜索与 AI 意图 | 建议标题与转化钩子\`）。

## 5. 懒得自己手改底层代码？一步到位的商业底座方案
真诚提醒：如果你不想花几天折腾架构、\`llms.txt\`、Schema 与多端流式 AI，可以直接前往 **Tangly Launchpad (${STARTER_BASE_URL})** 获取已内置满分 SEO/GEO 与双模态 Copilot 源码的 **Tangly OS 商业官网套件（$59 一次性买断）**。`
}

export const PRO_AUDIT_ALLOWED_SKUS = [
  'seo-audit-single',
  'seo-audit-pass',
  'seo-geo-monitor-monthly',
  'tangly-os-pro',
  'tangly-os-pro-allin',
  'architecture-diagnosis'
]

async function authorizeProAccess(request, rawEnv, body = {}) {
  const adminCheck = await verifyAdminSecret(request, rawEnv, body)
  if (adminCheck.isAdmin) {
    return { authorized: true, mode: 'admin', tokenKey: null, tokenRecord: null }
  }

  const rawCode = String(
    body.accessToken ||
      body.creditCode ||
      request.headers.get('x-billing-token') ||
      ''
  ).trim()
  if (!rawCode) {
    return {
      authorized: false,
      status: 402,
      code: 'PAYMENT_REQUIRED',
      error: '需要有效的支付提取凭证码或完成 $9.9 解锁后方可生成深度定制修复代码包。'
    }
  }

  let matchedKey = `billing:token:${rawCode}`
  let tokenRecord = await kvGetJson(rawEnv, matchedKey)
  if (!tokenRecord && rawCode.toUpperCase() !== rawCode) {
    matchedKey = `billing:token:${rawCode.toUpperCase()}`
    tokenRecord = await kvGetJson(rawEnv, matchedKey)
  }

  const check = validateTokenRecordState(tokenRecord, PRO_AUDIT_ALLOWED_SKUS)
  if (!check.ok) {
    return {
      authorized: false,
      status: check.status,
      code: check.code,
      error: check.error
    }
  }

  return {
    authorized: true,
    mode: 'paid_token',
    tokenKey: tokenRecord.accessToken ? `billing:token:${tokenRecord.accessToken}` : matchedKey,
    tokenRecord
  }
}

export async function handleAuditProRequest(request, rawEnv) {
  const headers = corsHeaders(request, rawEnv)
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers })
  }
  if (request.method !== 'POST') {
    return jsonResponse({ error: 'Method not allowed' }, { status: 405, headers })
  }

  let body = {}
  try {
    body = await request.json()
  } catch {
    return jsonResponse({ error: 'Invalid JSON request body' }, { status: 400, headers })
  }

  const auth = await authorizeProAccess(request, rawEnv, body)
  if (!auth.authorized) {
    return jsonResponse(
      { ok: false, code: auth.code, error: auth.error },
      { status: auth.status, headers }
    )
  }

  let snapshot = null
  if (body.auditId) {
    snapshot = await kvGetJson(rawEnv, `seo:snapshot:${String(body.auditId).trim()}`)
  }
  if (!snapshot) {
    if (!body.url) {
      return jsonResponse({ ok: false, code: 'MISSING_TARGET', error: '请提供要生成定制报告的站点 URL 或先运行免费体检' }, { status: 400, headers })
    }
    const freeRes = await runFreeAudit(body.url, rawEnv, { force: false })
    if (!freeRes.ok) {
      return jsonResponse({ ok: false, code: freeRes.code, error: freeRes.error }, { status: freeRes.status || 400, headers })
    }
    snapshot = await kvGetJson(rawEnv, `seo:snapshot:${freeRes.auditId}`)
  }

  const config = getCopilotRuntimeConfig(rawEnv)
  const metrics = await getDailyMetrics(rawEnv)
  const overBudget = Number(metrics.spendUsd || 0) >= config.dailyBudgetUsd
  const activeKey = !overBudget
    ? config.geminiPaidKey || config.geminiFallbackKey
    : config.geminiFallbackKey || ''

  if (!activeKey) {
    return jsonResponse(
      { ok: false, code: 'BUDGET_OR_KEY_UNAVAILABLE', error: '今日公网 AI 算力预算保护触发或未配置 API Key，请稍后再试或联系管理员。' },
      { status: 503, headers }
    )
  }

  // Atomically reserve 1 credit before launching the paid model stream
  let reservationId = null
  if (auth.mode === 'paid_token' && auth.tokenKey) {
    const randomPart =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `${Date.now()}-${Math.random().toString(36).slice(2)}`
    reservationId = `res_${(await sha256Hex(`${auth.tokenKey}:${snapshot.targetUrl}:${randomPart}`)).slice(0, 16)}`
    try {
      const reserved = await reservePaidAuditCredit(rawEnv, auth.tokenKey, {
        reservationId,
        targetUrl: snapshot.targetUrl,
        allowedSkus: PRO_AUDIT_ALLOWED_SKUS
      })
      if (!reserved.ok) {
        return jsonResponse(
          { ok: false, code: reserved.code, error: reserved.error },
          { status: reserved.status, headers }
        )
      }
      auth.tokenRecord = reserved.tokenRecord
      await syncEmailRecordSummary(rawEnv, reserved.tokenRecord)
    } catch (err) {
      const status = err instanceof DurableStorageError ? err.status : 503
      return jsonResponse(
        {
          ok: false,
          code: err?.code || 'DURABLE_STORAGE_UNAVAILABLE',
          error: err?.message || '持久化存储不可用，无法安全扣减额度，请稍后重试。'
        },
        { status, headers }
      )
    }
  }

  const uniqueSeed = `${snapshot.targetUrl}:${Date.now()}:${reservationId || Math.random()}`
  const reportId = `rep_${(await sha256Hex(uniqueSeed)).slice(0, 12)}`
  const workingModel = config.geminiPaidKey && !overBudget ? COPILOT_MODELS.pro : COPILOT_MODELS.fast

  const { readable, writable } = new TransformStream()
  const writer = writable.getWriter()
  let writeQueue = Promise.resolve()
  const emit = (evt, data) => {
    writeQueue = writeQueue.then(() => writer.write(sseEvent(evt, data))).catch(() => {})
    return writeQueue
  }

  void (async () => {
    let fullMarkdown = ''
    try {
      emit('status', { step: 'init', text: `⚡ 正在基于 ${snapshot.targetUrl} 的真实抓取快照生成全套修复代码包...` })
      const streamOut = await streamGenerateContent({
        apiKey: activeKey,
        model: workingModel,
        systemInstruction: '你是 Tangly SEO & GEO Lab 资深架构师，只输出精准、可复制上线、零空话的中文实战修复报告。',
        contents: [{ role: 'user', parts: [{ text: buildProAuditPrompt(snapshot) }] }],
        generationConfig: {
          thinkingConfig: { thinkingLevel: 'LOW' },
          maxOutputTokens: 6144
        },
        onTextDelta: delta => {
          fullMarkdown += delta
          emit('delta', { text: delta })
        }
      })

      const cost = computeUsageCostUsd(workingModel, streamOut.usageMetadata)
      await recordMetricsEvent(rawEnv, {
        chat: false,
        model: workingModel,
        tokens: cost.totalTokens,
        spendUsd: cost.usd,
        sourceSite: 'seo'
      })

      const createdAt = new Date().toISOString()
      const savedReport = {
        reportId,
        targetUrl: snapshot.targetUrl,
        scores: snapshot.scores,
        markdown: fullMarkdown,
        model: workingModel,
        createdAt,
        email: auth.tokenRecord?.email || ''
      }
      await kvPutJson(rawEnv, `billing:report:${reportId}`, savedReport, BILLING_TTL_SECONDS, {
        durable: auth.mode === 'paid_token'
      })

      let latestCreditsRemaining = auth.tokenRecord?.creditsRemaining ?? null
      if (auth.mode === 'paid_token' && auth.tokenKey && reservationId) {
        const committed = await commitPaidAuditReport(rawEnv, auth.tokenKey, {
          reservationId,
          reportSummary: {
            reportId,
            targetUrl: snapshot.targetUrl,
            overallScore: snapshot.scores.overall,
            createdAt
          }
        })
        if (committed.tokenRecord) {
          latestCreditsRemaining = committed.tokenRecord.creditsRemaining ?? latestCreditsRemaining
        }
      }

      emit('report', {
        reportId,
        targetUrl: snapshot.targetUrl,
        creditsRemaining: latestCreditsRemaining,
        starterUrl: STARTER_BASE_URL
      })
      emit('done', {
        ok: true,
        reportId,
        model: workingModel,
        usage: cost
      })
    } catch (err) {
      let creditRestored = false
      let creditsRemaining = auth.tokenRecord?.creditsRemaining ?? null
      if (auth.mode === 'paid_token' && auth.tokenKey && reservationId) {
        try {
          const rollback = await rollbackPaidAuditCredit(rawEnv, auth.tokenKey, reservationId)
          creditRestored = Boolean(rollback.restored)
          if (rollback.creditsRemaining !== null && rollback.creditsRemaining !== undefined) {
            creditsRemaining = rollback.creditsRemaining
          }
        } catch {
          // rollback failure should not hide stream error from client
        }
      }
      emit('error', {
        message: `生成报告出现波动：${err?.message || '请稍后重试'}`,
        creditRestored,
        creditsRemaining
      })
    } finally {
      await writeQueue
      await writer.close().catch(() => {})
    }
  })()

  return new Response(readable, {
    status: 200,
    headers: {
      ...headers,
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-store, no-transform',
      'x-accel-buffering': 'no'
    }
  })
}
