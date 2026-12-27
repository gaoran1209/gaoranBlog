/**
 * SSRF 防护与安全公网抓取器（纯 Web Standard APIs，100% 兼容 Cloudflare Pages Functions & Node 22+）
 */

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
  '0.0.0.0'
])

const BLOCKED_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
  '.corp',
  '.lan'
]

function parseIpv4Dotted(raw) {
  const parts = String(raw || '').split('.')
  if (parts.length !== 4) return null
  const octets = []
  for (const part of parts) {
    if (!part || !/^(0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*|0)$/i.test(part)) return null
    const val = part.toLowerCase().startsWith('0x')
      ? parseInt(part, 16)
      : part.startsWith('0') && part.length > 1
        ? parseInt(part, 8)
        : parseInt(part, 10)
    if (!Number.isInteger(val) || val < 0 || val > 255) return null
    octets.push(val)
  }
  return octets
}

function parseIpv4SingleInteger(raw) {
  const s = String(raw || '').trim()
  if (!/^(0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(s)) return null
  const num = s.toLowerCase().startsWith('0x')
    ? parseInt(s, 16)
    : s.startsWith('0') && s.length > 1
      ? parseInt(s, 8)
      : parseInt(s, 10)
  if (!Number.isFinite(num) || num < 0 || num > 0xffffffff) return null
  return [(num >>> 24) & 255, (num >>> 16) & 255, (num >>> 8) & 255, num & 255]
}

export function isBlockedIpv4Octets(o) {
  if (!Array.isArray(o) || o.length !== 4) return true
  const [a, b, c] = o
  if (a === 0) return true // 0.0.0.0/8
  if (a === 10) return true // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 CGNAT
  if (a === 127) return true // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return true // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true // 192.0.2.0/24 TEST-NET
  if (a === 192 && b === 168) return true // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true // 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true // 198.51.100.0/24
  if (a === 203 && b === 0 && c === 113) return true // 203.0.113.0/24
  if (a >= 224) return true // multicast & reserved 224.0.0.0/4+
  return false
}

function expandIpv6ToWords(rawHost) {
  let clean = String(rawHost || '').trim().toLowerCase()
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1)
  }
  const zoneIdx = clean.indexOf('%')
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx)
  if (!clean.includes(':')) return null

  const dblParts = clean.split('::')
  if (dblParts.length > 2) return null

  const parseSide = side => {
    if (!side) return []
    const tokens = side.split(':')
    const words = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null
        const v4 = parseIpv4Dotted(tok)
        if (!v4) return null
        words.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null
        words.push(parseInt(tok, 16))
      }
    }
    return words
  }

  const left = parseSide(dblParts[0])
  if (!left) return null
  if (dblParts.length === 1) {
    return left.length === 8 ? left : null
  }
  const right = parseSide(dblParts[1])
  if (!right) return null
  const missing = 8 - left.length - right.length
  if (missing < 1) return null
  return [...left, ...new Array(missing).fill(0), ...right]
}

function isBlockedIpv6(host) {
  let clean = String(host || '').trim().toLowerCase()
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1)
  }
  const zoneIdx = clean.indexOf('%')
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx)
  if (!clean.includes(':')) return false

  const words = expandIpv6ToWords(clean)
  if (!words) return true // malformed IPv6 literal -> fail closed

  const allZeroPrefix6 =
    words[0] === 0 &&
    words[1] === 0 &&
    words[2] === 0 &&
    words[3] === 0 &&
    words[4] === 0

  // Unspecified :: or loopback ::1
  if (allZeroPrefix6 && words[5] === 0 && words[6] === 0 && (words[7] === 0 || words[7] === 1)) {
    return true
  }
  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96
  if (allZeroPrefix6 && (words[5] === 0xffff || words[5] === 0)) {
    const embeddedV4 = [
      (words[6] >> 8) & 255,
      words[6] & 255,
      (words[7] >> 8) & 255,
      words[7] & 255
    ]
    return isBlockedIpv4Octets(embeddedV4)
  }
  // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
  if (words[0] === 0x0064 && words[1] === 0xff9b) {
    if (words[2] === 1) return true
    if (words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) {
      const embeddedV4 = [
        (words[6] >> 8) & 255,
        words[6] & 255,
        (words[7] >> 8) & 255,
        words[7] & 255
      ]
      return isBlockedIpv4Octets(embeddedV4)
    }
  }
  // 6to4 2002::/16 carrying embedded IPv4 in words[1..2]
  if (words[0] === 0x2002) {
    const embeddedV4 = [
      (words[1] >> 8) & 255,
      words[1] & 255,
      (words[2] >> 8) & 255,
      words[2] & 255
    ]
    if (isBlockedIpv4Octets(embeddedV4)) return true
  }
  // Discard 100::/64, Teredo 2001::/32, Benchmarking 2001:2::/48, Documentation 2001:db8::/32
  if (words[0] === 0x0100 && words[1] === 0 && words[2] === 0 && words[3] === 0) return true
  if (words[0] === 0x2001 && (words[1] === 0x0000 || words[1] === 0x0002 || words[1] === 0x0db8)) {
    return true
  }
  // Unique local fc00::/7, Link-local fe80::/10, Site-local fec0::/10, Multicast ff00::/8
  if ((words[0] & 0xfe00) === 0xfc00) return true
  if ((words[0] & 0xffc0) === 0xfe80) return true
  if ((words[0] & 0xffc0) === 0xfec0) return true
  if ((words[0] & 0xff00) === 0xff00) return true

  return false
}

export function isBlockedIpAddress(rawIp) {
  let clean = String(rawIp || '').trim().toLowerCase()
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1)
  }
  if (!clean) return true
  if (clean.includes(':')) {
    return isBlockedIpv6(clean)
  }
  const v4 = parseIpv4Dotted(clean) || parseIpv4SingleInteger(clean)
  if (!v4) return true
  return isBlockedIpv4Octets(v4)
}

export function validatePublicAuditUrl(rawUrl) {
  let input = String(rawUrl || '').trim()
  if (!input) {
    return { ok: false, status: 400, code: 'EMPTY_URL', error: '请输入要诊断的网址（例如 https://blog.tangly1024.com）' }
  }
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(input)) {
    input = `https://${input}`
  }

  let parsed
  try {
    parsed = new URL(input)
  } catch {
    return { ok: false, status: 400, code: 'INVALID_URL', error: 'URL 格式无效，请检查域名拼写' }
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, status: 400, code: 'SSRF_BLOCKED', error: `不允许的协议 ${parsed.protocol}，仅支持 http/https` }
  }
  if (parsed.username || parsed.password) {
    return { ok: false, status: 403, code: 'SSRF_BLOCKED', error: '安全拦截：URL 中禁止内嵌认证凭据' }
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '')
  if (!host) {
    return { ok: false, status: 400, code: 'INVALID_HOST', error: '缺少有效主机名' }
  }

  if (BLOCKED_HOSTNAMES.has(host) || BLOCKED_HOST_SUFFIXES.some(sfx => host.endsWith(sfx))) {
    return { ok: false, status: 403, code: 'SSRF_BLOCKED', error: `SSRF 安全拦截：禁止访问本地或内网保留地址 (${host})` }
  }

  if (isBlockedIpv6(host)) {
    return { ok: false, status: 403, code: 'SSRF_BLOCKED', error: `SSRF 安全拦截：禁止访问内网或本地 IPv6 地址 (${host})` }
  }

  const v4Dotted = parseIpv4Dotted(host)
  if (v4Dotted) {
    if (isBlockedIpv4Octets(v4Dotted)) {
      return { ok: false, status: 403, code: 'SSRF_BLOCKED', error: `SSRF 安全拦截：禁止探测私有/内网 IPv4 网段 (${v4Dotted.join('.')})` }
    }
  } else {
    const v4Int = parseIpv4SingleInteger(host)
    if (v4Int) {
      if (isBlockedIpv4Octets(v4Int)) {
        return { ok: false, status: 403, code: 'SSRF_BLOCKED', error: `SSRF 安全拦截：禁止探测整数编码的内网地址 (${host})` }
      }
    } else if (!host.includes('.')) {
      return { ok: false, status: 403, code: 'SSRF_BLOCKED', error: `SSRF 安全拦截：禁止无顶级域名的单段主机名 (${host})` }
    }
  }

  return { ok: true, url: parsed.toString(), parsed }
}

function getNodeModules() {
  if (typeof process === 'undefined' || !process.versions?.node) return null
  if (typeof process.getBuiltinModule !== 'function') return null
  const dns = process.getBuiltinModule('node:dns')
  const http = process.getBuiltinModule('node:http')
  const https = process.getBuiltinModule('node:https')
  if (!dns?.promises || !http || !https) return null
  return { dns: dns.promises, http, https }
}

async function resolveAndPinPublicAddress(parsed, nodeMods, customLookup = null) {
  const rawHost = parsed.hostname.toLowerCase().replace(/\.$/, '')
  const strippedHost =
    rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost

  // Literal IPv6 or IPv4 address: validate directly without DNS lookup
  if (strippedHost.includes(':')) {
    if (isBlockedIpAddress(strippedHost)) {
      return {
        ok: false,
        blocked: true,
        status: 403,
        code: 'SSRF_BLOCKED',
        error: `SSRF 安全拦截：禁止访问内网或本地 IPv6 地址 (${strippedHost})`
      }
    }
    return { ok: true, address: strippedHost, family: 6 }
  }
  const literalV4 = parseIpv4Dotted(strippedHost) || parseIpv4SingleInteger(strippedHost)
  if (literalV4) {
    const canonicalV4 = literalV4.join('.')
    if (isBlockedIpv4Octets(literalV4)) {
      return {
        ok: false,
        blocked: true,
        status: 403,
        code: 'SSRF_BLOCKED',
        error: `SSRF 安全拦截：禁止探测私有/内网 IPv4 地址 (${canonicalV4})`
      }
    }
    return { ok: true, address: canonicalV4, family: 4 }
  }

  let resolved
  try {
    const lookupFn = customLookup || nodeMods.dns.lookup
    const entries = await lookupFn(strippedHost, { all: true, verbatim: true })
    resolved = Array.isArray(entries) ? entries : entries ? [entries] : []
  } catch (err) {
    return {
      ok: false,
      blocked: false,
      status: 502,
      code: 'DNS_LOOKUP_FAILED',
      error: `域名解析失败 (${strippedHost})：${err?.message || 'DNS error'}`
    }
  }

  if (resolved.length === 0) {
    return {
      ok: false,
      blocked: false,
      status: 502,
      code: 'DNS_LOOKUP_FAILED',
      error: `域名解析无可用记录 (${strippedHost})`
    }
  }

  for (const entry of resolved) {
    const addr = typeof entry === 'string' ? entry : entry?.address
    if (!addr || isBlockedIpAddress(addr)) {
      return {
        ok: false,
        blocked: true,
        status: 403,
        code: 'SSRF_BLOCKED',
        error: `SSRF 安全拦截：域名 ${strippedHost} 解析到受限或内网地址 (${addr || 'unknown'})`
      }
    }
  }

  const first = resolved[0]
  const pinnedAddr = typeof first === 'string' ? first : first.address
  const pinnedFamily =
    typeof first === 'object' && (first.family === 4 || first.family === 6)
      ? first.family
      : pinnedAddr.includes(':')
        ? 6
        : 4

  return { ok: true, address: pinnedAddr, family: pinnedFamily }
}

function pinnedNodeRequest(parsed, pinned, nodeMods, { headers, timeoutMs, maxBytes }) {
  return new Promise((resolve, reject) => {
    const isHttps = parsed.protocol === 'https:'
    const transport = isHttps ? nodeMods.https : nodeMods.http
    const controller = new AbortController()
    let settled = false
    const finish = (err, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      if (err) reject(err)
      else resolve(value)
    }

    const timer = setTimeout(() => {
      controller.abort()
      const err = new Error(`请求目标站点超时 (${timeoutMs}ms)`)
      err.name = 'AbortError'
      finish(err)
    }, timeoutMs)

    const requestHeaders = {
      'user-agent': 'TanglySEOLabBot/2026 (+https://seo.tangly1024.com)',
      accept: 'text/html,application/xhtml+xml,text/plain,application/xml;q=0.9,*/*;q=0.8',
      'accept-encoding': 'identity',
      host: parsed.host,
      ...headers
    }

    const req = transport.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
        path: `${parsed.pathname || '/'}${parsed.search || ''}`,
        method: 'GET',
        headers: requestHeaders,
        servername: isHttps ? parsed.hostname : undefined,
        signal: controller.signal,
        lookup: (_host, opts, cb) => {
          const callback = typeof opts === 'function' ? opts : cb
          const options = typeof opts === 'function' ? {} : opts || {}
          if (options.all) {
            callback(null, [{ address: pinned.address, family: pinned.family }])
          } else {
            callback(null, pinned.address, pinned.family)
          }
        }
      },
      res => {
        const status = Number(res.statusCode || 0)
        const respHeaders = {}
        for (const [k, v] of Object.entries(res.headers || {})) {
          if (v === undefined) continue
          respHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v)
        }

        if (status >= 300 && status < 400) {
          res.resume()
          finish(null, { status, headers: respHeaders, text: '', bytes: 0, truncated: false })
          return
        }

        const lenHeader = Number(respHeaders['content-length'] || 0)
        if (Number.isFinite(lenHeader) && lenHeader > maxBytes) {
          res.destroy()
          req.destroy()
          const err = new Error(`响应体积超过 ${(maxBytes / 1024 / 1024).toFixed(1)}MB 上限`)
          err.code = 'PAYLOAD_TOO_LARGE'
          finish(err)
          return
        }

        const decoder = new TextDecoder('utf-8', { fatal: false })
        let received = 0
        let text = ''
        let truncated = false

        res.on('data', chunk => {
          if (settled) return
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
          received += buf.byteLength
          if (received > maxBytes) {
            const allow = Math.max(0, buf.byteLength - (received - maxBytes))
            if (allow > 0) {
              text += decoder.decode(buf.subarray(0, allow), { stream: false })
            }
            truncated = true
            res.destroy()
            finish(null, { status, headers: respHeaders, text, bytes: maxBytes, truncated })
            return
          }
          text += decoder.decode(buf, { stream: true })
        })

        res.on('end', () => {
          if (settled) return
          text += decoder.decode()
          finish(null, {
            status,
            headers: respHeaders,
            text,
            bytes: Math.min(received, maxBytes),
            truncated
          })
        })

        res.on('error', err => {
          if (truncated) return
          finish(err)
        })
      }
    )

    req.on('error', err => {
      finish(err)
    })

    req.end()
  })
}

async function readResponseWithLimit(response, maxBytes = 2 * 1024 * 1024) {
  const lenHeader = Number(response.headers.get('content-length') || 0)
  if (Number.isFinite(lenHeader) && lenHeader > maxBytes) {
    try {
      await response.body?.cancel?.()
    } catch {}
    throw new Error(`响应体积超过 ${(maxBytes / 1024 / 1024).toFixed(1)}MB 上限`)
  }
  if (!response.body?.getReader) {
    const text = await response.text()
    if (text.length > maxBytes) {
      return { text: text.slice(0, maxBytes), truncated: true, bytes: maxBytes }
    }
    return { text, truncated: false, bytes: text.length }
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: false })
  let received = 0
  let out = ''
  let truncated = false
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    if (value) {
      received += value.byteLength
      if (received > maxBytes) {
        const allow = Math.max(0, value.byteLength - (received - maxBytes))
        if (allow > 0) {
          out += decoder.decode(value.subarray(0, allow), { stream: false })
        }
        truncated = true
        await reader.cancel().catch(() => {})
        break
      }
      out += decoder.decode(value, { stream: true })
    }
  }
  out += decoder.decode()
  return { text: out, truncated, bytes: Math.min(received, maxBytes) }
}

export async function safeFetchPublicUrl(
  rawUrl,
  { timeoutMs = 8000, maxBytes = 2 * 1024 * 1024, maxRedirects = 4, headers = {}, lookup = null } = {}
) {
  let currentUrl = rawUrl
  const chain = []
  const nodeMods = getNodeModules()

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const check = validatePublicAuditUrl(currentUrl)
    if (!check.ok) {
      return { ok: false, blocked: true, status: check.status, code: check.code, error: check.error, chain }
    }

    if (nodeMods) {
      const pinned = await resolveAndPinPublicAddress(check.parsed, nodeMods, lookup)
      if (!pinned.ok) {
        return {
          ok: false,
          blocked: Boolean(pinned.blocked),
          status: pinned.status,
          code: pinned.code,
          error: pinned.error,
          url: check.url,
          chain
        }
      }

      let nodeRes
      try {
        nodeRes = await pinnedNodeRequest(check.parsed, pinned, nodeMods, {
          headers,
          timeoutMs,
          maxBytes
        })
      } catch (err) {
        if (err?.code === 'PAYLOAD_TOO_LARGE') {
          return {
            ok: false,
            status: 413,
            code: 'PAYLOAD_TOO_LARGE',
            error: err?.message || '响应体过大',
            url: check.url,
            chain
          }
        }
        const isTimeout = err?.name === 'AbortError'
        return {
          ok: false,
          status: isTimeout ? 504 : 502,
          code: isTimeout ? 'FETCH_TIMEOUT' : 'FETCH_ERROR',
          error: isTimeout ? `请求目标站点超时 (${timeoutMs}ms)` : `抓取失败：${err?.message || '网络异常'}`,
          url: check.url,
          chain
        }
      }

      if (nodeRes.status >= 300 && nodeRes.status < 400) {
        const loc = nodeRes.headers.location
        if (!loc) {
          return {
            ok: false,
            status: nodeRes.status,
            code: 'REDIRECT_NO_LOCATION',
            error: `目标返回重定向 ${nodeRes.status} 但缺少 Location 头`,
            url: check.url,
            chain
          }
        }
        const nextUrl = new URL(loc, check.url).toString()
        chain.push({ from: check.url, status: nodeRes.status, to: nextUrl })
        currentUrl = nextUrl
        continue
      }

      return {
        ok: true,
        status: nodeRes.status,
        url: check.url,
        headers: nodeRes.headers,
        text: nodeRes.text,
        bytes: nodeRes.bytes,
        truncated: nodeRes.truncated,
        chain
      }
    }

    // Non-Node Web Standard fallback (e.g. Cloudflare Workers, which enforce private egress blocks natively)
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    let res
    try {
      res = await fetch(check.url, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'user-agent': 'TanglySEOLabBot/2026 (+https://seo.tangly1024.com)',
          accept: 'text/html,application/xhtml+xml,text/plain,application/xml;q=0.9,*/*;q=0.8',
          ...headers
        }
      })
    } catch (err) {
      clearTimeout(timer)
      const isTimeout = err?.name === 'AbortError'
      return {
        ok: false,
        status: isTimeout ? 504 : 502,
        code: isTimeout ? 'FETCH_TIMEOUT' : 'FETCH_ERROR',
        error: isTimeout ? `请求目标站点超时 (${timeoutMs}ms)` : `抓取失败：${err?.message || '网络异常'}`,
        url: check.url,
        chain
      }
    }

    if (res.status >= 300 && res.status < 400) {
      clearTimeout(timer)
      const loc = res.headers.get('location')
      if (!loc) {
        return {
          ok: false,
          status: res.status,
          code: 'REDIRECT_NO_LOCATION',
          error: `目标返回重定向 ${res.status} 但缺少 Location 头`,
          url: check.url,
          chain
        }
      }
      const nextUrl = new URL(loc, check.url).toString()
      chain.push({ from: check.url, status: res.status, to: nextUrl })
      currentUrl = nextUrl
      continue
    }

    try {
      const body = await readResponseWithLimit(res, maxBytes)
      clearTimeout(timer)
      const respHeaders = {}
      res.headers.forEach((v, k) => {
        respHeaders[k.toLowerCase()] = v
      })
      return {
        ok: true,
        status: res.status,
        url: check.url,
        headers: respHeaders,
        text: body.text,
        bytes: body.bytes,
        truncated: body.truncated,
        chain
      }
    } catch (err) {
      clearTimeout(timer)
      return {
        ok: false,
        status: 413,
        code: 'PAYLOAD_TOO_LARGE',
        error: err?.message || '响应体过大',
        url: check.url,
        chain
      }
    }
  }

  return {
    ok: false,
    status: 508,
    code: 'TOO_MANY_REDIRECTS',
    error: `重定向次数超过上限 (${maxRedirects} 跳)`,
    chain
  }
}
