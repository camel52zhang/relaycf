// Cloudflare Worker：通用网页中转代理（供 Chrome 扩展「CF Relay」与直接访问使用）
//
// 参考设计：D:\tools\WorkBuddy\lele_download\docs\relay-worker.js
//
// 功能：
//   1. 网页浏览中转：https://relay.你的域名.com/https/example.com/path?query
//      - 使用 Cloudflare 内置 HTMLRewriter 流式改写 HTML 属性与内联样式
//      - 改写 CSS 中的 url(...) / @import
//      - 注入轻量运行时脚本 /__relay_shim.js，拦截 fetch / XHR / WebSocket / history / sendBeacon / EventSource
//      - 改写 HTTP 3xx Location 跳转，保持浏览会话停留在中转域内
//      - 按目标域名隔离 Cookie（__rch.<host>__ / __rcd.<domain>__），避免跨站串号与泄漏
//      - 支持 WebSocket 升级转发（/__ws/wss/<host><path> 与直接 Upgrade）
//   2. 兼容直连下载/API 中转（同 relay-worker.js）：
//      - GET/HEAD https://relay.你的域名.com/?url=https://... （透传 Range / Content-Disposition / 302）
//   3. 安全机制：
//      - 强烈建议设置 Secret「RELAY_TOKEN」：支持 X-Relay-Token 请求头、HttpOnly Cookie、/__relay_auth 登录页
//      - 可选环境变量「ALLOWED_HOSTS」：逗号分隔域名后缀白名单（留空则允许所有公网 HTTPS/HTTP 目标）
//      - 内置 SSRF 防护：拦截内网 / 回环 / 链路本地 / 非法协议 / Worker 自身回环 / 非标端口
//      - 永远不向目标网站转发 __relay_auth Cookie 或 X-Relay-Token 请求头
//
// 部署方式（二选一）：
//   方式 A（Dashboard）：Cloudflare Dashboard → Workers & Pages → Create Worker → 粘贴本文件 → Deploy
//   方式 B（Wrangler）：在本目录执行 `npx wrangler deploy`
//
// 绑定自定义域（强烈建议！*.workers.dev 在国内常被干扰或阻断）：
//   Worker → Settings → Domains & Routes → Add → Custom Domain → relay.你的域名.com
// 设置访问令牌（强烈建议）：
//   Worker → Settings → Variables and Secrets → Add Secret → 名称 RELAY_TOKEN
//
// 限制说明：
//   - Workers 免费版：100,000 请求/天、10ms CPU/请求（复杂网页一次加载可能消耗数十次请求）
//   - 这是 HTTP/HTTPS/WebSocket 反向代理，不是系统级 VPN/SOCKS5
//   - 启用 Cloudflare Turnstile / 强风控 / 严格 OAuth 校验的站点可能会拦截来自 Worker 的请求

const VERSION = 'v26.12.24';
const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);
const AUTH_COOKIE_NAME = '__relay_auth';
const HOST_COOKIE_PREFIX = '__rch.';
const DOMAIN_COOKIE_PREFIX = '__rcd.';
const COOKIE_SEP = '__';

const STRIP_RESPONSE_HEADERS = new Set([
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'strict-transport-security',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'report-to',
  'reporting-endpoints',
  'nel',
  'alt-svc',
  'set-cookie',
]);

const STRIP_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'cookie',
  'x-relay-token',
  'x-relay-cookie',
  'x-relay-referer',
  'content-length',
]);

const RAW_PASSTHROUGH_HEADERS = [
  'content-type',
  'content-encoding',
  'content-length',
  'content-range',
  'content-disposition',
  'accept-ranges',
  'etag',
  'last-modified',
];

const CORS_HEADERS_BASE = {
  'Access-Control-Allow-Methods': 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Range, If-Range, Content-Type, Authorization, X-Relay-Token, X-Relay-Cookie, X-Relay-Referer, X-Requested-With, Accept',
  'Access-Control-Expose-Headers': 'Content-Disposition, Content-Range, Content-Length, Accept-Ranges, Content-Type, Location',
};

// -------------------- 通用工具 --------------------

function buildCorsHeaders(request) {
  const origin = request.headers.get('origin');
  const workerOrigin = new URL(request.url).origin;
  const h = new Headers(CORS_HEADERS_BASE);
  if (origin && (origin === workerOrigin || origin.startsWith('chrome-extension://'))) {
    h.set('Access-Control-Allow-Origin', origin);
    h.set('Access-Control-Allow-Credentials', 'true');
    h.set('Vary', 'Origin');
  } else {
    h.set('Access-Control-Allow-Origin', '*');
  }
  return h;
}

function jsonResponse(request, status, payload) {
  const headers = buildCorsHeaders(request);
  headers.set('content-type', 'application/json; charset=utf-8');
  headers.set('cache-control', 'no-store');
  return new Response(JSON.stringify(payload), { status, headers });
}

function htmlResponse(status, html, extraHeaders = {}) {
  const headers = new Headers({
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  return new Response(html, { status, headers });
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeJsonForScript(value) {
  return JSON.stringify(value).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

// 常量时间比较，避免令牌侧信道比对
function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const ab = enc.encode(String(a || ''));
  const bb = enc.encode(String(b || ''));
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ab[i] || 0) ^ (bb[i] || 0);
  }
  return diff === 0;
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function makeAuthCookieValue(token) {
  return sha256Hex('cf-relay-auth-v1:' + token);
}

// -------------------- Cookie 解析与域名隔离 --------------------

function parseCookieHeader(headerVal) {
  const out = [];
  if (!headerVal) return out;
  for (const part of headerVal.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (name) out.push({ name, value });
  }
  return out;
}

function getCookieValue(headerVal, name) {
  for (const item of parseCookieHeader(headerVal)) {
    if (item.name === name) return item.value;
  }
  return '';
}

function buildUpstreamCookieHeader(browserCookieHeader, targetHostname) {
  const target = targetHostname.toLowerCase();
  const pairs = [];
  for (const { name, value } of parseCookieHeader(browserCookieHeader)) {
    if (name === AUTH_COOKIE_NAME) continue;
    if (name.startsWith(HOST_COOKIE_PREFIX)) {
      const rest = name.slice(HOST_COOKIE_PREFIX.length);
      const sep = rest.indexOf(COOKIE_SEP);
      if (sep <= 0) continue;
      const host = rest.slice(0, sep).toLowerCase();
      const origName = rest.slice(sep + COOKIE_SEP.length);
      if (origName && host === target) {
        pairs.push(`${origName}=${value}`);
      }
    } else if (name.startsWith(DOMAIN_COOKIE_PREFIX)) {
      const rest = name.slice(DOMAIN_COOKIE_PREFIX.length);
      const sep = rest.indexOf(COOKIE_SEP);
      if (sep <= 0) continue;
      const domain = rest.slice(0, sep).toLowerCase();
      const origName = rest.slice(sep + COOKIE_SEP.length);
      if (origName && (target === domain || target.endsWith('.' + domain))) {
        pairs.push(`${origName}=${value}`);
      }
    }
  }
  return pairs.join('; ');
}

function rewriteSetCookie(rawCookie, targetHostname, isWorkerHttps) {
  if (!rawCookie) return null;
  const parts = rawCookie.split(';');
  const first = parts.shift();
  if (!first) return null;
  const eq = first.indexOf('=');
  if (eq <= 0) return null;
  const origName = first.slice(0, eq).trim();
  const origVal = first.slice(eq + 1).trim();
  if (!origName) return null;

  const target = targetHostname.toLowerCase();
  let scopeDomain = null;
  const attrs = [];

  for (const rawAttr of parts) {
    const attr = rawAttr.trim();
    if (!attr) continue;
    const idx = attr.indexOf('=');
    const key = (idx === -1 ? attr : attr.slice(0, idx)).trim().toLowerCase();
    const val = idx === -1 ? '' : attr.slice(idx + 1).trim();

    if (key === 'domain') {
      const clean = val.replace(/^\.+/, '').toLowerCase();
      // 仅当目标主机属于该域名时才接受 Domain 属性，防止跨站伪造 Cookie
      if (clean && (target === clean || target.endsWith('.' + clean))) {
        scopeDomain = clean;
      }
      continue;
    }
    if (key === 'path') {
      // 统一改为 Path=/，配合前缀名进行域名隔离
      continue;
    }
    if (key === 'secure') {
      if (isWorkerHttps) attrs.push('Secure');
      continue;
    }
    if (key === 'samesite') {
      const v = val.toLowerCase();
      if (v === 'none' && !isWorkerHttps) {
        attrs.push('SameSite=Lax');
      } else if (val) {
        attrs.push(`SameSite=${val}`);
      }
      continue;
    }
    attrs.push(attr);
  }

  const scopedName = scopeDomain
    ? `${DOMAIN_COOKIE_PREFIX}${scopeDomain}${COOKIE_SEP}${origName}`
    : `${HOST_COOKIE_PREFIX}${target}${COOKIE_SEP}${origName}`;

  if (isWorkerHttps && !attrs.some((a) => a.toLowerCase() === 'secure')) {
    attrs.push('Secure');
  }
  attrs.unshift('Path=/');
  return `${scopedName}=${origVal}; ${attrs.join('; ')}`;
}

// -------------------- 鉴权 --------------------

async function checkAuth(request, env, reqUrl) {
  const secret = env && env.RELAY_TOKEN ? String(env.RELAY_TOKEN).trim() : '';
  if (!secret) {
    return { ok: true, authEnabled: false, viaHeader: false, viaQuery: false, shouldSetCookie: false, expectedCookie: '' };
  }
  const expectedCookie = await makeAuthCookieValue(secret);

  const headerToken = request.headers.get('x-relay-token') || '';
  if (headerToken && timingSafeEqualStr(headerToken, secret)) {
    return { ok: true, authEnabled: true, viaHeader: true, viaQuery: false, shouldSetCookie: true, expectedCookie };
  }

  const cookieVal = getCookieValue(request.headers.get('cookie'), AUTH_COOKIE_NAME);
  if (cookieVal && timingSafeEqualStr(cookieVal, expectedCookie)) {
    return { ok: true, authEnabled: true, viaHeader: false, viaQuery: false, shouldSetCookie: false, expectedCookie };
  }

  const queryToken = reqUrl.searchParams.get('token') || '';
  if (queryToken && timingSafeEqualStr(queryToken, secret)) {
    return { ok: true, authEnabled: true, viaHeader: false, viaQuery: true, shouldSetCookie: true, expectedCookie };
  }

  return { ok: false, authEnabled: true, viaHeader: false, viaQuery: false, shouldSetCookie: false, expectedCookie };
}

function makeAuthSetCookie(expectedCookie, isHttps, maxAge = 2592000) {
  const parts = [
    `${AUTH_COOKIE_NAME}=${expectedCookie}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

// -------------------- SSRF 与域名白名单 --------------------

function parseAllowedHosts(env) {
  const raw = env && env.ALLOWED_HOSTS ? String(env.ALLOWED_HOSTS) : '';
  return raw
    .split(',')
    .map((s) => s.trim().toLowerCase().replace(/^\.+/, ''))
    .filter(Boolean);
}

// 将 IPv6 字面量展开为 8 组 16 位整数；非法返回 null
function expandIpv6Groups(raw) {
  let h = String(raw || '').toLowerCase();
  // 兼容未规范化、尾部为点分 IPv4 的写法（如 ::ffff:127.0.0.1）
  const v4Tail = /^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (v4Tail) {
    const o = [2, 3, 4, 5].map((i) => Number(v4Tail[i]));
    if (o.some((n) => n > 255)) return null;
    h = `${v4Tail[1]}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  if (!h.includes(':') || !/^[0-9a-f:]+$/.test(h)) return null;
  const halves = h.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  if (halves.length === 1 ? fill !== 0 : fill < 1) return null;
  const groups = [...head, ...new Array(fill).fill('0'), ...tail];
  const nums = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return nums;
}

function ipv4FromGroups(hi, lo) {
  return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
}

function isPrivateOrBlockedHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.local') ||
    h.endsWith('.internal') ||
    h.endsWith('.home.arpa')
  ) {
    return true;
  }
  // IPv4 检查
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
  }
  // IPv6 检查：展开为 8 组后统一判断保留段与内嵌 IPv4（映射 / 兼容 / NAT64 / 6to4）
  if (h.includes(':')) {
    const g = expandIpv6Groups(h);
    if (!g) return false;
    const zeroPrefix = (n) => g.slice(0, n).every((x) => x === 0);
    // 未指定地址（::）与回环（::1）
    if (zeroPrefix(8) || (zeroPrefix(7) && g[7] === 1)) return true;
    // 唯一本地 fc00::/7、链路本地 fe80::/10、站点本地 fec0::/10、组播 ff00::/8
    if ((g[0] & 0xfe00) === 0xfc00) return true;
    if ((g[0] & 0xffc0) === 0xfe80) return true;
    if ((g[0] & 0xffc0) === 0xfec0) return true;
    if ((g[0] & 0xff00) === 0xff00) return true;
    // IPv4 映射 ::ffff:0:0/96 与 IPv4 兼容 ::/96（如 ::7f00:1、::ffff:7f00:1）
    if (zeroPrefix(5) && (g[5] === 0xffff || g[5] === 0)) {
      if (isPrivateOrBlockedHost(ipv4FromGroups(g[6], g[7]))) return true;
    }
    // NAT64 64:ff9b::/96
    if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) {
      if (isPrivateOrBlockedHost(ipv4FromGroups(g[6], g[7]))) return true;
    }
    // 6to4 2002::/16：第二、三组为内嵌 IPv4（如 2002:7f00:1::、2002::）
    if (g[0] === 0x2002 && isPrivateOrBlockedHost(ipv4FromGroups(g[1], g[2]))) return true;
  }
  return false;
}

function validateTargetUrl(target, workerHostname, env) {
  if (!target) return { ok: false, error: '无效的目标地址' };
  if (target.protocol !== 'https:' && target.protocol !== 'http:') {
    return { ok: false, error: '仅支持 http / https 目标协议' };
  }
  if (target.username || target.password) {
    return { ok: false, error: '不允许携带 URL 用户名/密码' };
  }
  const host = target.hostname.toLowerCase();
  if (host === workerHostname.toLowerCase()) {
    return { ok: false, error: '禁止中转 Worker 自身域名（防止死循环）' };
  }
  if (isPrivateOrBlockedHost(host)) {
    return { ok: false, error: '禁止访问内网 / 本地 / 保留地址' };
  }
  if (target.port && target.port !== '80' && target.port !== '443') {
    return { ok: false, error: '仅允许 80 / 443 端口' };
  }
  const allowed = parseAllowedHosts(env);
  if (allowed.length > 0) {
    const matched = allowed.some((s) => host === s || host.endsWith('.' + s));
    if (!matched) {
      return { ok: false, error: `域名 ${host} 不在 ALLOWED_HOSTS 白名单中` };
    }
  }
  return { ok: true };
}

// -------------------- 路径编解码与 URL 改写 --------------------

function parseProxyPath(pathname, search) {
  // WebSocket 专用前缀：/__ws/wss/<host>/<path> 或 /__ws/ws/<host>/<path>
  let m = /^\/__ws\/(wss|ws)\/([^/]+)(\/.*)?$/.exec(pathname);
  if (m) {
    const proto = m[1] === 'wss' ? 'https:' : 'http:';
    const host = m[2];
    const rest = m[3] || '/';
    try {
      return { isWsPrefix: true, url: new URL(`${proto}//${host}${rest}${search}`) };
    } catch (_) {
      return null;
    }
  }

  // 普通浏览前缀：/https/<host>/<path> 或 /http/<host>/<path>
  m = /^\/(https|http)\/([^/]+)(\/.*)?$/.exec(pathname);
  if (m) {
    const proto = m[1] + ':';
    const host = m[2];
    const rest = m[3] || '/';
    try {
      return { isWsPrefix: false, url: new URL(`${proto}//${host}${rest}${search}`) };
    } catch (_) {
      return null;
    }
  }

  return null;
}

function toProxyPath(rawUrl, baseUrl, workerOrigin) {
  if (!rawUrl) return rawUrl;
  const trimmed = rawUrl.trim();
  if (!trimmed) return rawUrl;
  // 跳过无需代理的伪协议或锚点
  if (
    trimmed.startsWith('#') ||
    /^(javascript|data|blob|mailto|tel|about|chrome|chrome-extension|file):/i.test(trimmed)
  ) {
    return rawUrl;
  }
  // 已经是中转路径则不重复改写
  if (
    /^\/(https|http)\//.test(trimmed) ||
    /^\/__(relay|ws)_?/.test(trimmed) ||
    (workerOrigin && trimmed.startsWith(workerOrigin + '/'))
  ) {
    return rawUrl;
  }

  let resolved;
  try {
    resolved = new URL(trimmed, baseUrl);
  } catch (_) {
    return rawUrl;
  }

  if (resolved.protocol !== 'https:' && resolved.protocol !== 'http:') {
    return rawUrl;
  }
  if (workerOrigin && resolved.origin === workerOrigin) {
    return rawUrl;
  }
  const scheme = resolved.protocol === 'https:' ? 'https' : 'http';
  return `/${scheme}/${resolved.host}${resolved.pathname}${resolved.search}${resolved.hash}`;
}

function rewriteSrcset(srcset, baseUrl, workerOrigin) {
  if (!srcset) return srcset;
  // 逐项拆分，保留带逗号的 CDN URL（如 w_400,h_300）
  const entries = [];
  let i = 0;
  const len = srcset.length;
  while (i < len) {
    while (i < len && /[\s,]/.test(srcset[i])) i++;
    if (i >= len) break;
    const urlStart = i;
    while (i < len && !/\s/.test(srcset[i])) i++;
    let rawUrl = srcset.slice(urlStart, i);
    // 如果 URL 末尾紧跟逗号且没有描述符，去掉分隔逗号
    let trailingComma = false;
    if (rawUrl.endsWith(',')) {
      rawUrl = rawUrl.slice(0, -1);
      trailingComma = true;
    }
    let desc = '';
    if (!trailingComma) {
      const descStart = i;
      while (i < len && srcset[i] !== ',') i++;
      desc = srcset.slice(descStart, i).trim();
    }
    const rewritten = toProxyPath(rawUrl, baseUrl, workerOrigin);
    entries.push(desc ? `${rewritten} ${desc}` : rewritten);
    if (i < len && srcset[i] === ',') i++;
  }
  return entries.join(', ');
}

function rewriteCssUrls(cssText, baseUrl, workerOrigin) {
  if (!cssText) return cssText;
  let out = cssText.replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (full, quote, url) => {
    const rewritten = toProxyPath(url, baseUrl, workerOrigin);
    if (rewritten === url) return full;
    return `url(${quote || '"'}${rewritten}${quote || '"'})`;
  });
  out = out.replace(/@import\s+(['"])([^'"]+)\1/gi, (full, quote, url) => {
    const rewritten = toProxyPath(url, baseUrl, workerOrigin);
    if (rewritten === url) return full;
    return `@import ${quote}${rewritten}${quote}`;
  });
  return out;
}

// -------------------- 客户端运行时脚本 /__relay_shim.js --------------------

const RELAY_SHIM_JS = `(() => {
  if (window.__RELAY_SHIM_INSTALLED__) return;
  window.__RELAY_SHIM_INSTALLED__ = true;

  const cfg = window.__RELAY_CFG__ || {};
  const workerOrigin = location.origin;
  let targetOrigin = cfg.origin || '';

  function inferTargetFromLocation() {
    const m = /^\\/(https|http)\\/([^/]+)/.exec(location.pathname);
    if (m) return m[1] + '://' + m[2];
    return targetOrigin;
  }

  function currentTargetUrl() {
    const m = /^\\/(https|http)\\/([^/]+)(\\/.*)?$/.exec(location.pathname);
    if (m) {
      return m[1] + '://' + m[2] + (m[3] || '/') + location.search + location.hash;
    }
    return targetOrigin || location.href;
  }

  function toProxyUrl(input, forceAbsolute) {
    if (input == null) return input;
    const raw = String(input);
    const trimmed = raw.trim();
    if (!trimmed) return input;
    if (
      trimmed.startsWith('#') ||
      /^(javascript|data|blob|mailto|tel|about|chrome|chrome-extension|file):/i.test(trimmed)
    ) {
      return input;
    }
    if (
      /^\\/(https|http)\\//.test(trimmed) ||
      /^\\/__(relay|ws)_?/.test(trimmed) ||
      trimmed.startsWith(workerOrigin + '/https/') ||
      trimmed.startsWith(workerOrigin + '/http/') ||
      trimmed.startsWith(workerOrigin + '/__relay') ||
      trimmed.startsWith(workerOrigin + '/__ws/')
    ) {
      return input;
    }

    targetOrigin = inferTargetFromLocation() || targetOrigin;
    if (!targetOrigin) return input;

    let resolved;
    try {
      resolved = new URL(trimmed, currentTargetUrl());
    } catch (_) {
      return input;
    }

    if (resolved.origin === workerOrigin) {
      // 误把根相对路径解析到 workerOrigin 的情况
      if (!/^\\/(https|http)\\//.test(resolved.pathname) && !resolved.pathname.startsWith('/__')) {
        const base = new URL(targetOrigin);
        const path = '/' + base.protocol.slice(0, -1) + '/' + base.host + resolved.pathname + resolved.search + resolved.hash;
        return forceAbsolute ? workerOrigin + path : path;
      }
      return input;
    }

    if (resolved.protocol !== 'https:' && resolved.protocol !== 'http:') {
      return input;
    }
    const scheme = resolved.protocol === 'https:' ? 'https' : 'http';
    const path = '/' + scheme + '/' + resolved.host + resolved.pathname + resolved.search + resolved.hash;
    return forceAbsolute ? workerOrigin + path : path;
  }

  function toProxyWsUrl(input) {
    if (input == null) return input;
    let resolved;
    try {
      const base = currentTargetUrl();
      resolved = new URL(String(input), base);
    } catch (_) {
      return input;
    }
    if (resolved.origin === workerOrigin && resolved.pathname.startsWith('/__ws/')) {
      return String(input);
    }
    if (resolved.protocol !== 'ws:' && resolved.protocol !== 'wss:') {
      return input;
    }
    const wsScheme = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const targetScheme = resolved.protocol === 'wss:' ? 'wss' : 'ws';
    return wsScheme + '//' + location.host + '/__ws/' + targetScheme + '/' + resolved.host + resolved.pathname + resolved.search;
  }

  // 1. fetch
  if (typeof window.fetch === 'function') {
    const origFetch = window.fetch.bind(window);
    window.fetch = function(input, init) {
      try {
        if (typeof input === 'string' || input instanceof URL) {
          input = toProxyUrl(String(input), true);
        } else if (input && typeof Request !== 'undefined' && input instanceof Request) {
          const nextUrl = toProxyUrl(input.url, true);
          if (nextUrl !== input.url) {
            input = new Request(nextUrl, input);
          }
        }
      } catch (_) {}
      return origFetch(input, init);
    };
  }

  // 2. XMLHttpRequest
  if (typeof XMLHttpRequest !== 'undefined') {
    const origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url, ...rest) {
      try {
        url = toProxyUrl(url, true);
      } catch (_) {}
      return origOpen.call(this, method, url, ...rest);
    };
  }

  // 3. WebSocket
  if (typeof window.WebSocket === 'function') {
    const OrigWS = window.WebSocket;
    function PatchedWebSocket(url, protocols) {
      const nextUrl = toProxyWsUrl(url);
      return protocols !== undefined ? new OrigWS(nextUrl, protocols) : new OrigWS(nextUrl);
    }
    PatchedWebSocket.prototype = OrigWS.prototype;
    PatchedWebSocket.CONNECTING = OrigWS.CONNECTING;
    PatchedWebSocket.OPEN = OrigWS.OPEN;
    PatchedWebSocket.CLOSING = OrigWS.CLOSING;
    PatchedWebSocket.CLOSED = OrigWS.CLOSED;
    window.WebSocket = PatchedWebSocket;
  }

  // 4. EventSource
  if (typeof window.EventSource === 'function') {
    const OrigES = window.EventSource;
    function PatchedEventSource(url, config) {
      return new OrigES(toProxyUrl(url, true), config);
    }
    PatchedEventSource.prototype = OrigES.prototype;
    window.EventSource = PatchedEventSource;
  }

  // 5. sendBeacon
  if (navigator && typeof navigator.sendBeacon === 'function') {
    const origBeacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function(url, data) {
      try {
        url = toProxyUrl(url, true);
      } catch (_) {}
      return origBeacon(url, data);
    };
  }

  // 6. history.pushState / replaceState（保证 SPA 路由保留 /https/<host> 前缀）
  function wrapHistory(method) {
    const orig = history[method];
    if (typeof orig !== 'function') return;
    history[method] = function(state, title, url) {
      if (url != null && String(url) !== '') {
        try {
          url = toProxyUrl(String(url), false);
        } catch (_) {}
      }
      return orig.call(this, state, title, url);
    };
  }
  wrapHistory('pushState');
  wrapHistory('replaceState');

  // 7. window.open
  if (typeof window.open === 'function') {
    const origOpen = window.open.bind(window);
    window.open = function(url, target, features) {
      try {
        if (url) url = toProxyUrl(String(url), false);
      } catch (_) {}
      return origOpen(url, target, features);
    };
  }

  // 8. 动态 DOM 属性改写
  const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'poster', 'data']);
  const origSetAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(name, value) {
    try {
      const lower = String(name || '').toLowerCase();
      if (URL_ATTRS.has(lower) && typeof value === 'string') {
        const tag = (this.tagName || '').toLowerCase();
        // 避免破坏 SVG 内部引用
        if (!(tag === 'use' && value.startsWith('#'))) {
          value = toProxyUrl(value, false);
        }
      }
    } catch (_) {}
    return origSetAttr.call(this, name, value);
  };

  // 9. 点击 <a> 时兜底处理被 JS 动态改写未走 setAttribute 的链接
  document.addEventListener('click', (ev) => {
    const a = ev.target && ev.target.closest ? ev.target.closest('a[href]') : null;
    if (!a) return;
    const raw = a.getAttribute('href');
    if (!raw) return;
    const next = toProxyUrl(raw, false);
    if (next !== raw) {
      origSetAttr.call(a, 'href', next);
    }
  }, true);

  // 10. 表单提交兜底
  document.addEventListener('submit', (ev) => {
    const form = ev.target;
    if (!form || !form.getAttribute) return;
    const action = form.getAttribute('action');
    if (action) {
      const next = toProxyUrl(action, false);
      if (next !== action) origSetAttr.call(form, 'action', next);
    }
  }, true);

  window.__RELAY_TO_PROXY_URL__ = toProxyUrl;
})();`;

// -------------------- 首页 / 登录页 UI --------------------

function renderAuthPage(nextPath, errorMsg) {
  const errHtml = errorMsg ? `<div class="err">${escapeHtml(errorMsg)}</div>` : '';
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CF Relay 访问验证</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;padding:20px}
  .card{width:100%;max-width:420px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:28px;box-shadow:0 20px 50px rgba(0,0,0,.4)}
  h1{margin:0 0 8px;font-size:20px}
  p{margin:0 0 20px;color:#94a3b8;font-size:13px;line-height:1.6}
  input[type=password]{width:100%;padding:11px 13px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#f8fafc;font-size:14px;outline:none}
  input[type=password]:focus{border-color:#38bdf8}
  button{margin-top:14px;width:100%;padding:11px;border:0;border-radius:8px;background:#0284c7;color:#fff;font-size:14px;font-weight:600;cursor:pointer}
  button:hover{background:#0369a1}
  .err{margin-bottom:14px;padding:9px 12px;border-radius:8px;background:#7f1d1d;color:#fecaca;font-size:13px}
</style>
</head>
<body>
  <div class="card">
    <h1>CF Relay 访问验证</h1>
    <p>此 Worker 已启用 <code>RELAY_TOKEN</code> 保护。请输入访问令牌继续；若你使用 Chrome 扩展，请在扩展设置中填写相同令牌。</p>
    ${errHtml}
    <form method="POST" action="/__relay_auth">
      <input type="hidden" name="next" value="${escapeHtml(nextPath || '/')}">
      <input type="password" name="token" placeholder="输入 RELAY_TOKEN" autofocus required>
      <button type="submit">验证并进入</button>
    </form>
  </div>
</body>
</html>`;
}

function renderHomePage(workerOrigin, authEnabled, allowedHosts) {
  const securityBadge = authEnabled
    ? '<span class="badge ok">已启用 RELAY_TOKEN 保护</span>'
    : '<span class="badge warn">未设置 RELAY_TOKEN（建议配置 Secret）</span>';
  const whitelistInfo = allowedHosts.length > 0
    ? `域名白名单：${escapeHtml(allowedHosts.join(', '))}`
    : '域名白名单：未限制（允许所有公网 HTTP/HTTPS 目标）';
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CF Relay 自建中转</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;padding:20px}
  .card{width:100%;max-width:560px;background:#1e293b;border:1px solid #334155;border-radius:16px;padding:32px;box-shadow:0 24px 60px rgba(0,0,0,.4)}
  h1{margin:0 0 6px;font-size:22px;display:flex;align-items:center;gap:10px}
  .sub{margin:0 0 18px;color:#94a3b8;font-size:13px}
  .badges{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:20px}
  .badge{font-size:12px;padding:4px 10px;border-radius:999px;font-weight:500}
  .badge.ok{background:#064e3b;color:#6ee7b7}
  .badge.warn{background:#78350f;color:#fde68a}
  .badge.info{background:#1e3a5f;color:#93c5fd}
  form{display:flex;gap:10px}
  input[type=text]{flex:1;padding:11px 14px;border-radius:9px;border:1px solid #475569;background:#0f172a;color:#f8fafc;font-size:14px;outline:none}
  input[type=text]:focus{border-color:#38bdf8}
  button{padding:11px 20px;border:0;border-radius:9px;background:#0284c7;color:#fff;font-size:14px;font-weight:600;cursor:pointer;white-space:nowrap}
  button:hover{background:#0369a1}
  .meta{margin-top:20px;padding-top:16px;border-top:1px solid #334155;font-size:12px;color:#94a3b8;line-height:1.8}
  code{background:#0f172a;padding:2px 6px;border-radius:4px;color:#7dd3fc}
</style>
</head>
<body>
  <div class="card">
    <h1>CF Relay 中转节点</h1>
    <p class="sub">版本 ${VERSION} · 当前节点：<code>${escapeHtml(workerOrigin)}</code></p>
    <div class="badges">
      <span class="badge info">网页中转 / WebSocket / Range 直连</span>
      ${securityBadge}
    </div>
    <form onsubmit="return go()">
      <input id="u" type="text" placeholder="输入目标网址，例如 https://github.com" autofocus>
      <button type="submit">打开</button>
    </form>
    <div class="meta">
      <div>${whitelistInfo}</div>
      <div>Chrome 扩展地址填写：<code>${escapeHtml(workerOrigin)}</code></div>
      <div>兼容直连模式：<code>${escapeHtml(workerOrigin)}/?url=https://...</code></div>
      <div>注意：本节点为 HTTP/HTTPS/WS 反向代理，部分开启强风控 / Turnstile 的站点可能无法正常登录。</div>
    </div>
  </div>
<script>
function go() {
  var v = document.getElementById('u').value.trim();
  if (!v) return false;
  if (!/^https?:\\/\\//i.test(v)) v = 'https://' + v;
  try {
    var u = new URL(v);
    location.href = '/' + u.protocol.slice(0, -1) + '/' + u.host + u.pathname + u.search + u.hash;
  } catch (_) {
    alert('网址格式不正确');
  }
  return false;
}
</script>
</body>
</html>`;
}

// -------------------- HTMLRewriter 处理器 --------------------

function createUrlAttrRewriter(attrName, getBaseUrl, workerOrigin, stripIntegrity) {
  return {
    element(el) {
      const val = el.getAttribute(attrName);
      if (!val) return;
      const rewritten = toProxyPath(val, getBaseUrl(), workerOrigin);
      if (rewritten !== val) {
        el.setAttribute(attrName, rewritten);
        if (stripIntegrity) el.removeAttribute('integrity');
      }
    },
  };
}

function rewriteHtmlResponse(upstream, targetUrl, workerOrigin, responseHeaders) {
  let effectiveBase = targetUrl.toString();
  const cfgJson = safeJsonForScript({ origin: targetUrl.origin });
  const shimSnippet = `<script>window.__RELAY_CFG__=${cfgJson};</script><script src="/__relay_shim.js?v=${VERSION.replace(/^v/, '')}"></script>`;

  let shimInjected = false;
  let styleBuf = '';
  const injectShim = (el) => {
    if (!shimInjected) {
      el.prepend(shimSnippet, { html: true });
      shimInjected = true;
    }
  };
  const rewriter = new HTMLRewriter()
    .on('head', {
      element(el) {
        injectShim(el);
      },
    })
    .on('body', {
      element(el) {
        // 兜底：无显式 <head> 的文档仍能注入 shim
        injectShim(el);
      },
    })
    .on('base[href]', {
      element(el) {
        const href = el.getAttribute('href');
        if (!href) return;
        try {
          effectiveBase = new URL(href, targetUrl.toString()).toString();
        } catch (_) {}
        const rewritten = toProxyPath(href, targetUrl.toString(), workerOrigin);
        if (rewritten !== href) {
          el.setAttribute('href', rewritten);
        }
      },
    })
    .on('meta', {
      element(el) {
        const equiv = (el.getAttribute('http-equiv') || '').toLowerCase();
        if (equiv === 'content-security-policy' || equiv === 'content-security-policy-report-only') {
          el.remove();
          return;
        }
        if (equiv === 'refresh') {
          const content = el.getAttribute('content');
          if (content) {
            const next = content.replace(/url\s*=\s*(['"]?)([^'";\s]+)\1/i, (m, q, u) => {
              return `url=${q}${toProxyPath(u, effectiveBase, workerOrigin)}${q}`;
            });
            el.setAttribute('content', next);
          }
        }
      },
    })
    .on('a[href]', createUrlAttrRewriter('href', () => effectiveBase, workerOrigin, false))
    .on('area[href]', createUrlAttrRewriter('href', () => effectiveBase, workerOrigin, false))
    .on('link[href]', createUrlAttrRewriter('href', () => effectiveBase, workerOrigin, true))
    .on('img[src]', createUrlAttrRewriter('src', () => effectiveBase, workerOrigin, false))
    .on('img[srcset]', {
      element(el) {
        const v = el.getAttribute('srcset');
        if (v) el.setAttribute('srcset', rewriteSrcset(v, effectiveBase, workerOrigin));
      },
    })
    .on('source[src]', createUrlAttrRewriter('src', () => effectiveBase, workerOrigin, false))
    .on('source[srcset]', {
      element(el) {
        const v = el.getAttribute('srcset');
        if (v) el.setAttribute('srcset', rewriteSrcset(v, effectiveBase, workerOrigin));
      },
    })
    .on('video[src]', createUrlAttrRewriter('src', () => effectiveBase, workerOrigin, false))
    .on('video[poster]', createUrlAttrRewriter('poster', () => effectiveBase, workerOrigin, false))
    .on('audio[src]', createUrlAttrRewriter('src', () => effectiveBase, workerOrigin, false))
    .on('track[src]', createUrlAttrRewriter('src', () => effectiveBase, workerOrigin, false))
    .on('script[src]', createUrlAttrRewriter('src', () => effectiveBase, workerOrigin, true))
    .on('iframe[src]', createUrlAttrRewriter('src', () => effectiveBase, workerOrigin, false))
    .on('embed[src]', createUrlAttrRewriter('src', () => effectiveBase, workerOrigin, false))
    .on('object[data]', createUrlAttrRewriter('data', () => effectiveBase, workerOrigin, false))
    .on('form[action]', createUrlAttrRewriter('action', () => effectiveBase, workerOrigin, false))
    .on('button[formaction]', createUrlAttrRewriter('formaction', () => effectiveBase, workerOrigin, false))
    .on('input[formaction]', createUrlAttrRewriter('formaction', () => effectiveBase, workerOrigin, false))
    .on('[style]', {
      element(el) {
        const style = el.getAttribute('style');
        if (style && /url\s*\(/i.test(style)) {
          el.setAttribute('style', rewriteCssUrls(style, effectiveBase, workerOrigin));
        }
      },
    })
    .on('style', {
      element() {
        styleBuf = '';
      },
      text(chunk) {
        // 缓冲整个 <style> 文本，避免 url(...) / @import 跨 chunk 边界漏改
        styleBuf += chunk.text;
        if (chunk.lastInTextNode) {
          const rewritten = rewriteCssUrls(styleBuf, effectiveBase, workerOrigin);
          styleBuf = '';
          chunk.replace(rewritten);
        } else {
          chunk.remove();
        }
      },
    });

  responseHeaders.delete('content-length');
  responseHeaders.delete('content-encoding');
  const transformed = rewriter.transform(upstream);
  return new Response(transformed.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}

// -------------------- 兼容 relay-worker.js 的 ?url= 直连模式 --------------------

async function handleRawRelay(request, env, reqUrl, rawTarget) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return jsonResponse(request, 405, { error: 'raw mode only supports GET / HEAD' });
  }
  let target;
  try {
    target = new URL(rawTarget);
  } catch (_) {
    return jsonResponse(request, 400, { error: 'bad url parameter' });
  }
  const check = validateTargetUrl(target, reqUrl.hostname, env);
  if (!check.ok) {
    return jsonResponse(request, 403, { error: check.error });
  }

  const upstreamHeaders = new Headers();
  const ua = request.headers.get('user-agent');
  upstreamHeaders.set('User-Agent', ua || 'CF-Relay/1.0');
  upstreamHeaders.set('Accept-Encoding', 'identity');

  const customCookie = request.headers.get('x-relay-cookie');
  if (customCookie) upstreamHeaders.set('Cookie', customCookie);
  const customRef = request.headers.get('x-relay-referer');
  if (customRef) upstreamHeaders.set('Referer', customRef);
  const range = request.headers.get('range');
  if (range) upstreamHeaders.set('Range', range);
  const ifRange = request.headers.get('if-range');
  if (ifRange) upstreamHeaders.set('If-Range', ifRange);

  let current = target.toString();
  let upstream = null;
  let lastError = '';

  for (let hop = 0; hop < 6; hop++) {
    try {
      upstream = await fetch(current, {
        method: request.method,
        headers: upstreamHeaders,
        redirect: 'manual',
      });
    } catch (e) {
      lastError = String((e && e.message) || e);
      upstream = null;
      break;
    }
    if (!REDIRECT_STATUS.has(upstream.status)) break;
    const loc = upstream.headers.get('location');
    try {
      if (upstream.body) await upstream.body.cancel();
    } catch (_) {}
    if (!loc) break;
    let next;
    try {
      next = new URL(loc, current);
    } catch (_) {
      return jsonResponse(request, 502, { error: 'bad upstream redirect location' });
    }
    const nextCheck = validateTargetUrl(next, reqUrl.hostname, env);
    if (!nextCheck.ok) {
      return jsonResponse(request, 403, { error: 'redirect blocked: ' + nextCheck.error });
    }
    current = next.toString();
  }

  if (!upstream) {
    return jsonResponse(request, 502, { error: 'upstream fetch failed: ' + lastError });
  }

  const out = buildCorsHeaders(request);
  for (const name of RAW_PASSTHROUGH_HEADERS) {
    const v = upstream.headers.get(name);
    if (v !== null) out.set(name, v);
  }
  out.set('Cache-Control', 'no-store');

  return new Response(request.method === 'HEAD' ? null : upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: out,
  });
}

// -------------------- WebSocket 转发 --------------------

function safeCloseWs(ws, code, reason) {
  try {
    const validCode = typeof code === 'number' && code >= 1000 && code < 5000 && code !== 1004 && code !== 1005 && code !== 1006
      ? code
      : 1000;
    ws.close(validCode, typeof reason === 'string' ? reason.slice(0, 120) : '');
  } catch (_) {}
}

async function handleWebSocketRelay(request, targetUrl) {
  const upstreamHeaders = new Headers();
  upstreamHeaders.set('Upgrade', 'websocket');
  const proto = request.headers.get('sec-websocket-protocol');
  if (proto) upstreamHeaders.set('Sec-WebSocket-Protocol', proto);
  const ua = request.headers.get('user-agent');
  if (ua) upstreamHeaders.set('User-Agent', ua);
  upstreamHeaders.set('Origin', targetUrl.origin);

  const upstreamCookie = buildUpstreamCookieHeader(request.headers.get('cookie'), targetUrl.hostname);
  if (upstreamCookie) upstreamHeaders.set('Cookie', upstreamCookie);

  let upstreamResp;
  try {
    upstreamResp = await fetch(targetUrl.toString(), {
      method: 'GET',
      headers: upstreamHeaders,
    });
  } catch (e) {
    return new Response('WebSocket upstream failed: ' + String((e && e.message) || e), { status: 502 });
  }

  const upstreamWs = upstreamResp.webSocket;
  if (!upstreamWs) {
    return new Response('Upstream did not accept WebSocket upgrade', { status: upstreamResp.status || 502 });
  }

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();
  upstreamWs.accept();

  server.addEventListener('message', (ev) => {
    try {
      upstreamWs.send(ev.data);
    } catch (_) {
      safeCloseWs(server, 1011, 'upstream send failed');
    }
  });
  upstreamWs.addEventListener('message', (ev) => {
    try {
      server.send(ev.data);
    } catch (_) {
      safeCloseWs(upstreamWs, 1011, 'client send failed');
    }
  });
  server.addEventListener('close', (ev) => safeCloseWs(upstreamWs, ev.code, ev.reason));
  upstreamWs.addEventListener('close', (ev) => safeCloseWs(server, ev.code, ev.reason));
  server.addEventListener('error', () => safeCloseWs(upstreamWs, 1011, 'client error'));
  upstreamWs.addEventListener('error', () => safeCloseWs(server, 1011, 'upstream error'));

  const resHeaders = new Headers();
  const acceptedProto = upstreamResp.headers.get('sec-websocket-protocol');
  if (acceptedProto) resHeaders.set('Sec-WebSocket-Protocol', acceptedProto);

  return new Response(null, { status: 101, webSocket: client, headers: resHeaders });
}

// -------------------- 主入口 --------------------

export default {
  async fetch(request, env) {
    const reqUrl = new URL(request.url);
    const workerOrigin = reqUrl.origin;
    const isWorkerHttps = reqUrl.protocol === 'https:';
    const pathname = reqUrl.pathname;

    // 1. CORS 预检
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: buildCorsHeaders(request) });
    }

    // 2. 运行时 shim 脚本（公开静态脚本，无需鉴权即可加载）
    if (pathname === '/__relay_shim.js') {
      return new Response(RELAY_SHIM_JS, {
        status: 200,
        headers: {
          'content-type': 'application/javascript; charset=utf-8',
          'cache-control': 'public, max-age=3600',
        },
      });
    }

    // 3. 登录页 / 验证提交
    if (pathname === '/__relay_auth') {
      const secret = env && env.RELAY_TOKEN ? String(env.RELAY_TOKEN).trim() : '';
      if (!secret) {
        return Response.redirect(workerOrigin + '/', 302);
      }
      if (request.method === 'POST') {
        const form = await request.formData();
        const token = String(form.get('token') || '').trim();
        let next = String(form.get('next') || '/').trim();
        if (!next.startsWith('/') || next.startsWith('//')) next = '/';
        if (!timingSafeEqualStr(token, secret)) {
          return htmlResponse(401, renderAuthPage(next, '令牌不正确，请重试。'));
        }
        const cookieVal = await makeAuthCookieValue(secret);
        return new Response(null, {
          status: 302,
          headers: {
            Location: next,
            'Set-Cookie': makeAuthSetCookie(cookieVal, isWorkerHttps),
            'Cache-Control': 'no-store',
          },
        });
      }
      const next = reqUrl.searchParams.get('next') || '/';
      return htmlResponse(200, renderAuthPage(next.startsWith('/') && !next.startsWith('//') ? next : '/', ''));
    }

    // 4. 鉴权检查
    const auth = await checkAuth(request, env, reqUrl);

    // 5. 健康检查（扩展用来校验连通性与令牌）
    if (pathname === '/__relay_health') {
      if (!auth.ok) {
        return jsonResponse(request, 403, { ok: false, error: '令牌无效或缺失', authEnabled: true, version: VERSION });
      }
      return jsonResponse(request, 200, {
        ok: true,
        version: VERSION,
        authEnabled: auth.authEnabled,
        allowedHosts: parseAllowedHosts(env),
        edge: (request.cf && request.cf.colo) || 'unknown',
      });
    }

    if (!auth.ok) {
      const accept = request.headers.get('accept') || '';
      if (reqUrl.searchParams.has('url') || pathname.startsWith('/__') || !accept.includes('text/html')) {
        return jsonResponse(request, 403, { error: 'forbidden: bad or missing RELAY_TOKEN' });
      }
      const next = pathname + reqUrl.search;
      return htmlResponse(401, renderAuthPage(next, ''));
    }

    // 6. 快捷跳转：/__relay_go?url=https://... -> 302 /https/...
    if (pathname === '/__relay_go') {
      const raw = reqUrl.searchParams.get('url') || '';
      let target;
      try {
        target = new URL(raw);
      } catch (_) {
        return jsonResponse(request, 400, { error: 'bad url parameter' });
      }
      const check = validateTargetUrl(target, reqUrl.hostname, env);
      if (!check.ok) {
        return jsonResponse(request, 403, { error: check.error });
      }
      const scheme = target.protocol === 'https:' ? 'https' : 'http';
      const headers = new Headers({
        Location: `/${scheme}/${target.host}${target.pathname}${target.search}${target.hash}`,
        'Cache-Control': 'no-store',
      });
      if (auth.shouldSetCookie) {
        headers.append('Set-Cookie', makeAuthSetCookie(auth.expectedCookie, isWorkerHttps));
      }
      return new Response(null, { status: 302, headers });
    }

    // 7. 首页 & 兼容 ?url= 直连模式
    if (pathname === '/') {
      const rawTarget = reqUrl.searchParams.get('url');
      if (rawTarget) {
        return handleRawRelay(request, env, reqUrl, rawTarget);
      }
      const extraHeaders = auth.shouldSetCookie
        ? { 'Set-Cookie': makeAuthSetCookie(auth.expectedCookie, isWorkerHttps) }
        : {};
      return htmlResponse(200, renderHomePage(workerOrigin, auth.authEnabled, parseAllowedHosts(env)), extraHeaders);
    }

    // 8. 网页中转与 WebSocket 转发
    // 若本次鉴权来自 ?token=，先剥离 token 避免泄漏给目标站与浏览器历史
    let effectiveSearch = reqUrl.search;
    if (auth.viaQuery && reqUrl.searchParams.has('token')) {
      const cleanParams = new URLSearchParams(reqUrl.searchParams);
      cleanParams.delete('token');
      const qs = cleanParams.toString();
      effectiveSearch = qs ? `?${qs}` : '';
      const isWsUpgrade = (request.headers.get('upgrade') || '').toLowerCase() === 'websocket';
      if (!isWsUpgrade && (request.method === 'GET' || request.method === 'HEAD')) {
        return new Response(null, {
          status: 302,
          headers: {
            Location: `${pathname}${effectiveSearch}`,
            'Set-Cookie': makeAuthSetCookie(auth.expectedCookie, isWorkerHttps),
            'Cache-Control': 'no-store',
          },
        });
      }
    }

    const parsed = parseProxyPath(pathname, effectiveSearch);
    if (!parsed) {
      // 某些硬编码根路径请求尝试从 Referer 推断所属目标站点并 307 重定向
      const ref = request.headers.get('referer');
      if (ref) {
        try {
          const refUrl = new URL(ref);
          if (refUrl.origin === workerOrigin) {
            const refParsed = parseProxyPath(refUrl.pathname, '');
            if (refParsed && refParsed.url) {
              const targetOrigin = refParsed.url.origin;
              const scheme = refParsed.url.protocol === 'https:' ? 'https' : 'http';
              const fixedPath = `/${scheme}/${refParsed.url.host}${pathname}${effectiveSearch}`;
              if (request.method === 'GET' || request.method === 'HEAD') {
                return new Response(null, {
                  status: 307,
                  headers: { Location: fixedPath, 'Cache-Control': 'no-store' },
                });
              }
              // POST/PUT 等尝试直接按推断 origin 转发
              const inferred = new URL(pathname + effectiveSearch, targetOrigin);
              const inferredCheck = validateTargetUrl(inferred, reqUrl.hostname, env);
              if (!inferredCheck.ok) {
                return jsonResponse(request, 403, { error: inferredCheck.error });
              }
              return proxyHttpRequest(request, env, reqUrl, inferred, auth, isWorkerHttps);
            }
          }
        } catch (_) {}
      }
      return jsonResponse(request, 404, { error: 'unknown relay path', hint: 'Use /https/<host>/<path> or /?url=https://...' });
    }

    const check = validateTargetUrl(parsed.url, reqUrl.hostname, env);
    if (!check.ok) {
      return jsonResponse(request, 403, { error: check.error });
    }

    // WebSocket 升级转发
    const upgradeHeader = (request.headers.get('upgrade') || '').toLowerCase();
    if (parsed.isWsPrefix || upgradeHeader === 'websocket') {
      return handleWebSocketRelay(request, parsed.url);
    }

    return proxyHttpRequest(request, env, reqUrl, parsed.url, auth, isWorkerHttps);
  },
};

async function proxyHttpRequest(request, env, reqUrl, targetUrl, auth, isWorkerHttps) {
  const workerOrigin = reqUrl.origin;

  // 组装上游请求头
  const upstreamHeaders = new Headers();
  for (const [k, v] of request.headers.entries()) {
    const lower = k.toLowerCase();
    if (STRIP_REQUEST_HEADERS.has(lower)) continue;
    if (lower.startsWith('cf-') || lower.startsWith('x-forwarded-') || lower.startsWith('x-real-')) continue;
    upstreamHeaders.set(k, v);
  }

  // 强制 identity，避免压缩正文与改写/长度不一致
  upstreamHeaders.set('Accept-Encoding', 'identity');

  // 还原 Origin 为目标真实 Origin，避免 CSRF 校验失败
  if (request.headers.has('origin')) {
    upstreamHeaders.set('Origin', targetUrl.origin);
  }

  // 还原 Referer 为真实目标 URL
  const ref = request.headers.get('referer');
  if (ref) {
    try {
      const refUrl = new URL(ref);
      if (refUrl.origin === workerOrigin) {
        const refParsed = parseProxyPath(refUrl.pathname, refUrl.search);
        if (refParsed && refParsed.url) {
          upstreamHeaders.set('Referer', refParsed.url.toString());
        } else {
          upstreamHeaders.delete('referer');
        }
      }
    } catch (_) {
      upstreamHeaders.delete('referer');
    }
  }

  // 仅转发匹配目标域名的隔离 Cookie
  const upstreamCookie = buildUpstreamCookieHeader(request.headers.get('cookie'), targetUrl.hostname);
  if (upstreamCookie) {
    upstreamHeaders.set('Cookie', upstreamCookie);
  }

  const fetchInit = {
    method: request.method,
    headers: upstreamHeaders,
    redirect: 'manual',
  };
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    fetchInit.body = request.body;
  }

  let upstream;
  try {
    upstream = await fetch(targetUrl.toString(), fetchInit);
  } catch (e) {
    return jsonResponse(request, 502, { error: 'upstream fetch failed: ' + String((e && e.message) || e) });
  }

  // 构造响应头
  const resHeaders = new Headers();
  for (const [k, v] of upstream.headers.entries()) {
    const lower = k.toLowerCase();
    if (STRIP_RESPONSE_HEADERS.has(lower)) continue;
    resHeaders.set(k, v);
  }

  // 隔离改写上游 Set-Cookie（必须使用 getSetCookie，避免 Expires 逗号被合并破坏）
  let setCookies = [];
  if (typeof upstream.headers.getSetCookie === 'function') {
    setCookies = upstream.headers.getSetCookie();
  } else {
    const single = upstream.headers.get('set-cookie');
    if (single) setCookies = [single];
  }
  for (const rawCookie of setCookies) {
    const rewritten = rewriteSetCookie(rawCookie, targetUrl.hostname, isWorkerHttps);
    if (rewritten) resHeaders.append('Set-Cookie', rewritten);
  }

  // 首次通过 X-Relay-Token 或 ?token= 访问时补写 HttpOnly Cookie
  if (auth.shouldSetCookie) {
    resHeaders.append('Set-Cookie', makeAuthSetCookie(auth.expectedCookie, isWorkerHttps));
  }

  // 改写 3xx 跳转地址，防止浏览器跳回直连域名
  if (REDIRECT_STATUS.has(upstream.status)) {
    const loc = upstream.headers.get('location');
    if (loc) {
      try {
        const nextUrl = new URL(loc, targetUrl.toString());
        if (nextUrl.protocol === 'https:' || nextUrl.protocol === 'http:') {
          resHeaders.set('Location', toProxyPath(nextUrl.toString(), targetUrl.toString(), workerOrigin));
        }
      } catch (_) {}
    }
    try {
      if (upstream.body) await upstream.body.cancel();
    } catch (_) {}
    return new Response(null, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: resHeaders,
    });
  }

  // CORS 头部（仅允许同源 Worker 访问带凭据，避免任意第三方 Origin 反射）
  const reqOrigin = request.headers.get('origin');
  if (reqOrigin && reqOrigin === workerOrigin) {
    resHeaders.set('Access-Control-Allow-Origin', reqOrigin);
    resHeaders.set('Access-Control-Allow-Credentials', 'true');
    resHeaders.set('Vary', 'Origin');
  }

  if (request.method === 'HEAD') {
    return new Response(null, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: resHeaders,
    });
  }

  const contentType = (upstream.headers.get('content-type') || '').toLowerCase();

  // HTML 流式改写
  if (contentType.includes('text/html') || contentType.includes('application/xhtml+xml')) {
    return rewriteHtmlResponse(upstream, targetUrl, workerOrigin, resHeaders);
  }

  // CSS 改写（url(...) / @import）
  if (contentType.includes('text/css')) {
    const text = await upstream.text();
    const rewritten = rewriteCssUrls(text, targetUrl.toString(), workerOrigin);
    resHeaders.delete('content-length');
    resHeaders.delete('content-encoding');
    return new Response(rewritten, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: resHeaders,
    });
  }

  // 其他资源（JS / JSON / 图片 / 音视频 / 文件流）原样流式透传
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: resHeaders,
  });
}
