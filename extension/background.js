// CF Relay Chrome Extension (MV3) Background Service Worker

const DEFAULT_CONFIG = {
  workerUrl: '',
  token: '',
  mode: 'prefer_vpn', // 'prefer_vpn' | 'always' | 'manual'
  enabled: true,      // 兼容旧配置：mode !== 'manual'
  probeUrl: 'https://www.gstatic.com/generate_204',
  probeIntervalMinutes: 1,
  fallbackOnError: true,
  domains: [],
};

const VALID_MODES = new Set(['prefer_vpn', 'always', 'manual']);
const DEFAULT_PROBE_URL = 'https://www.gstatic.com/generate_204';
const PROBE_ALARM_NAME = 'cf-relay-vpn-probe';
const VPN_STATE_KEY = '_vpnState';
const PROBE_TIMEOUT_MS = 2500;
const FALLBACK_COOLDOWN_MS = 15000;

const RULE_ID_AUTH = 1;
const RULE_ID_ALLOW_SELF = 2;
const RULE_ID_REDIRECT_BASE = 100;

const ALL_RESOURCE_TYPES = [
  'main_frame',
  'sub_frame',
  'stylesheet',
  'script',
  'image',
  'font',
  'object',
  'xmlhttprequest',
  'ping',
  'media',
  'websocket',
  'other',
];

const FALLBACK_NET_ERRORS = new Set([
  'net::ERR_CONNECTION_TIMED_OUT',
  'net::ERR_TIMED_OUT',
  'net::ERR_CONNECTION_RESET',
  'net::ERR_CONNECTION_CLOSED',
  'net::ERR_CONNECTION_REFUSED',
  'net::ERR_NAME_NOT_RESOLVED',
  'net::ERR_ADDRESS_UNREACHABLE',
  'net::ERR_EMPTY_RESPONSE',
  'net::ERR_SSL_PROTOCOL_ERROR',
  'net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH',
]);

let inFlightProbe = null;
let inFlightProbeUrl = '';
const recentFallbacks = new Map();
// 保存配置的串行队列：避免并发保存互相覆盖，或规则写入与存储落盘乱序
let saveChain = Promise.resolve();

function getMaxRedirectRules() {
  const maxRegex =
    (chrome.declarativeNetRequest && Number(chrome.declarativeNetRequest.MAX_NUMBER_OF_REGEX_RULES)) || 1000;
  return Math.max(0, maxRegex - 10);
}

function normalizeWorkerUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const withProto = /^https?:\/\//i.test(s) ? s : 'https://' + s;
  try {
    const u = new URL(withProto);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
    return u.origin;
  } catch (_) {
    return '';
  }
}

function normalizeProbeUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) return DEFAULT_PROBE_URL;
  try {
    const u = new URL(s);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return DEFAULT_PROBE_URL;
    return u.toString();
  } catch (_) {
    return DEFAULT_PROBE_URL;
  }
}

function normalizeInterval(val) {
  const num = Number(val);
  if (!Number.isFinite(num) || num <= 0) return 1;
  return Math.min(30, Math.max(0.5, num));
}

function normalizeMode(rawMode, legacyEnabled) {
  if (VALID_MODES.has(rawMode)) return rawMode;
  return legacyEnabled === false ? 'manual' : 'prefer_vpn';
}

function normalizeDomain(raw) {
  let s = String(raw || '').trim().toLowerCase();
  if (!s) return '';
  if (s.includes('://')) {
    try {
      s = new URL(s).hostname.toLowerCase();
    } catch (_) {
      return '';
    }
  }
  s = s.replace(/^\*\./, '').replace(/^\.+/, '').replace(/\/.*$/, '').replace(/:\d+$/, '');
  if (!s || !/^[a-z0-9.-]+\.[a-z0-9-]+$/.test(s)) return '';
  return s;
}

function normalizeDomains(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const d = normalizeDomain(item);
    if (d && !seen.has(d)) {
      seen.add(d);
      out.push(d);
    }
  }
  return out;
}

function matchesDomainList(hostname, domains) {
  const h = String(hostname || '').toLowerCase();
  return domains.some((d) => h === d || h.endsWith('.' + d));
}

function escapeRe2(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function getConfig() {
  const stored = await chrome.storage.local.get({
    workerUrl: DEFAULT_CONFIG.workerUrl,
    token: DEFAULT_CONFIG.token,
    mode: undefined,
    enabled: DEFAULT_CONFIG.enabled,
    probeUrl: DEFAULT_CONFIG.probeUrl,
    probeIntervalMinutes: DEFAULT_CONFIG.probeIntervalMinutes,
    fallbackOnError: DEFAULT_CONFIG.fallbackOnError,
    domains: DEFAULT_CONFIG.domains,
  });
  const mode = normalizeMode(stored.mode, stored.enabled);
  return {
    workerUrl: normalizeWorkerUrl(stored.workerUrl),
    token: String(stored.token || '').trim(),
    mode,
    enabled: mode !== 'manual',
    probeUrl: normalizeProbeUrl(stored.probeUrl),
    probeIntervalMinutes: normalizeInterval(stored.probeIntervalMinutes),
    fallbackOnError: stored.fallbackOnError !== false,
    domains: normalizeDomains(stored.domains),
  };
}

async function getVpnState() {
  const stored = await chrome.storage.local.get({
    [VPN_STATE_KEY]: { status: 'unknown', latency: null, checkedAt: 0, error: '' },
  });
  return stored[VPN_STATE_KEY];
}

async function saveVpnState(state) {
  await chrome.storage.local.set({ [VPN_STATE_KEY]: state });
  return state;
}

function shouldRedirectBeActive(config, vpnState) {
  if (!config.workerUrl) return false;
  if (config.mode === 'manual') return false;
  if (config.mode === 'always') return true;
  // prefer_vpn 模式：只有探活明确离线时才启用 CF 自动重定向
  return vpnState && vpnState.status === 'offline';
}

async function syncAlarm(config) {
  await chrome.alarms.clear(PROBE_ALARM_NAME);
  if (config.workerUrl && config.mode === 'prefer_vpn') {
    await chrome.alarms.create(PROBE_ALARM_NAME, {
      periodInMinutes: config.probeIntervalMinutes,
    });
  }
}

// partial 可以是对象，也可以是基于最新 current 计算补丁的函数（用于并发安全的增删域名）
async function saveConfig(partialOrUpdater) {
  const run = async () => {
    const current = await getConfig();
    const partial =
      (typeof partialOrUpdater === 'function' ? partialOrUpdater(current) : partialOrUpdater) || {};
    let nextMode = current.mode;
    if (partial.mode !== undefined && VALID_MODES.has(partial.mode)) {
      nextMode = partial.mode;
    } else if (partial.enabled !== undefined) {
      nextMode = partial.enabled ? (current.mode === 'always' ? 'always' : 'prefer_vpn') : 'manual';
    }

    const next = {
      workerUrl: partial.workerUrl !== undefined ? normalizeWorkerUrl(partial.workerUrl) : current.workerUrl,
      token: partial.token !== undefined ? String(partial.token || '').trim() : current.token,
      mode: nextMode,
      enabled: nextMode !== 'manual',
      probeUrl: partial.probeUrl !== undefined ? normalizeProbeUrl(partial.probeUrl) : current.probeUrl,
      probeIntervalMinutes:
        partial.probeIntervalMinutes !== undefined
          ? normalizeInterval(partial.probeIntervalMinutes)
          : current.probeIntervalMinutes,
      fallbackOnError: partial.fallbackOnError !== undefined ? Boolean(partial.fallbackOnError) : current.fallbackOnError,
      domains: partial.domains !== undefined ? normalizeDomains(partial.domains) : current.domains,
    };

    const vpnState = await getVpnState();
    // 先写规则（使用 next 对象，不依赖存储），成功后再落盘存储，避免配置与生效规则分叉
    let syncRes;
    try {
      syncRes = await syncDnrRules(next, vpnState);
    } catch (e) {
      syncRes = {
        appliedRedirectRules: 0,
        coreFailed: true,
        warning: `规则同步失败（请检查 Worker 地址与令牌格式），配置未保存：${String((e && e.message) || e)}`,
      };
    }
    if (syncRes && syncRes.coreFailed) {
      return { config: current, warning: syncRes.warning || '规则同步失败，配置未保存。' };
    }

    try {
      await chrome.storage.local.set(next);
    } catch (e) {
      // 落盘失败：尽量把规则恢复为旧配置，保持存储与规则一致
      try {
        await syncDnrRules(current, vpnState);
      } catch (_) {}
      return { config: current, warning: `保存配置失败，已恢复原有规则：${String((e && e.message) || e)}` };
    }

    await syncAlarm(next);
    await updateBadge(next, vpnState);
    if (next.mode === 'prefer_vpn' && next.workerUrl && (current.mode !== 'prefer_vpn' || current.probeUrl !== next.probeUrl)) {
      // 切换回 VPN 优先或变更探活地址时，异步立刻探活一次
      probeVpn(next.probeUrl).catch(() => {});
    }
    return { config: next, warning: (syncRes && syncRes.warning) || '' };
  };

  const task = saveChain.then(run, run);
  saveChain = task.then(() => {}, () => {});
  return task;
}

function toRelayUrl(rawUrl, workerOrigin) {
  if (!workerOrigin) return null;
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    if (u.origin === workerOrigin) return rawUrl;
    const scheme = u.protocol === 'https:' ? 'https' : 'http';
    return `${workerOrigin}/${scheme}/${u.host}${u.pathname}${u.search}${u.hash}`;
  } catch (_) {
    return null;
  }
}

function extractDirectUrl(rawUrl, workerOrigin) {
  if (!workerOrigin) return null;
  try {
    const u = new URL(rawUrl);
    if (u.origin !== workerOrigin) return null;
    const m = /^\/(https|http)\/([^/]+)(\/.*)?$/.exec(u.pathname);
    if (!m) return null;
    return `${m[1]}://${m[2]}${m[3] || '/'}${u.search}${u.hash}`;
  } catch (_) {
    return null;
  }
}

async function syncDnrRules(cfg, state) {
  const config = cfg || (await getConfig());
  const vpnState = state || (await getVpnState());
  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const existingIds = existing.map((r) => r.id);
  const coreRules = [];
  const redirectRules = [];
  let warning = '';

  if (config.workerUrl) {
    let workerHost = '';
    try {
      workerHost = new URL(config.workerUrl).hostname.toLowerCase();
    } catch (_) {}

    if (workerHost) {
      // 1. 若配置了访问令牌，仅对 Worker 域名自动注入 X-Relay-Token 请求头
      if (config.token) {
        coreRules.push({
          id: RULE_ID_AUTH,
          priority: 1000,
          action: {
            type: 'modifyHeaders',
            requestHeaders: [
              {
                header: 'X-Relay-Token',
                operation: 'set',
                value: config.token,
              },
            ],
          },
          condition: {
            requestDomains: [workerHost],
            resourceTypes: ALL_RESOURCE_TYPES,
          },
        });
      }

      // 2. 放行 Worker 自身域名，杜绝重定向死循环
      coreRules.push({
        id: RULE_ID_ALLOW_SELF,
        priority: 900,
        action: { type: 'allow' },
        condition: {
          requestDomains: [workerHost],
          resourceTypes: ['main_frame'],
        },
      });

      // 3. 根据当前模式与 VPN 探活状态决定是否启用自动重定向规则（遵守 Chrome MAX_NUMBER_OF_REGEX_RULES 上限）
      if (shouldRedirectBeActive(config, vpnState)) {
        const maxRedirectRules = getMaxRedirectRules();
        if (config.domains.length > maxRedirectRules) {
          warning = `域名数量（${config.domains.length}）超过 Chrome 动态正则规则上限，已仅生效前 ${maxRedirectRules} 条。`;
        }
        const limit = Math.min(config.domains.length, maxRedirectRules);
        for (let i = 0; i < limit; i++) {
          const domain = config.domains[i];
          if (domain === workerHost) continue;
          redirectRules.push({
            id: RULE_ID_REDIRECT_BASE + i,
            priority: 500,
            action: {
              type: 'redirect',
              redirect: {
                regexSubstitution: `${config.workerUrl}/\\1/\\2\\3`,
              },
            },
            condition: {
              regexFilter: `^(https?)://((?:[a-zA-Z0-9-]+\\.)*${escapeRe2(domain)})([/?#].*)?$`,
              isUrlFilterCaseSensitive: false,
              excludedRequestDomains: [workerHost],
              resourceTypes: ['main_frame'],
            },
          });
        }
      }
    }
  }

  // 先独立写入核心规则（令牌注入与防回环），避免重定向规则异常导致令牌丢失
  try {
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: existingIds,
      addRules: coreRules,
    });
  } catch (e) {
    warning = `规则同步失败（请检查 Worker 地址与令牌格式），配置未保存：${String((e && e.message) || e)}`;
    return { appliedRedirectRules: 0, warning, coreFailed: true };
  }

  if (redirectRules.length > 0) {
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: [],
        addRules: redirectRules,
      });
    } catch (e) {
      warning = `部分重定向规则未能生效（令牌与防回环仍保留）：${String((e && e.message) || e)}`;
    }
  }

  return { appliedRedirectRules: redirectRules.length, warning, coreFailed: false };
}

async function updateBadge(cfg, state) {
  const config = cfg || (await getConfig());
  const vpnState = state || (await getVpnState());

  if (!config.workerUrl) {
    await chrome.action.setBadgeText({ text: '!' });
    await chrome.action.setBadgeBackgroundColor({ color: '#f59e0b' });
    return;
  }
  if (config.mode === 'manual') {
    await chrome.action.setBadgeText({ text: 'OFF' });
    await chrome.action.setBadgeBackgroundColor({ color: '#64748b' });
    return;
  }
  if (config.mode === 'prefer_vpn') {
    if (vpnState.status === 'online') {
      await chrome.action.setBadgeText({ text: 'VPN' });
      await chrome.action.setBadgeBackgroundColor({ color: '#2563eb' });
      return;
    }
    if (vpnState.status === 'unknown') {
      await chrome.action.setBadgeText({ text: '...' });
      await chrome.action.setBadgeBackgroundColor({ color: '#64748b' });
      return;
    }
  }
  const count = config.domains.length;
  await chrome.action.setBadgeText({ text: count > 0 ? String(count) : 'CF' });
  await chrome.action.setBadgeBackgroundColor({ color: '#059669' });
}

async function probeVpn(overrideUrl) {
  const config = await getConfig();
  const target = overrideUrl ? normalizeProbeUrl(overrideUrl) : config.probeUrl;
  if (inFlightProbe && inFlightProbeUrl === target) return inFlightProbe;

  const currentProbe = (async () => {
    const start = Date.now();
    let nextState;

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
      const resp = await fetch(target, {
        method: 'GET',
        cache: 'no-store',
        redirect: 'manual',
        signal: controller.signal,
      });
      clearTimeout(timer);
      const latency = Date.now() - start;
      const reachable = (resp.status >= 200 && resp.status < 400) || resp.type === 'opaqueredirect';
      nextState = reachable
        ? { status: 'online', latency, checkedAt: Date.now(), error: '' }
        : { status: 'offline', latency, checkedAt: Date.now(), error: `HTTP ${resp.status}` };
    } catch (e) {
      nextState = {
        status: 'offline',
        latency: Date.now() - start,
        checkedAt: Date.now(),
        error: e && e.name === 'AbortError' ? '探活超时' : '无法直连探活地址',
      };
    }

    await saveVpnState(nextState);
    // 探活期间配置可能已被保存修改，重新读取最新配置后再同步规则，避免旧配置覆盖新规则
    const latestConfig = await getConfig();
    await syncDnrRules(latestConfig, nextState);
    await updateBadge(latestConfig, nextState);
    return nextState;
  })();

  inFlightProbe = currentProbe;
  inFlightProbeUrl = target;
  try {
    return await currentProbe;
  } finally {
    if (inFlightProbe === currentProbe) {
      inFlightProbe = null;
      inFlightProbeUrl = '';
    }
  }
}

async function checkHealth(workerUrlInput, tokenInput) {
  const workerUrl = normalizeWorkerUrl(workerUrlInput);
  if (!workerUrl) {
    return { ok: false, error: '请输入有效的 Worker 地址（例如 https://relay.example.com）' };
  }
  const token = String(tokenInput || '').trim();
  const headers = {};
  if (token) headers['X-Relay-Token'] = token;

  const start = Date.now();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    const resp = await fetch(`${workerUrl}/__relay_health`, {
      method: 'GET',
      headers,
      cache: 'no-store',
      signal: controller.signal,
    });
    clearTimeout(timer);
    const latency = Date.now() - start;
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.ok) {
      return {
        ok: false,
        status: resp.status,
        latency,
        error: data.error || `HTTP ${resp.status}`,
      };
    }
    return {
      ok: true,
      status: resp.status,
      latency,
      version: data.version || '',
      authEnabled: Boolean(data.authEnabled),
      allowedHosts: Array.isArray(data.allowedHosts) ? data.allowedHosts : [],
      edge: data.edge || 'unknown',
    };
  } catch (e) {
    return {
      ok: false,
      latency: Date.now() - start,
      error: e && e.name === 'AbortError' ? '连接超时（检查自定义域是否可直连）' : String((e && e.message) || e),
    };
  }
}

function setupContextMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'cf-relay-open-page',
      title: '通过 CF Relay 打开此页面',
      contexts: ['page'],
    });
    chrome.contextMenus.create({
      id: 'cf-relay-open-link',
      title: '通过 CF Relay 打开此链接',
      contexts: ['link'],
    });
    chrome.contextMenus.create({
      id: 'cf-relay-open-direct',
      title: '恢复直连打开此页面',
      contexts: ['page'],
    });
  });
}

async function bootstrap() {
  const cfg = await getConfig();
  const state = await getVpnState();
  await syncAlarm(cfg);
  await syncDnrRules(cfg, state);
  await updateBadge(cfg, state);
  if (cfg.workerUrl && cfg.mode === 'prefer_vpn') {
    await probeVpn(cfg.probeUrl);
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  setupContextMenus();
  await bootstrap();
});

chrome.runtime.onStartup.addListener(async () => {
  await bootstrap();
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === PROBE_ALARM_NAME) {
    const cfg = await getConfig();
    if (cfg.workerUrl && cfg.mode === 'prefer_vpn') {
      await probeVpn(cfg.probeUrl);
    }
  }
});

// VPN 优先模式下的直连失败即时回退：访问列表内域名失败时立刻切到 CF Relay 并触发重测
chrome.webNavigation.onErrorOccurred.addListener(async (details) => {
  if (!details || details.frameId !== 0) return;
  if (!FALLBACK_NET_ERRORS.has(details.error)) return;
  if (!/^https?:\/\//i.test(details.url || '')) return;

  const cfg = await getConfig();
  if (!cfg.workerUrl || cfg.mode !== 'prefer_vpn' || !cfg.fallbackOnError) return;

  let target;
  try {
    target = new URL(details.url);
  } catch (_) {
    return;
  }
  if (target.origin === cfg.workerUrl) return;
  if (!matchesDomainList(target.hostname, cfg.domains)) return;

  const now = Date.now();
  const prev = recentFallbacks.get(details.tabId);
  if (prev && prev.host === target.hostname && now - prev.at < FALLBACK_COOLDOWN_MS) {
    return;
  }
  recentFallbacks.set(details.tabId, { host: target.hostname, at: now });

  const relayUrl = toRelayUrl(details.url, cfg.workerUrl);
  if (relayUrl) {
    chrome.tabs.update(details.tabId, { url: relayUrl }).catch(() => {});
  }
  // 顺便立刻重测一次 VPN 状态
  probeVpn(cfg.probeUrl).catch(() => {});
});

chrome.tabs.onRemoved.addListener((tabId) => {
  recentFallbacks.delete(tabId);
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const cfg = await getConfig();
  if (!cfg.workerUrl) {
    chrome.runtime.openOptionsPage();
    return;
  }
  if (info.menuItemId === 'cf-relay-open-link' && info.linkUrl) {
    const target = toRelayUrl(info.linkUrl, cfg.workerUrl);
    if (target) chrome.tabs.create({ url: target, index: tab ? tab.index + 1 : undefined });
  } else if (info.menuItemId === 'cf-relay-open-page' && info.pageUrl) {
    const target = toRelayUrl(info.pageUrl, cfg.workerUrl);
    if (target && tab && tab.id) chrome.tabs.update(tab.id, { url: target });
  } else if (info.menuItemId === 'cf-relay-open-direct' && info.pageUrl) {
    const direct = extractDirectUrl(info.pageUrl, cfg.workerUrl);
    if (direct && tab && tab.id) chrome.tabs.update(tab.id, { url: direct });
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      switch (msg && msg.type) {
        case 'GET_CONFIG': {
          const [config, vpnState] = await Promise.all([getConfig(), getVpnState()]);
          sendResponse({ ok: true, config, vpnState });
          return;
        }
        case 'SAVE_CONFIG': {
          const { config, warning } = await saveConfig(msg.payload || {});
          const vpnState = await getVpnState();
          sendResponse({ ok: true, config, vpnState, warning: warning || '' });
          return;
        }
        case 'PROBE_VPN': {
          const vpnState = await probeVpn(msg.probeUrl);
          sendResponse({ ok: true, vpnState });
          return;
        }
        case 'CHECK_HEALTH': {
          const result = await checkHealth(msg.workerUrl, msg.token);
          sendResponse(result);
          return;
        }
        case 'ADD_DOMAIN': {
          const domain = normalizeDomain(msg.domain);
          if (!domain) {
            sendResponse({ ok: false, error: '域名格式无效' });
            return;
          }
          const { config: next, warning } = await saveConfig((cur) => ({ domains: [...cur.domains, domain] }));
          sendResponse({ ok: true, config: next, domain, warning: warning || '' });
          return;
        }
        case 'REMOVE_DOMAIN': {
          const domain = normalizeDomain(msg.domain);
          const { config: next, warning } = await saveConfig((cur) => ({
            domains: cur.domains.filter((d) => d !== domain),
          }));
          sendResponse({ ok: true, config: next, warning: warning || '' });
          return;
        }
        case 'OPEN_VIA_RELAY': {
          const cfg = await getConfig();
          if (!cfg.workerUrl) {
            sendResponse({ ok: false, error: '请先在设置中填写 Worker 地址' });
            return;
          }
          const relayUrl = toRelayUrl(msg.url, cfg.workerUrl);
          if (!relayUrl) {
            sendResponse({ ok: false, error: '当前页面不支持通过中转打开' });
            return;
          }
          if (msg.tabId) {
            await chrome.tabs.update(msg.tabId, { url: relayUrl });
          } else {
            await chrome.tabs.create({ url: relayUrl });
          }
          sendResponse({ ok: true, url: relayUrl });
          return;
        }
        case 'OPEN_DIRECT': {
          const cfg = await getConfig();
          const directUrl = extractDirectUrl(msg.url, cfg.workerUrl);
          if (!directUrl) {
            sendResponse({ ok: false, error: '当前页面不是中转页面' });
            return;
          }
          if (msg.tabId) {
            await chrome.tabs.update(msg.tabId, { url: directUrl });
          } else {
            await chrome.tabs.create({ url: directUrl });
          }
          sendResponse({ ok: true, url: directUrl });
          return;
        }
        default:
          sendResponse({ ok: false, error: 'unknown message type' });
      }
    } catch (e) {
      sendResponse({ ok: false, error: String((e && e.message) || e) });
    }
  })();
  return true;
});
