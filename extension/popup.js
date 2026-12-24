const el = {
  statusText: document.getElementById('statusText'),
  stateBadge: document.getElementById('stateBadge'),
  unconfiguredBox: document.getElementById('unconfiguredBox'),
  segBtns: Array.from(document.querySelectorAll('.seg-btn')),
  vpnStatusRow: document.getElementById('vpnStatusRow'),
  vpnStatusText: document.getElementById('vpnStatusText'),
  btnProbeVpn: document.getElementById('btnProbeVpn'),
  currentHost: document.getElementById('currentHost'),
  btnRelayTab: document.getElementById('btnRelayTab'),
  btnDirectTab: document.getElementById('btnDirectTab'),
  btnToggleDomain: document.getElementById('btnToggleDomain'),
  quickForm: document.getElementById('quickForm'),
  quickUrl: document.getElementById('quickUrl'),
  ruleCount: document.getElementById('ruleCount'),
  btnPing: document.getElementById('btnPing'),
  feedback: document.getElementById('feedback'),
  btnHome: document.getElementById('btnHome'),
  btnOptions: document.getElementById('btnOptions'),
};

let currentConfig = null;
let currentVpnState = { status: 'unknown', latency: null, checkedAt: 0, error: '' };
let currentTab = null;
let effectiveHost = '';
let isRelayedTab = false;

function sendMsg(payload) {
  return chrome.runtime.sendMessage(payload);
}

function showFeedback(text, isError) {
  el.feedback.textContent = text;
  el.feedback.classList.remove('hidden', 'ok', 'err');
  el.feedback.classList.add(isError ? 'err' : 'ok');
}

function getRootDomainCandidate(hostname) {
  const h = String(hostname || '').toLowerCase();
  if (!h) return '';
  return h.startsWith('www.') ? h.slice(4) : h;
}

function findMatchingDomain(hostname, domains) {
  const h = String(hostname || '').toLowerCase();
  return domains.find((d) => h === d || h.endsWith('.' + d)) || '';
}

function setBadge(label, cls) {
  el.stateBadge.textContent = label;
  el.stateBadge.className = `state-pill ${cls}`;
}

function render() {
  const cfg = currentConfig;
  const vpn = currentVpnState || { status: 'unknown', latency: null, error: '' };
  const hasWorker = Boolean(cfg && cfg.workerUrl);

  el.unconfiguredBox.classList.toggle('hidden', hasWorker);
  el.ruleCount.textContent = `域名规则：${cfg ? cfg.domains.length : 0} 条`;

  el.segBtns.forEach((btn) => {
    btn.classList.toggle('active', cfg && btn.dataset.mode === cfg.mode);
    btn.disabled = !hasWorker;
  });

  if (!hasWorker) {
    el.statusText.textContent = '未配置节点';
    setBadge('未配置', 'warn');
  } else {
    let host = cfg.workerUrl;
    try {
      host = new URL(cfg.workerUrl).host;
    } catch (_) {}
    el.statusText.textContent = host;

    if (cfg.mode === 'manual') {
      setBadge('仅手动', 'off');
    } else if (cfg.mode === 'always') {
      setBadge('CF 生效', 'cf');
    } else if (vpn.status === 'online') {
      setBadge('VPN 直连', 'vpn');
    } else if (vpn.status === 'offline') {
      setBadge('CF 兜底', 'cf');
    } else {
      setBadge('检测中', 'unknown');
    }
  }

  const showVpnRow = hasWorker && cfg.mode === 'prefer_vpn';
  el.vpnStatusRow.classList.toggle('hidden', !showVpnRow);
  if (showVpnRow) {
    if (vpn.status === 'online') {
      el.vpnStatusText.textContent = `VPN 在线（${vpn.latency ?? '?'}ms）· 已暂停自动中转`;
    } else if (vpn.status === 'offline') {
      el.vpnStatusText.textContent = `VPN 离线（${vpn.error || '不可达'}）· CF 中转已启用`;
    } else {
      el.vpnStatusText.textContent = 'VPN 状态：尚未检测';
    }
  }

  const tabUrl = currentTab && currentTab.url ? currentTab.url : '';
  const isHttp = /^https?:\/\//i.test(tabUrl);
  effectiveHost = '';
  isRelayedTab = false;

  if (isHttp) {
    try {
      const u = new URL(tabUrl);
      if (hasWorker && u.origin === cfg.workerUrl) {
        const m = /^\/(https|http)\/([^/]+)/.exec(u.pathname);
        if (m) {
          isRelayedTab = true;
          effectiveHost = m[2].toLowerCase();
        } else {
          effectiveHost = u.host;
        }
      } else {
        effectiveHost = u.hostname.toLowerCase();
      }
    } catch (_) {}
  }

  el.currentHost.textContent = effectiveHost
    ? (isRelayedTab ? `${effectiveHost}（中转中）` : effectiveHost)
    : '非网页标签页';

  el.btnRelayTab.disabled = !hasWorker || !isHttp || isRelayedTab;
  el.btnRelayTab.classList.toggle('hidden', isRelayedTab);
  el.btnDirectTab.classList.toggle('hidden', !isRelayedTab);

  const canManageDomain =
    hasWorker &&
    isHttp &&
    effectiveHost &&
    effectiveHost.includes('.') &&
    effectiveHost !== new URL(cfg.workerUrl).hostname.toLowerCase();

  if (canManageDomain) {
    const matched = findMatchingDomain(effectiveHost, cfg.domains);
    el.btnToggleDomain.classList.remove('hidden');
    el.btnToggleDomain.classList.toggle('danger', Boolean(matched));
    if (matched) {
      el.btnToggleDomain.textContent = `移除自动中转规则（${matched}）`;
      el.btnToggleDomain.dataset.action = 'remove';
      el.btnToggleDomain.dataset.domain = matched;
    } else {
      const candidate = getRootDomainCandidate(effectiveHost);
      el.btnToggleDomain.textContent = `将 ${candidate} 加入自动中转`;
      el.btnToggleDomain.dataset.action = 'add';
      el.btnToggleDomain.dataset.domain = candidate;
    }
  } else {
    el.btnToggleDomain.classList.add('hidden');
  }

  el.btnHome.disabled = !hasWorker;
}

async function runVpnProbe(silent) {
  if (!currentConfig || !currentConfig.workerUrl) return;
  el.btnProbeVpn.disabled = true;
  el.btnProbeVpn.textContent = '检测中...';
  const res = await sendMsg({ type: 'PROBE_VPN' });
  el.btnProbeVpn.disabled = false;
  el.btnProbeVpn.textContent = '检测 VPN';
  if (res && res.ok && res.vpnState) {
    currentVpnState = res.vpnState;
    render();
    if (!silent) {
      if (currentVpnState.status === 'online') {
        showFeedback(`检测到 VPN 在线（${currentVpnState.latency}ms），已优先直连`, false);
      } else {
        showFeedback(`VPN 离线（${currentVpnState.error || '超时'}），已切至 CF 中转兜底`, true);
      }
    }
  }
}

async function init() {
  const [cfgRes, tabs] = await Promise.all([
    sendMsg({ type: 'GET_CONFIG' }),
    chrome.tabs.query({ active: true, currentWindow: true }),
  ]);
  currentConfig = (cfgRes && cfgRes.config) || {
    workerUrl: '',
    token: '',
    mode: 'prefer_vpn',
    enabled: true,
    domains: [],
  };
  currentVpnState = (cfgRes && cfgRes.vpnState) || currentVpnState;
  currentTab = tabs && tabs[0] ? tabs[0] : null;
  render();
  // 打开弹窗时在 VPN 优先模式下自动轻量刷新一次状态
  if (currentConfig.workerUrl && currentConfig.mode === 'prefer_vpn') {
    runVpnProbe(true);
  }
}

el.segBtns.forEach((btn) => {
  btn.addEventListener('click', async () => {
    const mode = btn.dataset.mode;
    if (!mode || !currentConfig || mode === currentConfig.mode) return;
    const res = await sendMsg({ type: 'SAVE_CONFIG', payload: { mode } });
    if (res && res.ok) {
      currentConfig = res.config;
      currentVpnState = res.vpnState || currentVpnState;
      render();
      if (res.warning) {
        showFeedback(res.warning, true);
      }
      if (mode === 'prefer_vpn' && currentConfig.mode === 'prefer_vpn') {
        // 即使存在 warning（如域名超限）也立即刷新 VPN 状态；有 warning 时静默探活，避免覆盖警告文案
        runVpnProbe(Boolean(res.warning));
      } else if (!res.warning) {
        if (mode === 'always') {
          showFeedback('已切换为「始终中转」模式', false);
        } else {
          showFeedback('已切换为「仅手动」模式', false);
        }
      }
    }
  });
});

el.btnProbeVpn.addEventListener('click', () => runVpnProbe(false));

el.btnRelayTab.addEventListener('click', async () => {
  if (!currentTab || !currentTab.url) return;
  const res = await sendMsg({ type: 'OPEN_VIA_RELAY', url: currentTab.url, tabId: currentTab.id });
  if (res && res.ok) {
    window.close();
  } else {
    showFeedback((res && res.error) || '打开失败', true);
  }
});

el.btnDirectTab.addEventListener('click', async () => {
  if (!currentTab || !currentTab.url) return;
  const res = await sendMsg({ type: 'OPEN_DIRECT', url: currentTab.url, tabId: currentTab.id });
  if (res && res.ok) {
    window.close();
  } else {
    showFeedback((res && res.error) || '还原失败', true);
  }
});

el.btnToggleDomain.addEventListener('click', async () => {
  const action = el.btnToggleDomain.dataset.action;
  const domain = el.btnToggleDomain.dataset.domain;
  if (!domain) return;
  const type = action === 'remove' ? 'REMOVE_DOMAIN' : 'ADD_DOMAIN';
  const res = await sendMsg({ type, domain });
  if (res && res.ok) {
    currentConfig = res.config;
    render();
    if (res.warning) {
      showFeedback(res.warning, true);
    } else {
      showFeedback(action === 'remove' ? `已移除 ${domain}` : `已添加 ${domain}`, false);
    }
  } else {
    showFeedback((res && res.error) || '操作失败', true);
  }
});

el.quickForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  let val = el.quickUrl.value.trim();
  if (!val) return;
  if (!/^https?:\/\//i.test(val)) val = 'https://' + val;
  const res = await sendMsg({ type: 'OPEN_VIA_RELAY', url: val });
  if (res && res.ok) {
    window.close();
  } else {
    showFeedback((res && res.error) || '无法打开该网址', true);
  }
});

el.btnPing.addEventListener('click', async () => {
  if (!currentConfig || !currentConfig.workerUrl) {
    showFeedback('请先在设置中配置 Worker 地址', true);
    return;
  }
  el.btnPing.disabled = true;
  el.btnPing.textContent = '检测中...';
  const res = await sendMsg({
    type: 'CHECK_HEALTH',
    workerUrl: currentConfig.workerUrl,
    token: currentConfig.token,
  });
  el.btnPing.disabled = false;
  el.btnPing.textContent = '检测 CF 节点';
  if (res && res.ok) {
    const authTag = res.authEnabled ? '已加密' : '未设令牌';
    showFeedback(`CF 节点正常 · ${res.latency}ms · 边缘 ${res.edge} · ${authTag}`, false);
  } else {
    showFeedback(`CF 检测失败：${(res && res.error) || '未知错误'}`, true);
  }
});

el.btnHome.addEventListener('click', () => {
  if (currentConfig && currentConfig.workerUrl) {
    chrome.tabs.create({ url: currentConfig.workerUrl });
    window.close();
  }
});

el.btnOptions.addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
  window.close();
});

init();
