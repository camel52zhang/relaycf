const el = {
  workerUrl: document.getElementById('workerUrl'),
  token: document.getElementById('token'),
  btnSave: document.getElementById('btnSave'),
  btnTest: document.getElementById('btnTest'),
  connFeedback: document.getElementById('connFeedback'),
  mode: document.getElementById('mode'),
  probeUrl: document.getElementById('probeUrl'),
  probeInterval: document.getElementById('probeInterval'),
  fallbackOnError: document.getElementById('fallbackOnError'),
  btnSaveMode: document.getElementById('btnSaveMode'),
  btnProbeVpn: document.getElementById('btnProbeVpn'),
  vpnFeedback: document.getElementById('vpnFeedback'),
  domainsInput: document.getElementById('domainsInput'),
  btnSaveDomains: document.getElementById('btnSaveDomains'),
  btnExport: document.getElementById('btnExport'),
  importFile: document.getElementById('importFile'),
  domainFeedback: document.getElementById('domainFeedback'),
};

function sendMsg(payload) {
  return chrome.runtime.sendMessage(payload);
}

function showFeedback(node, text, isError) {
  node.textContent = text;
  node.classList.remove('hidden', 'ok', 'err');
  node.classList.add(isError ? 'err' : 'ok');
}

function parseLines(text) {
  return String(text || '')
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function applyConfigToUi(cfg) {
  el.workerUrl.value = cfg.workerUrl || '';
  el.token.value = cfg.token || '';
  el.mode.value = cfg.mode || 'prefer_vpn';
  el.probeUrl.value = cfg.probeUrl || 'https://www.gstatic.com/generate_204';
  el.probeInterval.value = String(cfg.probeIntervalMinutes || 1);
  el.fallbackOnError.checked = cfg.fallbackOnError !== false;
  el.domainsInput.value = (cfg.domains || []).join('\n');
}

async function init() {
  const res = await sendMsg({ type: 'GET_CONFIG' });
  if (res && res.ok) {
    applyConfigToUi(res.config);
  }
}

el.btnSave.addEventListener('click', async () => {
  const res = await sendMsg({
    type: 'SAVE_CONFIG',
    payload: {
      workerUrl: el.workerUrl.value,
      token: el.token.value,
    },
  });
  if (res && res.ok) {
    applyConfigToUi(res.config);
    if (res.warning) {
      showFeedback(el.connFeedback, res.warning, true);
    } else if (el.workerUrl.value.trim() && !res.config.workerUrl) {
      showFeedback(el.connFeedback, 'Worker 地址格式不正确，请填写完整 URL（如 https://relay.example.com）', true);
    } else {
      showFeedback(el.connFeedback, '节点配置已保存，动态规则已更新。', false);
    }
  } else {
    showFeedback(el.connFeedback, (res && res.error) || '保存失败', true);
  }
});

el.btnTest.addEventListener('click', async () => {
  el.btnTest.disabled = true;
  el.btnTest.textContent = '测试中...';
  const res = await sendMsg({
    type: 'CHECK_HEALTH',
    workerUrl: el.workerUrl.value,
    token: el.token.value,
  });
  el.btnTest.disabled = false;
  el.btnTest.textContent = '测试 CF 节点连接';
  if (res && res.ok) {
    const authText = res.authEnabled ? '已启用 RELAY_TOKEN' : '未设置 RELAY_TOKEN（建议补充）';
    const wlText = res.allowedHosts && res.allowedHosts.length > 0
      ? `白名单：${res.allowedHosts.join(', ')}`
      : '无白名单限制';
    showFeedback(
      el.connFeedback,
      `连接成功！版本 v${res.version} · 延迟 ${res.latency}ms · 边缘节点 ${res.edge} · ${authText} · ${wlText}`,
      false
    );
  } else {
    showFeedback(el.connFeedback, `连接失败：${(res && res.error) || '未知错误'}`, true);
  }
});

el.btnSaveMode.addEventListener('click', async () => {
  const res = await sendMsg({
    type: 'SAVE_CONFIG',
    payload: {
      mode: el.mode.value,
      probeUrl: el.probeUrl.value,
      probeIntervalMinutes: Number(el.probeInterval.value),
      fallbackOnError: el.fallbackOnError.checked,
    },
  });
  if (res && res.ok) {
    applyConfigToUi(res.config);
    if (res.warning) {
      showFeedback(el.vpnFeedback, res.warning, true);
    } else {
      showFeedback(el.vpnFeedback, '模式与 VPN 探活设置已保存。', false);
    }
  } else {
    showFeedback(el.vpnFeedback, (res && res.error) || '保存失败', true);
  }
});

el.btnProbeVpn.addEventListener('click', async () => {
  el.btnProbeVpn.disabled = true;
  el.btnProbeVpn.textContent = '检测中...';
  const res = await sendMsg({
    type: 'PROBE_VPN',
    probeUrl: el.probeUrl.value,
  });
  el.btnProbeVpn.disabled = false;
  el.btnProbeVpn.textContent = '立即检测 VPN 状态';
  if (res && res.ok && res.vpnState) {
    const s = res.vpnState;
    if (s.status === 'online') {
      showFeedback(el.vpnFeedback, `检测到 VPN 在线（延迟 ${s.latency}ms），VPN 优先模式下将自动直连。`, false);
    } else {
      showFeedback(el.vpnFeedback, `未检测到可用 VPN（${s.error || '超时'}），VPN 优先模式下将自动回退 CF 中转。`, true);
    }
  } else {
    showFeedback(el.vpnFeedback, '探活失败', true);
  }
});

el.btnSaveDomains.addEventListener('click', async () => {
  const domains = parseLines(el.domainsInput.value);
  const res = await sendMsg({
    type: 'SAVE_CONFIG',
    payload: { domains },
  });
  if (res && res.ok) {
    el.domainsInput.value = res.config.domains.join('\n');
    if (res.warning) {
      showFeedback(el.domainFeedback, res.warning, true);
    } else {
      showFeedback(el.domainFeedback, `已保存 ${res.config.domains.length} 条有效域名规则。`, false);
    }
  } else {
    showFeedback(el.domainFeedback, (res && res.error) || '保存失败', true);
  }
});

document.querySelectorAll('.chip[data-domain]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const d = btn.dataset.domain;
    const list = parseLines(el.domainsInput.value);
    if (!list.includes(d)) {
      list.push(d);
      el.domainsInput.value = list.join('\n');
    }
  });
});

el.btnExport.addEventListener('click', async () => {
  const res = await sendMsg({ type: 'GET_CONFIG' });
  if (!res || !res.ok) return;
  if (res.config.token) {
    const ok = window.confirm('导出的 JSON 文件将包含明文 RELAY_TOKEN，请妥善保管、切勿公开分享。\n是否继续导出？');
    if (!ok) return;
  }
  const exportData = {
    workerUrl: res.config.workerUrl,
    token: res.config.token,
    mode: res.config.mode,
    probeUrl: res.config.probeUrl,
    probeIntervalMinutes: res.config.probeIntervalMinutes,
    fallbackOnError: res.config.fallbackOnError,
    domains: res.config.domains,
  };
  const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'cf-relay-config.json';
  a.click();
  URL.revokeObjectURL(url);
});

el.importFile.addEventListener('change', async () => {
  const file = el.importFile.files && el.importFile.files[0];
  if (!file) return;
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const res = await sendMsg({
      type: 'SAVE_CONFIG',
      payload: {
        workerUrl: parsed.workerUrl,
        token: parsed.token,
        mode: parsed.mode,
        enabled: parsed.enabled,
        probeUrl: parsed.probeUrl,
        probeIntervalMinutes: parsed.probeIntervalMinutes,
        fallbackOnError: parsed.fallbackOnError,
        domains: Array.isArray(parsed.domains) ? parsed.domains : [],
      },
    });
    if (res && res.ok) {
      applyConfigToUi(res.config);
      if (res.warning) {
        showFeedback(el.domainFeedback, res.warning, true);
      } else {
        showFeedback(el.domainFeedback, `导入成功，共 ${res.config.domains.length} 条域名规则。`, false);
      }
    } else {
      showFeedback(el.domainFeedback, (res && res.error) || '导入失败', true);
    }
  } catch (e) {
    showFeedback(el.domainFeedback, '配置文件解析失败：' + String((e && e.message) || e), true);
  } finally {
    el.importFile.value = '';
  }
});

init();
