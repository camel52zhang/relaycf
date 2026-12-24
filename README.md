# CF Relay（Cloudflare Worker 自建中转 + Chrome 扩展）

参考 `D:\tools\WorkBuddy\lele_download\docs\relay-worker.js` 的设计思路，扩展为可直接在 Chrome 浏览器中浏览网页的自建中转方案。

> **重要定位说明**：本方案是 **HTTP/HTTPS/WebSocket 反向代理**，不是系统级 VPN / TUN / SOCKS5 代理。它适合浏览文档站、百科、网盘下载、普通网页与 API，**无法保证所有开启强风控、Cloudflare Turnstile 或严格 OAuth 校验的网站都能正常登录**。

## 目录结构

```text
relayCF/
├── README.md                  # 本文档
├── worker/
│   ├── worker.js              # Cloudflare Worker 单文件（直接粘贴或 Wrangler 部署）
│   └── wrangler.toml          # Wrangler CLI 部署配置模板
└── extension/                 # Chrome 扩展（Manifest V3）
    ├── manifest.json            # Chrome MV3 清单（v26.12.24）
    ├── background.js          # 动态 DNR 规则、令牌头注入、VPN 探活与失败即时回退、右键菜单
    ├── popup.html / .css / .js
    ├── options.html / .css / .js
    └── icons/
        ├── icon16.png
        ├── icon48.png
        └── icon128.png
```

## 第一步：部署 Cloudflare Worker

### 方式 A：网页控制台直接部署（最简单）
1. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com/)。
2. 进入 **Workers & Pages → Create → Create Worker**。
3. 将 `worker/worker.js` 的全部内容复制粘贴进去，点击 **Deploy**。

### 方式 B：使用 Wrangler CLI 部署
```powershell
cd D:\tools\WorkBuddy\VPN\relayCF\worker
npx wrangler deploy
npx wrangler secret put RELAY_TOKEN
```

### 关键配置（前两项强烈建议）
1. **绑定自定义域名**（`*.workers.dev` 在中国大陆经常被干扰或阻断）：
   - Worker → **Settings → Domains & Routes → Add → Custom Domain**
   - 例如填写 `relay.你的域名.com`（域名 DNS 需托管在 Cloudflare）。
2. **设置访问令牌 `RELAY_TOKEN`（防滥用）**：
   - Worker → **Settings → Variables and Secrets → Add**
   - 类型选 **Secret**，名称填 `RELAY_TOKEN`，值填一段随机长字符串。
3. **可选：限制目标域名白名单 `ALLOWED_HOSTS`**：
   - 如果只想中转指定网站（类似 `relay-worker.js` 的安全模式），添加普通变量 `ALLOWED_HOSTS`，值为逗号分隔的域名后缀，例如：
     ```text
     dropbox.com,dropboxusercontent.com,dropboxapi.com,wikipedia.org
     ```
   - 留空则允许所有公网 HTTP/HTTPS 目标（**务必同时设置 `RELAY_TOKEN`**）。

## 第二步：安装 Chrome 扩展

1. 打开 Chrome，地址栏输入 `chrome://extensions/`。
2. 开启右上角 **开发者模式（Developer mode）**。
3. 点击 **加载已解压的扩展程序（Load unpacked）**。
4. 选择目录：`D:\tools\WorkBuddy\VPN\relayCF\extension`。
5. 点击扩展栏里的 **CF Relay** 图标 → **设置与域名列表**。
6. 填写：
   - **Worker 地址**：例如 `https://relay.你的域名.com`
   - **访问令牌**：与 Cloudflare Secret `RELAY_TOKEN` 一致
7. 点击 **测试 CF 节点连接**，确认返回 `连接成功！` 与边缘节点代号。
8. 点击 **保存配置**。
9. 在 **2. 工作模式与 VPN 优先检测** 中按需调整模式（默认为 **VPN 优先**），并可点击 **立即检测 VPN 状态** 验证探活结果。
10. 在 **3. 自动中转域名列表** 中添加目标域名并保存。

> **版本号说明**：项目采用 `vYY.MM.DD` 日期版本号（如 `v26.12.24`），Worker 代码内 `VERSION` 与本文档使用带 `v` 前缀的形式；Chrome 清单 `manifest.json` 的 `version` 字段必须是纯数字点分形式（`26.12.24`），不能带 `v`。更新文件后请到 `chrome://extensions/` 点击 **重新加载** 扩展、并重新部署 Worker。

## 使用方式

### 三种工作模式
- **VPN 优先（默认推荐）**：兼容 v2rayN 的「系统代理」与「TUN 模式」。扩展后台定时请求轻量探活地址（默认 `https://www.gstatic.com/generate_204`，可在设置页自定义，请勿使用 Cloudflare 域名以免国内直连误判）：
  - **VPN 在线**：自动暂停 CF 重定向规则，浏览器直接走 v2rayN（徽章显示蓝色 `VPN`）。
  - **VPN 离线/超时**：自动开启 CF 重定向规则兜底（徽章显示绿色规则数/`CF`）。
  - **直连失败即时回退**：若列表内域名直连出现超时、重置、解析失败等错误，无需等待下一次定时检测，会立即将该标签页切到 CF Relay 并重测 VPN 状态（带 15 秒冷却防死循环）。
- **始终中转**：列表内域名强制走 Cloudflare Worker。
- **仅手动**：关闭自动重定向，仅通过弹窗或右键菜单手动中转。

### 扩展图标徽章说明

| 徽章 | 颜色 | 含义 |
| --- | --- | --- |
| `!` | 橙色 | 尚未配置 Worker 地址 |
| `...` | 灰色 | VPN 优先模式下正在首次探活 |
| `VPN` | 蓝色 | 检测到 VPN 在线，已暂停 CF 自动重定向（直连优先） |
| 数字 / `CF` | 绿色 | CF 自动中转生效中（数字为已配置域名数） |
| `OFF` | 灰色 | 仅手动模式（不自动重定向） |

### 快捷操作
- **单页手动中转**：在任意网页点击扩展图标 → **通过中转打开**（或右键页面/链接 → **通过 CF Relay 打开**）。
- **恢复直连**：在已中转的标签页点击扩展图标 → **恢复直连**。
- **兼容 `relay-worker.js` 直连下载模式**：Worker 依然支持 `GET/HEAD https://relay.你的域名.com/?url=https://...`（保留 `Range`、`If-Range`、`Content-Disposition` 与 302 跳转跟踪，可通过 `X-Relay-Token` 或 `?token=` 鉴权）。

## 安全设计

- **令牌隔离**：扩展使用 Chrome MV3 `declarativeNetRequest` 的 `modifyHeaders` 仅向你的 Worker 域名注入 `X-Relay-Token`，绝不放入 URL 查询参数，也不转发给目标站点。
- **Cookie 按域名隔离**：Worker 将目标站点 Cookie 改写为 `__rch.<host>__<name>` / `__rcd.<domain>__<name>`，阻止跨站 Cookie 串号，且永不向目标站转发 `__relay_auth`。
- **SSRF 防护**：默认拦截 `localhost`、内网/保留 IP、非 80/443 端口、非 HTTP(S)/WS(S) 协议以及 Worker 自身回环请求。
- **无第三方依赖**：`worker.js` 为单文件实现，自带首页、验证页与运行时 shim，不依赖外部 CDN。

## 常见问题与限制

| 现象 | 原因 / 建议 |
| --- | --- |
| 连接超时 / 无法打开 Worker | `*.workers.dev` 可能被干扰，请绑定托管在 Cloudflare 的自定义域名。 |
| 开了 v2rayN 但显示 `VPN 离线` | 确认 v2rayN 已开启「系统代理」或「TUN 模式」，或节点本身可访问探活地址（默认 `https://www.gstatic.com/generate_204`）。 |
| 显示 `VPN 在线` 但个别网站打不开 | v2rayN 分流模式下该冷门域名可能未命中代理规则；确认已勾选「直连失败即时回退」，或在弹窗手动点 **通过中转打开**。 |
| 未开 VPN 却误判为 `VPN 在线` | 当前探活地址可能在国内可直连（例如误填了 Cloudflare 域名）；请改为国内通常无法直连的 `204` 地址。 |
| 打开某个网站提示 1020 / Turnstile / 人机验证失败 | 目标站本身使用强风控或 Cloudflare 防护，拒绝来自 Worker 节点的请求。 |
| 某些现代网站登录跳转失败或白屏 | 强依赖严格 Origin/Domain 校验、Service Worker 或 WebAssembly 的 SPA 可能与反向代理不兼容。 |
| 提示 403 `forbidden` | 扩展中填写的访问令牌与 Worker Secret `RELAY_TOKEN` 不一致。 |
| 提示 403 `不在 ALLOWED_HOSTS 白名单中` | 在 Worker 环境变量 `ALLOWED_HOSTS` 中补充该域名后缀，或留空。 |
| 免费额度耗尽 | Cloudflare Workers 免费版每天 100,000 次请求、10ms CPU/请求；复杂网页一次加载可能消耗几十次请求。 |
| 非浏览器软件想走代理 | 本扩展仅作用于 Chrome 网页浏览；Git/SSH/桌面端需使用真正的代理协议客户端。 |
