'use strict';
/* Pek.RLinker 服务端面板（对齐 agent 面板同一范式：同套主题/弹窗/鉴权）
 * - 禁止原生 alert/confirm/prompt：一律 dialogOpen / dlgConfirm / dlgPrompt / dlgAlert
 * - 鉴权：面板账号会话令牌（`/api/panel/login` 签发，走 `Authorization: Bearer`；`--token` 程序令牌亦可用）
 * - 轮询：仅概览/节点页可见时 3s 刷新（document.hidden 守卫）
 * - 配置：读写 `rlinker-signal.config.json`（保存到服务端 exe 同目录，重启后监听项生效） */
const $ = id => document.getElementById(id);
const TOKEN_KEY = 'rlinker_server_token';
const THEME_KEY = 'rlinker_server_theme';

let token = '';
let pollTimer = null;
let curPanel = 'overview';
let statusData = null;

/* ── 基础工具 ─────────────────────────────────────────── */
function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function toast(msg, type = 'info') {
  const t = $('toast');
  t.textContent = msg;
  t.className = 'toast ' + type + ' show';
  clearTimeout(t._tid);
  t._tid = setTimeout(() => t.classList.remove('show'), 4000);
}
function fmtTicks(t) {
  if (!t) return '—';
  const ms = (Number(t) - 621355968000000000) / 10000;
  if (!isFinite(ms) || ms <= 0) return '—';
  const d = new Date(ms);
  const p = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' '
    + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}
async function api(url, opt) {
  opt = opt || {};
  const h = Object.assign({}, opt.headers || {});
  if (token) h['Authorization'] = 'Bearer ' + token;
  if (opt.body && typeof opt.body === 'string') h['Content-Type'] = 'application/json';
  let r;
  try {
    r = await fetch(url, Object.assign({}, opt, { headers: h }));
  } catch (e) {
    return { ok: false, error: '网络请求失败（' + (e && e.message ? e.message : e) + '）' };
  }
  let j = null;
  try { j = await r.json(); } catch (e) { j = { ok: false, error: '响应不是 JSON（HTTP ' + r.status + '）' }; }
  if (r.status === 401) {
    if ($('login').style.display !== 'none') throw new Error(j && j.error ? j.error : '访问令牌错误');
    logout();
    toast('访问令牌无效或已失效，请重新登录', 'error');
    throw new Error('unauthorized');
  }
  return j;
}

/* ── 通用对话框（替代原生 prompt / confirm / alert） ───────── */
let dlgResolve = null, dlgValidate = null, dlgOnOk = null;
function dialogOpen(opts) {
  return new Promise(resolve => {
    dlgResolve = resolve;
    dlgValidate = opts.validate || null;
    dlgOnOk = opts.onOk || null;
    $('dlg-title').textContent = opts.title || '提示';
    $('dlg-body').innerHTML = opts.body || '';
    $('dlg-ok').textContent = opts.okLabel || '确定';
    $('dlg-ok').className = opts.danger ? 'btn btn-primary danger' : 'btn btn-primary';
    $('dlg-ok').disabled = false;
    $('dlg-cancel').style.display = opts.hideCancel ? 'none' : '';
    $('dlg-msg').textContent = '';
    $('dlg-overlay').classList.remove('hidden');
    const inp = $('dlg-input');
    if (inp) setTimeout(() => { inp.focus(); if (inp.select) inp.select(); }, 30);
  });
}
function dialogClose(val) {
  $('dlg-overlay').classList.add('hidden');
  const r = dlgResolve; dlgResolve = null; dlgValidate = null; dlgOnOk = null;
  if (r) r(val);
}
function dlgOk() {
  if (!dlgResolve) return;
  const btn = $('dlg-ok');
  if (btn && btn.disabled) return;
  if (dlgOnOk) {
    if (btn) btn.disabled = true;
    Promise.resolve(dlgOnOk()).then(function (ok) {
      if (btn) btn.disabled = false;
      if (ok === false) return;
      dialogClose(true);
    }).catch(function (e) {
      if (btn) btn.disabled = false;
      $('dlg-msg').textContent = (e && e.message) ? e.message : '操作失败';
    });
    return;
  }
  const inp = $('dlg-input');
  const val = inp ? inp.value : true;
  if (dlgValidate) { const err = dlgValidate(val); if (err) { $('dlg-msg').textContent = err; return; } }
  dialogClose(val);
}
function dlgConfirm(title, message, okLabel, danger) {
  return dialogOpen({
    title,
    body: '<div class="muted" style="white-space:pre-wrap">' + esc(message) + '</div>',
    okLabel, danger
  });
}
function dlgAlert(title, message, okLabel) {
  return dialogOpen({
    title,
    body: '<div class="muted" style="white-space:pre-wrap">' + esc(message) + '</div>',
    okLabel: okLabel || '知道了',
    hideCancel: true
  });
}
document.addEventListener('keydown', function (e) {
  const ov = $('dlg-overlay');
  if (!ov || ov.classList.contains('hidden')) return;
  if (e.key === 'Escape') dialogClose(null);
  else if (e.key === 'Enter') { e.preventDefault(); dlgOk(); }
});

/* ── 登录 / 会话 ───────────────────────────────────────── */
function readToken() {
  try { return localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(TOKEN_KEY) || ''; } catch (e) { return ''; }
}
function storeToken(t, remember) {
  try {
    if (remember) { localStorage.setItem(TOKEN_KEY, t); sessionStorage.removeItem(TOKEN_KEY); }
    else { sessionStorage.setItem(TOKEN_KEY, t); localStorage.removeItem(TOKEN_KEY); }
  } catch (e) { /* 忽略隐私模式写入失败 */ }
}
function clearToken() {
  try { localStorage.removeItem(TOKEN_KEY); sessionStorage.removeItem(TOKEN_KEY); } catch (e) { }
}
async function doLogin() {
  const user = ($('luser').value || '').trim();
  const pwd = ($('lpwd').value || '');
  const err = $('lerr');
  err.classList.remove('show'); err.textContent = '';
  if (!user || !pwd) { err.textContent = '请输入用户名与密码'; err.classList.add('show'); return; }
  let j = null;
  try {
    const r = await fetch('/api/panel/login', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user: user, password: pwd })
    });
    j = await r.json();
  } catch (e) {
    err.textContent = '网络请求失败：' + (e && e.message ? e.message : e);
    err.classList.add('show');
    return;
  }
  if (!j || j.code !== 0 || !j.data || !j.data.token) {
    err.textContent = (j && j.message) ? j.message : '用户名或密码错误';
    err.classList.add('show');
    return;
  }
  token = j.data.token;
  storeToken(token, !!$('lremember').checked);
  $('lpwd').value = '';
  enterApp();
}
async function logout() {
  try {
    if (token) await fetch('/api/panel/logout', { method: 'POST', headers: { 'Authorization': 'Bearer ' + token } });
  } catch (e) { /* 忽略网络错误：本地照样清状态 */ }
  clearToken();
  token = '';
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  $('app').style.display = 'none';
  $('login').style.display = '';
  $('lpwd').value = '';
}
function enterApp() {
  $('login').style.display = 'none';
  $('app').style.display = 'block';
  switchPanel(panelFromHash());
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(() => {
    if ((curPanel === 'overview' || curPanel === 'nodes') && !document.hidden) loadStatus(true);
  }, 3000);
}

/* ── 导航 / 主题 ───────────────────────────────────────── */
function panelFromHash() {
  const h = (location.hash || '').replace('#', '');
  const ok = ['overview', 'nodes', 'config'];
  return ok.includes(h) ? h : 'overview';
}
function bindNav() {
  document.querySelectorAll('#nav-bar a').forEach(a => {
    a.onclick = () => { location.hash = a.dataset.panel; switchPanel(a.dataset.panel); };
  });
}
function switchPanel(name) {
  curPanel = name;
  document.querySelectorAll('#nav-bar a').forEach(a => a.classList.toggle('active', a.dataset.panel === name));
  document.querySelectorAll('main .panel').forEach(p => p.classList.toggle('active', p.id === 'panel-' + name));
  refreshAll();
}
function refreshAll() {
  if (!token) return;
  if (curPanel === 'overview') loadStatus();
  else if (curPanel === 'nodes') loadStatus();
  else if (curPanel === 'config') loadConfig();
}
function toggleTheme() {
  const cur = document.documentElement.classList.contains('light') ? 'light' : 'dark';
  const next = cur === 'light' ? 'dark' : 'light';
  document.documentElement.classList.toggle('light', next === 'light');
  try { localStorage.setItem(THEME_KEY, next); } catch (e) { }
}

/* ── 概览 / 节点 ───────────────────────────────────────── */
async function loadStatus(silent) {
  try {
    const st = await api('/api/status');
    statusData = st || {};
    renderHeader();
    if (curPanel === 'overview') renderOverview();
    if (curPanel === 'nodes') renderNodes();
  } catch (e) {
    if (!silent) toast('加载状态失败：' + (e && e.message ? e.message : e), 'error');
  }
}
function renderHeader() {
  const s = statusData || {};
  $('status-dot-header').className = 'dot ' + (s.ok ? 'on' : 'off');
  $('header-meta').textContent = '控制 ' + (s.host || '') + ':' + (s.control_port || '')
    + ' · 在线 ' + (s.online || 0) + ' / ' + (s.total || 0);
}
function renderOverview() {
  const s = statusData || {};
  const nodes = s.nodes || [];
  const online = nodes.filter(n => n.connected);
  let html = `
  <div class="stats-grid mb-16">
    <div class="stat"><div class="stat-val ok-txt">${s.online || 0}</div><div class="stat-lbl">在线设备</div></div>
    <div class="stat"><div class="stat-val">${s.total || 0}</div><div class="stat-lbl">登录记录总数</div></div>
    <div class="stat"><div class="stat-val">${s.control_port || ''}</div><div class="stat-lbl">控制端口 TCP/UDP</div></div>
    <div class="stat"><div class="stat-val">${s.beacon_port || ''}</div><div class="stat-lbl">信标/STUN 端口</div></div>
    <div class="stat"><div class="stat-val">${s.web_port || ''}</div><div class="stat-lbl">服务端面板端口</div></div>
  </div>
  <div class="card mb-16">
    <div class="section-title">服务信息</div>
    <table class="svc-table">
      <tr><td class="svc-name">监听地址</td><td class="mono">${esc(s.host || '')}</td></tr>
      <tr><td class="svc-name">程序版本 / 协议版本</td><td class="mono">v${esc(s.app_version || '')} / ${esc(s.protocol_version || '')}</td></tr>
      <tr><td class="svc-name">控制 / 信标</td><td class="mono">${s.control_port || ''} / ${s.beacon_port || ''}</td></tr>
      <tr><td class="svc-name">中继节点 / 穿透 HTTP</td><td class="mono">${s.relay_port || 0} / ${s.reverse_web_port || 0}${(s.relay_port || s.reverse_web_port) ? '' : '（关）'}</td></tr>
      <tr><td class="svc-name">中继节点 ID</td><td class="mono">${esc(s.relay_node_id || '')}</td></tr>
      <tr><td class="svc-name">中继节点名</td><td class="mono">${esc(s.relay_name || '')}</td></tr>
      <tr><td class="svc-name">中继主密钥 MasterKey</td><td class="mono">${esc(s.relay_master_key || '')}</td></tr>
      <tr><td class="svc-name">shareKey（给主控/客户端导入）</td><td class="mono">${esc(s.relay_share_key || '（未开 relay_port，不生成）')}</td></tr>
      <tr><td class="svc-name">shareKeyManager（含 MasterKey）</td><td class="mono">${esc(s.relay_share_key_manager || '（未开 relay_port，不生成）')}</td></tr>
      <tr><td class="svc-name">数据库</td><td class="mono">${esc(s.db || '')}</td></tr>
      <tr><td class="svc-name">面板 HTTPS</td><td>${s.web_tls_active ? '<span class="badge badge-green">已启用</span>' : '<span class="badge badge-gray">纯 HTTP</span>'}</td></tr>
      <tr><td class="svc-name">配置文件</td><td class="mono">${esc(s.config_path || '')}</td></tr>
    </table>
  </div>`;
  let warn = '';
  if (s.super_is_default || s.sign_in_anonymous) {
    const items = [];
    if (s.super_is_default) items.push('超级口令仍是默认 snltty/snltty');
    if (s.sign_in_anonymous) items.push('允许匿名登录（谁都能登录到本服务端）');
    warn = `<div class="card mb-16" style="border-color:#f59e0b">
      <div class="section-title" style="color:#f59e0b">⚠ 安全提示（公网部署请处理）</div>
      <div class="muted">${items.join('；')}。到「配置」页把 super_key / super_password 改掉，并按需取消勾选「允许匿名登录」（取消后客户端需填相同 key+password 才能登录）。</div>
    </div>`;
  }
  html += warn;
  html += `
  <div class="card mb-16">
    <div class="section-title">防火墙 / 端口提示</div>
    <table class="svc-table">
      <tr><td class="svc-name">服务端对外必开</td><td><span class="mono">TCP ${s.control_port || 61802}</span>（控制） · <span class="mono">UDP+TCP ${s.beacon_port || 61803}</span>（信标/STUN）</td></tr>
      <tr><td class="svc-name">仅远程访问面板时开</td><td><span class="mono">TCP ${s.web_port || 61805}</span>（服务端面板；本机 127.0.0.1 访问不用开）</td></tr>
      <tr><td class="svc-name">客户端</td><td>无需手开端口（出站 + 程序自动 UPnP/NAT-PMP 映射；打洞端口 18180+ip[3] 仅需对端主动入站直连时可选放行）</td></tr>
    </table>
  </div>
  <div class="card">
    <div class="section-title">在线设备（最近登录）</div>`;
  if (!online.length) {
    html += '<div class="empty-state"><div class="empty-icon">👥</div>暂无在线设备：等到客户端登录本服务端后出现</div>';
  } else {
    html += '<table class="svc-table"><tr><th>机 ID</th><th>名称</th><th>分组</th><th>版本（协议 v2.0.22）</th><th>客户端地址（IP:端口）</th><th>登录时间</th></tr>';
    for (const n of online.slice(0, 20)) {
      const addr = n.addr || (n.ip ? (n.ip + (n.port ? ':' + n.port : '')) : '');
      html += `<tr><td class="svc-name mono">${esc(n.machine_id)}</td><td>${esc(n.machine_name || '')}</td>`
        + `<td>${esc(n.group_id || '')}</td><td>${esc(n.version || '')}</td>`
        + `<td class="mono">${addr ? esc(addr) : '—'}</td>`
        + `<td class="mono">${fmtTicks(n.last_sign_in)}</td></tr>`;
    }
    html += '</table>';
  }
  html += '</div>';
  $('panel-overview').innerHTML = html;
}
function renderNodes() {
  const s = statusData || {};
  const nodes = (s.nodes || []).slice().sort((a, b) => (b.connected ? 1 : 0) - (a.connected ? 1 : 0));
  let html = '<div class="card"><div class="section-title">登录记录（/api/status 的 nodes）</div>';
  if (!nodes.length) {
    html += '<div class="empty-state"><div class="empty-icon">👥</div>暂无登录记录</div>';
  } else {
    html += '<table class="svc-table"><tr><th>机 ID</th><th>名称</th><th>分组</th><th>版本（协议）</th><th>用户</th><th>状态</th><th>客户端地址（IP:端口）</th><th>系统</th><th>最后登录</th></tr>';
    for (const n of nodes) {
      const addr = n.addr || (n.ip ? (n.ip + (n.port ? ':' + n.port : '')) : '');
      html += `<tr><td class="svc-name mono">${esc(n.machine_id)}</td><td>${esc(n.machine_name || '')}</td>`
        + `<td>${esc(n.group_id || '')}</td><td>${esc(n.version || '')}</td><td class="mono">${esc(n.user_id || '')}</td>`
        + `<td>${n.connected ? '<span class="badge badge-green">在线</span>' : '<span class="badge badge-gray">离线</span>'}`
        + `${n.super ? ' <span class="badge badge-gray">super</span>' : ''}</td>`
        + `<td class="mono">${addr ? esc(addr) : '<span class="muted">—（离线，重登后显示）</span>'}</td>`
        + `<td class="mono">${esc(n.os || '—')}</td>`
        + `<td class="mono">${fmtTicks(n.last_sign_in)}</td></tr>`;
    }
    html += '</table>';
  }
  html += '</div>';
  $('panel-nodes').innerHTML = html;
}

/* ── 配置 ──────────────────────────────────────────────── */
async function loadConfig() {
  renderConfig();
  const j = await api('/api/config');
  if (!j || curPanel !== 'config') return;
  $('cfg-host').value = j.host || '';
  $('cfg-cport').value = j.control_port || '';
  $('cfg-bport').value = j.beacon_port || '';
  $('cfg-hosts').value = (j.hosts || []).join(',');
  $('cfg-relay-port').value = j.relay_port || 0;
  $('cfg-relay-nodeid').value = j.relay_node_id || '';
  $('cfg-relay-name').value = j.relay_name || '';
  $('cfg-relay-mkey').value = j.relay_master_key || '';
  $('cfg-revweb-port').value = j.reverse_web_port || 0;
  $('cfg-db').value = j.db || '';
  $('cfg-cleandays').value = j.sign_clean_days != null ? j.sign_clean_days : 7;
  $('cfg-superkey').value = j.super_key || '';
  $('cfg-superpwd').value = j.super_password || '';
  $('cfg-wlisttype').value = j.wlist_type || '';
  $('cfg-wlistvalue').value = j.wlist_value || '';
  $('cfg-updateurl').value = j.update_url || '';
  $('cfg-updateinterval').value = j.update_interval || 60;
  $('cfg-updatecheck').checked = !!j.update_check;
  $('cfg-signin-enabled').checked = !!j.sign_in_enabled;
  $('cfg-signin-anon').checked = !!j.sign_in_anonymous;
  $('cfg-flowreport').value = j.flow_report || '';
  $('cfg-webport').value = j.web_port || '';
  $('cfg-webtls').checked = !!j.web_tls;
  $('cfg-tlssans').value = (j.web_tls_sans || []).join(',');
  $('cfg-webuser').value = j.web_user || '';
  $('cfg-webpwd').value = j.web_password || '';
  loadTls();
}
function renderConfig() {
  if ($('panel-config').innerHTML) return;
  $('panel-config').innerHTML = `
  <div class="card">
    <div class="section-title">服务端配置（rlinker-signal.config.json / /api/config）</div>
    <div class="muted mb-16" id="cfg-meta">保存会写回 exe 同目录的 rlinker-signal.config.json</div>
    <div class="row-2">
      <div class="form-group"><label>监听地址（host）</label><input id="cfg-host" type="text" placeholder="0.0.0.0"></div>
      <div class="form-group"><label>控制端口（control_port，TCP/UDP）</label><input id="cfg-cport" type="number" placeholder="61802"></div>
      <div class="form-group"><label>信标 / STUN 端口（beacon_port，UDP+TCP）</label><input id="cfg-bport" type="number" placeholder="61803"></div>
      <div class="form-group"><label>备用信令地址（hosts，逗号分隔；17 Exp 下发给客户端做备用候选）</label><input id="cfg-hosts" type="text" placeholder="如 1.2.3.4:61802,backup.example.com:61802"></div>
      <div class="form-group"><label>中继节点端口（relay_port，0=关）</label><input id="cfg-relay-port" type="number" placeholder="0"></div>
      <div class="form-group"><label>中继节点 ID（relay_node_id）</label><input id="cfg-relay-nodeid" type="text"></div>
      <div class="form-group"><label>中继节点名（relay_name）</label><input id="cfg-relay-name" type="text" placeholder="default"></div>
      <div class="form-group"><label>中继主密钥（relay_master_key；改后旧 shareKey 失效）</label><input id="cfg-relay-mkey" type="text"></div>
      <div class="form-group"><label>内网穿透 HTTP 端口（reverse_web_port，0=关）</label><input id="cfg-revweb-port" type="number" placeholder="0"></div>
      <div class="form-group"><label>SQLite 数据库（db）</label><input id="cfg-db" type="text" placeholder="signal.db"></div>
      <div class="form-group"><label>离线记录清理天数（sign_clean_days）</label><input id="cfg-cleandays" type="number" placeholder="7"></div>
    </div>
  </div>
  <div class="card">
    <div class="section-title">登录与权限（C# server.json 的 SignIn / WhiteList）</div>
    <div class="row-2">
      <div class="form-group"><label>超级口令 key（super_key）</label><input id="cfg-superkey" type="text"></div>
      <div class="form-group"><label>超级口令 password（super_password）</label><input id="cfg-superpwd" type="text"></div>
      <div class="form-group"><label>白名单类型（wlist_type）</label><input id="cfg-wlisttype" type="text" placeholder="ifdian"></div>
      <div class="form-group"><label>白名单值（wlist_value）</label><input id="cfg-wlistvalue" type="text"></div>
    </div>
    <div class="form-group"><label><input id="cfg-signin-enabled" type="checkbox"> 允许登录（sign_in_enabled；关闭后拒所有登录 "sign in disabled"）</label></div>
    <div class="form-group"><label><input id="cfg-signin-anon" type="checkbox"> 允许匿名登录（sign_in_anonymous；关闭后非 super 需 key+password）</label></div>
  </div>
  <div class="card">
    <div class="section-title">更新与统计上报</div>
    <div class="row-2">
      <div class="form-group"><label>更新源（update_url；留空=不检查更新，默认关）</label><input id="cfg-updateurl" type="text" placeholder="如 https://你的域名/downloads/linker"></div>
      <div class="form-group"><label>检查间隔秒（update_interval）</label><input id="cfg-updateinterval" type="number"></div>
      <div class="form-group"><label>flow 上报地址（flow_report；off/空=关闭，默认关）</label><input id="cfg-flowreport" type="text" placeholder="off"></div>
    </div>
    <div class="form-group"><label><input id="cfg-updatecheck" type="checkbox"> 自动检查更新（update_check）</label></div>
  </div>
  <div class="card">
    <div class="section-title">服务端面板（本页面）</div>
    <div class="row-2">
      <div class="form-group"><label>面板端口（web_port，同端口 HTTP/HTTPS）</label><input id="cfg-webport" type="number" placeholder="61805"></div>
      <div class="form-group"><label>面板账号（web_user）</label><input id="cfg-webuser" type="text" placeholder="admin"></div>
      <div class="form-group"><label>面板口令（web_password）</label><input id="cfg-webpwd" type="text"></div>
    </div>
    <div class="form-group"><label><input id="cfg-webtls" type="checkbox"> 启用面板 HTTPS（自签证书；<b>同一端口</b>同时接受 http:// 与 https://）</label></div>
    <div class="form-group"><label>证书额外 SAN（域名 / 公网 IP，逗号分隔）</label><input id="cfg-tlssans" type="text" placeholder="如 1.2.3.4,linker.example.com"></div>
    <div class="toolbar">
      <button class="btn btn-primary" onclick="saveConfig()">保存配置</button>
      <button class="btn btn-ghost" onclick="loadConfig()">重新读取</button>
    </div>
    <div class="muted">保存会写 rlinker-signal.config.json；super 口令 / 登录开关 / 面板账号 / 中继节点身份热更新，监听地址、端口、数据库、更新源等<b>需重启</b>（双击「重启.bat」）生效。</div>
  </div>
  <div class="card">
    <div class="section-title">面板 TLS 证书（自签 · /api/tls）</div>
    <div class="muted mb-16" id="tls-meta">读取中…</div>
    <div class="toolbar">
      <button class="btn btn-ghost" onclick="loadTls()">刷新状态</button>
      <button class="btn btn-ghost" onclick="dlTls('cert')">下载证书</button>
      <button class="btn btn-ghost" onclick="dlTls('win')">导入脚本(.cmd)</button>
      <button class="btn btn-ghost" onclick="dlTls('unix')">导入脚本(.sh)</button>
      <button class="btn btn-danger" onclick="renewTls()">重签证书</button>
    </div>
    <div class="muted" id="tls-url"></div>
  </div>`;
}
async function saveConfig() {
  const num = id => Number(($(id).value || '0'));
  const body = {
    host: ($('cfg-host').value || '').trim(),
    control_port: num('cfg-cport'),
    beacon_port: num('cfg-bport'),
    hosts: ($('cfg-hosts').value || '').split(',').map(s => s.trim()).filter(s => s),
    relay_port: num('cfg-relay-port'),
    relay_node_id: ($('cfg-relay-nodeid').value || '').trim(),
    relay_name: ($('cfg-relay-name').value || '').trim(),
    relay_master_key: ($('cfg-relay-mkey').value || '').trim(),
    reverse_web_port: num('cfg-revweb-port'),
    db: ($('cfg-db').value || '').trim(),
    sign_clean_days: num('cfg-cleandays'),
    super_key: $('cfg-superkey').value,
    super_password: $('cfg-superpwd').value,
    wlist_type: ($('cfg-wlisttype').value || '').trim(),
    wlist_value: ($('cfg-wlistvalue').value || '').trim(),
    update_url: ($('cfg-updateurl').value || '').trim(),
    update_interval: num('cfg-updateinterval'),
    update_check: $('cfg-updatecheck').checked,
    sign_in_enabled: $('cfg-signin-enabled').checked,
    sign_in_anonymous: $('cfg-signin-anon').checked,
    flow_report: ($('cfg-flowreport').value || '').trim(),
    web_port: num('cfg-webport'),
    web_tls: $('cfg-webtls').checked,
    web_tls_sans: ($('cfg-tlssans').value || '').split(',').map(s => s.trim()).filter(s => s),
    web_user: ($('cfg-webuser').value || '').trim(),
    web_password: ($('cfg-webpwd').value || '').trim()
  };
  const ok = await dlgConfirm('保存服务端配置', '将写入 exe 同目录的 rlinker-signal.config.json。super 口令/登录开关/面板账号/中继身份热更新；监听地址、端口、数据库、更新源需重启后生效，继续吗？', '保存');
  if (!ok) return;
  const j = await api('/api/config', { method: 'POST', body: JSON.stringify(body) });
  if (j && j.ok) { toast(j.note || '已保存', 'success'); loadConfig(); }
  else { toast('保存失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
async function loadTls() {
  const el = $('tls-meta');
  if (!el) return;
  let j = null;
  try { j = await api('/api/tls'); } catch (e) { return; }
  if (!j) return;
  let html = '配置启用：' + (j.enabled ? '是' : '否')
    + ' · 本次运行 TLS：' + (j.active ? '是' : '否')
    + ' · 证书：' + (j.exists ? ('已存在（剩余 ' + j.daysLeft + ' 天，到期 ' + esc(j.notAfter) + '）') : '未生成（勾选启用并重启后自动生成）');
  if (j.exists) {
    html += '<br>路径：<span class="mono">' + esc(j.path) + '</span>'
      + '<br>SAN：<span class="mono">' + esc((j.sans || []).join(', ')) + '</span>'
      + '<br>SHA256：<span class="mono">' + esc(j.sha256) + '</span>';
  }
  el.innerHTML = html;
  $('tls-url').textContent = '访问地址：' + (j.panelUrl || '') + '（同端口同时接受 http:// 与 https://，首次用 https 需先下载证书并导入信任）';
}
function dlTls(kind) {
  const t = encodeURIComponent(token);
  const url = kind === 'cert' ? ('/api/tls/cert?token=' + t) : ('/api/tls/install?os=' + kind + '&token=' + t);
  window.open(url, '_blank');
}
async function renewTls() {
  const ok = await dlgConfirm('重签面板证书', '确定重新签发面板自签证书吗？重签后需要重启服务才生效，浏览器也要重新导入信任。', '重签', true);
  if (!ok) return;
  const j = await api('/api/tls/renew', { method: 'POST' });
  if (j && j.ok) { toast(j.note || '证书已重签', 'success'); loadTls(); }
  else { toast('重签失败：' + ((j && j.error) || '未知原因'), 'error'); }
}

/* ── 启动 ─────────────────────────────────────────────── */
(function init() {
  try {
    const th = localStorage.getItem(THEME_KEY);
    if (th) document.documentElement.classList.toggle('light', th === 'light');
  } catch (e) { }
  bindNav();
  window.addEventListener('hashchange', () => { if (token) switchPanel(panelFromHash()); });
  $('login').style.display = '';
  $('app').style.display = 'none';
  const t = readToken();
  if (t) {
    token = t;
    fetch('/api/panel/me', { headers: { 'Authorization': 'Bearer ' + t } }).then(r => r.json()).then(j => {
      if (j && j.code === 0) enterApp();
      else logout();
    }).catch(() => logout());
  }
})();
