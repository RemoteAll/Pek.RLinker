'use strict';
/* Pek.RLinker agent 管理面板（对齐同生态面板范式：RPanlServer / RDbProxy / RAgent）
 * - 禁止原生 alert/confirm/prompt：一律 dialogOpen / dlgConfirm / dlgPrompt / dlgAlert
 * - 鉴权：面板账号会话令牌（`/api/panel/login` 签发，走 `Authorization: Bearer`；`--token` 程序令牌亦可用）
 * - 轮询：仅在概览页可见时 3s 刷新（document.hidden 守卫） */
const $ = id => document.getElementById(id);
const TOKEN_KEY = 'rlinker_agent_token';
const THEME_KEY = 'rlinker_agent_theme';

let token = '';
let pollTimer = null;
let curPanel = 'overview';
let statusData = null;
let lastConnect = null;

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
  t._tid = setTimeout(() => t.classList.remove('show'), 3500);
}
function copyText(t) {
  if (!t) { toast('没有可复制的内容', 'error'); return; }
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(t).then(() => toast('已复制到剪贴板', 'success'), () => fallbackCopy(t));
  } else fallbackCopy(t);
}
function fallbackCopy(t) {
  const ta = document.createElement('textarea');
  ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.focus(); ta.select();
  try { document.execCommand('copy'); toast('已复制到剪贴板', 'success'); }
  catch (e) { toast('复制失败，请手动选择文本', 'error'); }
  ta.remove();
}
/* 随机口令（去易混字符 I/O/l/0/1；crypto 随机源）+ 给输入框生成/复制 */
function randSecret(len) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  const arr = new Uint32Array(len);
  crypto.getRandomValues(arr);
  let s = '';
  for (let i = 0; i < len; i++) s += chars[arr[i] % chars.length];
  return s;
}
function genSecret(inputId, len) {
  const el = $(inputId);
  if (!el) return;
  el.value = randSecret(len || 16);
  el.dispatchEvent(new Event('input'));
  toast('已生成新口令（点「保存配置」后生效）', 'success');
}
function copyField(inputId) {
  const el = $(inputId);
  copyText(el ? el.value : '');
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
    toast('访问令牌无效或已失效，请重新输入', 'error');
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
function dlgPrompt(title, message, opts) {
  opts = opts || {};
  let body = '<div class="muted" style="white-space:pre-wrap">' + esc(message) + '</div>'
    + '<input id="dlg-input" type="' + (opts.password ? 'password' : 'text') + '" value="' + esc(opts.value || '')
    + '" placeholder="' + esc(opts.placeholder || '') + '">';
  if (opts.password) {
    body += '<label style="display:flex;align-items:center;gap:6px;margin-top:10px;font-size:13px;cursor:pointer">'
      + '<input type="checkbox" onchange="dlgTogglePwd(this)"> 显示</label>';
  }
  return dialogOpen({ title, body, okLabel: opts.okLabel || '确定', validate: opts.validate });
}
function dlgTogglePwd(cb) { const inp = $('dlg-input'); if (inp) inp.type = cb.checked ? 'text' : 'password'; }
document.addEventListener('keydown', function (e) {
  const ov = $('dlg-overlay');
  if (!ov || ov.classList.contains('hidden')) return;
  if (e.key === 'Escape') dialogClose(null);
  else if (e.key === 'Enter' && e.target && e.target.id === 'dlg-input') { e.preventDefault(); dlgOk(); }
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
  storeToken(token, $('lremember').checked);
  $('lpwd').value = '';
  if (j.data.defaultPassword) toast('当前仍是默认口令 admin/admin，请尽快修改', 'error');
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
    if (document.hidden) return;
    if (devCtx.open) refreshDevTab();
    else if (curPanel === 'overview') loadStatus(true);
    else if (curPanel === 'logs' && logState.auto) loadLogs(true);
  }, 3000);
}

/* ── 导航 / 主题 ───────────────────────────────────────── */
function panelFromHash() {
  const h = (location.hash || '').replace('#', '');
  const ok = ['overview', 'config', 'logs', 'manage', 'sys'];
  return ok.includes(h) ? h : 'overview';
}
function bindNav() {
  document.querySelectorAll('#nav-bar a').forEach(a => {
    a.onclick = () => { location.hash = a.dataset.panel; switchPanel(a.dataset.panel); };
  });
}
function switchPanel(name) {
  if (name !== 'overview' && name !== 'config' && name !== 'logs' && name !== 'manage' && name !== 'sys') name = 'overview';
  curPanel = name;
  document.querySelectorAll('#nav-bar a').forEach(a => a.classList.toggle('active', a.dataset.panel === name));
  document.querySelectorAll('main .panel').forEach(p => p.classList.toggle('active', p.id === 'panel-' + name));
  refreshAll();
}
function refreshAll() {
  if (!token) return;
  if (devCtx.open) { refreshDevTab(); return; }
  if (curPanel === 'overview') loadStatus();
  else if (curPanel === 'logs') { if (!statusData) loadStatus(true); loadLogs(); }
  else if (curPanel === 'manage') loadManage();
  else if (curPanel === 'sys') loadSys();
  else if (curPanel === 'config') loadConfig();
}

/* ── 日志（读 {部署根}/Log/*.log，后端 /api/logs）──────── */
const logState = { file: '', level: '', count: 200, auto: true };
async function loadLogs(quiet) {
  let q = '?count=' + logState.count;
  if (logState.file) q += '&file=' + encodeURIComponent(logState.file);
  if (logState.level) q += '&level=' + encodeURIComponent(logState.level);
  const j = await api('/api/logs' + q);
  if (!j) return;
  if (j.ok === false) { if (!quiet) toast('读取日志失败：' + (j.error || '未知原因'), 'error'); return; }
  renderLogs(j);
}
function renderLogs(j) {
  const box = $('panel-logs');
  if (!box) return;
  const files = j.files || [];
  const opts = files.map(f => '<option value="' + esc(f.name) + '"' + (f.name === j.file ? ' selected' : '') + '>'
    + esc(f.name) + '（' + Math.max(1, Math.round((f.size || 0) / 1024)) + ' KB）</option>').join('');
  const levels = ['', 'ERROR', 'WARN', 'INFO', 'DEBUG'];
  const lvOpts = levels.map(v => '<option value="' + v + '"' + (v === logState.level ? ' selected' : '') + '>'
    + (v || '全部级别') + '</option>').join('');
  const cnts = [200, 500, 1000, 2000];
  const cOpts = cnts.map(v => '<option value="' + v + '"' + (v === logState.count ? ' selected' : '') + '>'
    + ('最近 ' + v + ' 行') + '</option>').join('');
  const lines = (j.lines || []);
  box.innerHTML = '<div class="card">'
    + '<h2>📜 运行日志</h2>'
    + '<div class="log-toolbar">'
    + '<select id="log-file" class="log-sel">' + (opts || '<option value="">（无日志文件）</option>') + '</select>'
    + '<select id="log-level" class="log-sel">' + lvOpts + '</select>'
    + '<select id="log-count" class="log-sel">' + cOpts + '</select>'
    + '<button class="btn btn-secondary btn-sm" id="log-refresh">刷新</button>'
    + '<label class="log-chk"><input type="checkbox" id="log-auto"' + (logState.auto ? ' checked' : '') + '> 自动刷新</label>'
    + '</div>'
    + '<div class="log-meta">目录：' + esc(j.dir || '') + ' · 文件：' + esc(j.file || '（无）')
    + ' · 共 ' + lines.length + ' 行</div>'
    + '<pre class="log-view" id="log-view">' + (lines.length ? esc(lines.join('\n')) : '（无日志内容）') + '</pre>'
    + '</div>'
    + '<div id="ring-box"></div>';
  const sel = $('log-file');
  if (sel) sel.onchange = () => { logState.file = sel.value; loadLogs(); };
  const lv = $('log-level');
  if (lv) lv.onchange = () => { logState.level = lv.value; loadLogs(); };
  const cn = $('log-count');
  if (cn) cn.onchange = () => { logState.count = Number(cn.value) || 200; loadLogs(); };
  const rf = $('log-refresh');
  if (rf) rf.onclick = () => loadLogs();
  const au = $('log-auto');
  if (au) au.onchange = () => { logState.auto = au.checked; };
  const pv = $('log-view');
  if (pv) pv.scrollTop = pv.scrollHeight;
  loadRingLogs(true);
}

/* ── 内存环形日志（第 150 步；C# `linker.messenger.logger.LoggerApiController`）────────
   `/api/logger/get?page=&size=&type=` / `POST /api/logger/clear` / `GET|POST /api/logger/config` */
const RING_TYPES = [[-1, '全部级别'], [0, 'DEBUG'], [1, 'INFO'], [2, 'WARNING'], [3, 'ERROR'], [4, 'FATAL']];
const ringState = { page: 1, size: 20, type: -1, level: 1, cfgSize: 100, buffered: 0, data: null };
function ringTime(t) {
  // 第 168 步：`Time` 是 C# `DateTime.Now` 的 ISO-8601（`2026-12-28T11:22:33.123+08:00`）——直接取前 19 位
  if (typeof t === 'string') return t.slice(0, 19).replace('T', ' ');
  try { return new Date(t).toISOString().slice(0, 19).replace('T', ' '); } catch (e) { return String(t); }
}
async function loadRingLogs(quiet) {
  const q = '?page=' + ringState.page + '&size=' + ringState.size + '&type=' + ringState.type;
  const j = await api('/api/logger/get' + q);
  if (!j || j.ok === false) {
    if (!quiet) toast('读取内存日志失败：' + ((j && j.error) || '未知原因'), 'error');
    return;
  }
  const c = await api('/api/logger/config');
  if (c && c.ok !== false) { ringState.level = c.LoggerType !== undefined ? c.LoggerType : c.logger_type; ringState.cfgSize = c.Size !== undefined ? c.Size : c.size; ringState.buffered = c.Buffered !== undefined ? c.Buffered : (c.buffered || 0); }
  ringState.data = j;
  renderRingLogs();
}
function renderRingLogs() {
  const box = $('ring-box');
  if (!box) return;
  const j = ringState.data || { Count: 0, List: [], Page: 1, Size: 20 };
  const tOpts = RING_TYPES.map(([v, n]) => '<option value="' + v + '"' + (v === ringState.type ? ' selected' : '') + '>' + n + '</option>').join('');
  const sOpts = [10, 20, 50, 100, 200].map(v => '<option value="' + v + '"' + (v === ringState.size ? ' selected' : '') + '>' + v + ' 条/页</option>').join('');
  const lOpts = RING_TYPES.slice(1).map(([v, n]) => '<option value="' + v + '"' + (v === ringState.level ? ' selected' : '') + '>' + n + '</option>').join('');
  const rows = (j.List || []).map(e => '<tr>'
    + '<td class="ring-lv ring-lv-' + e.Type + '">' + (RING_TYPES[e.Type + 1] ? RING_TYPES[e.Type + 1][1] : e.Type) + '</td>'
    + '<td class="ring-tm">' + esc(ringTime(e.Time)) + '</td>'
    + '<td class="ring-ct">' + esc(e.Content) + '</td>'
    + '</tr>').join('');
  const pages = Math.max(1, Math.ceil((j.Count || 0) / ringState.size));
  box.innerHTML = '<div class="card">'
    + '<h2>🧠 内存日志（环形 · C# LoggerApiController）</h2>'
    + '<div class="log-toolbar">'
    + '<select id="ring-type" class="log-sel">' + tOpts + '</select>'
    + '<select id="ring-size" class="log-sel">' + sOpts + '</select>'
    + '<button class="btn btn-secondary btn-sm" id="ring-refresh">刷新</button>'
    + '<button class="btn btn-secondary btn-sm" id="ring-clear">清空</button>'
    + '<span class="log-meta">第 ' + (j.Page || 1) + '/' + pages + ' 页 · 命中 ' + (j.Count || 0) + ' 条 · 缓冲 ' + ringState.buffered + ' 条</span>'
    + '</div>'
    + '<div class="log-toolbar">'
    + '<span class="log-meta">日志级别</span><select id="ring-lv" class="log-sel">' + lOpts + '</select>'
    + '<span class="log-meta">缓冲条数</span><input id="ring-cfgsize" class="log-sel" style="width:90px" value="' + esc(String(ringState.cfgSize)) + '">'
    + '<button class="btn btn-primary btn-sm" id="ring-save">保存</button>'
    + '<button class="btn btn-secondary btn-sm" id="ring-prev">上一页</button>'
    + '<button class="btn btn-secondary btn-sm" id="ring-next">下一页</button>'
    + '</div>'
    + (rows ? '<table class="csl-table ring-table"><thead><tr><th style="width:90px">级别</th><th style="width:170px">时间</th><th>内容</th></tr></thead><tbody>' + rows + '</tbody></table>'
      : '<div class="log-meta">（内存缓冲为空：没有达到当前级别的日志，或已被清空）</div>')
    + '</div>';
  const ty = $('ring-type');
  if (ty) ty.onchange = () => { ringState.type = Number(ty.value); ringState.page = 1; loadRingLogs(); };
  const sz = $('ring-size');
  if (sz) sz.onchange = () => { ringState.size = Number(sz.value) || 20; ringState.page = 1; loadRingLogs(); };
  const rf = $('ring-refresh');
  if (rf) rf.onclick = () => loadRingLogs();
  const cl = $('ring-clear');
  if (cl) cl.onclick = async () => {
    if (!await dlgConfirm('清空内存日志？', '只是清掉内存环形缓冲，磁盘上的 Log/ 文件不受影响。')) return;
    const r = await api('/api/logger/clear', { method: 'POST', body: '{}' });
    if (!r || r.ok === false) { toast('清空失败：' + ((r && r.error) || '未知原因'), 'error'); return; }
    ringState.page = 1;
    loadRingLogs();
  };
  const lv = $('ring-lv');
  if (lv) lv.onchange = () => { ringState.level = Number(lv.value); };
  const sv = $('ring-save');
  if (sv) sv.onclick = async () => {
    const size = Number(($('ring-cfgsize') || {}).value) || 0;
    const r = await api('/api/logger/config', { method: 'POST', body: JSON.stringify({ LoggerType: ringState.level, Size: size }) });
    if (!r || r.ok === false) { toast('保存失败：' + ((r && r.error) || '未知原因'), 'error'); return; }
    toast('日志设置已保存（级别 ' + (RING_TYPES[ringState.level + 1] || ['', '?'])[1] + '，缓冲 ' + (r.Size !== undefined ? r.Size : r.size) + ' 条）');
    loadRingLogs();
  };
  const pv = $('ring-prev');
  if (pv) pv.onclick = () => { if (ringState.page > 1) { ringState.page--; loadRingLogs(); } };
  const nx = $('ring-next');
  if (nx) nx.onclick = () => { if (ringState.page < pages) { ringState.page++; loadRingLogs(); } };
}
function toggleTheme() {
  const cur = document.documentElement.classList.contains('light') ? 'light' : 'dark';
  const next = cur === 'light' ? 'dark' : 'light';
  document.documentElement.classList.toggle('light', next === 'light');
  try { localStorage.setItem(THEME_KEY, next); } catch (e) { }
}

/* ── 状态与概览 ────────────────────────────────────────── */
/* 设备名单（/api/signin/list 要走一次信令往返，较慢）：后台刷新 + 缓存 8s，不阻塞 3s 轮询 */
let _listCache = [];
let _listAt = 0;
let _listPending = false;
function refreshSigninList() {
  if (_listPending || Date.now() - _listAt < 8000) return;
  _listPending = true;
  api('/api/signin/list?page=1&size=200').then(j => {
    if (j && j.list) {
      _listCache = j.list;
      _listAt = Date.now();
      if (statusData) {
        statusData._list = _listCache;
        statusData._names = _listCache.map(x => ({
          machine_id: x.machine_id, machine_name: x.machine_name, online: !!x.connected
        }));
        if (devCtx.open) { const q = $('dev-quick'); if (q) q.innerHTML = devQuickHtml(); }
        else if (curPanel === 'overview') renderOverview();
      }
    }
  }).catch(() => { _listAt = Date.now(); }).then(() => { _listPending = false; });
}
/* 第 206 步：立即强制刷新设备名单（删除 / 改名等写操作后 —— 清 8s 缓存再取一次，否则看起来像「操作无效」） */
function refreshSigninListNow() {
  _listAt = 0;
  refreshSigninList();
}
async function loadStatus(silent) {
  try {
    refreshSigninList();
    const [st, vn, sk, fw, cnt] = await Promise.all([
      api('/api/status'),
      api('/api/vnet').catch(() => null),
      api('/api/socks5/get').catch(() => null),
      api('/api/forward/list').catch(() => null),
      api('/api/decenter/getcounter', { method: 'POST', body: '0' }).catch(() => null)
    ]);
    statusData = st || {};
    // 第 180 步：C# `hook_counter`（`counter.list[机器ID]`）—— `{key: {mid: value}}` 反推成 `{mid: {key: value}}`
    const cm = {};
    if (cnt && cnt.List) {
      for (const k of Object.keys(cnt.List)) {
        const m = cnt.List[k] || {};
        for (const mid of Object.keys(m)) {
          if (!cm[mid]) cm[mid] = {};
          cm[mid][k] = m[mid];
        }
      }
    }
    statusData._counter = cm;
    // C# 管理端设备列表的数据：登录名单（缓存）+ 对端 TuntapInfo（网卡IP）+ socks5 列表 + 转发项
    statusData._list = _listCache;
    statusData._names = _listCache.map(x => ({
      machine_id: x.machine_id, machine_name: x.machine_name, online: !!x.connected
    }));
    statusData._vnet = vn || {};
    statusData._socks5 = (sk && sk.List) ? sk.List : {};
    statusData._fwd = (fw && fw.list) ? fw.list : [];
    // 第 181 步：C# `wlist.js` 的 `wlistList({Key:'Relay', Value: 同组机器ID[]})` → `hook_wlist`（中继白名单）
    let wl = null;
    if (_listCache.length) {
      wl = await api('/api/wlist/list', {
        method: 'POST',
        body: JSON.stringify({ Key: 'Relay', Value: _listCache.map(x => x.machine_id) }),
      }).catch(() => null);
    }
    statusData._wlist = (wl && !wl.ok) ? wl : {};
    renderHeader();
    if (curPanel === 'overview') renderOverview();
    if (curPanel === 'connect') renderConnect();
    if (curPanel === 'socks5') { renderSocks5(); const el = $('sk-state'); if (el) el.innerHTML = socks5StateHtml(); }
  } catch (e) {
    if (!silent) toast('加载状态失败：' + (e && e.message ? e.message : e), 'error');
  }
}
function renderHeader() {
  const s = statusData || {};
  $('status-dot-header').className = 'dot ' + (s.connected ? 'on' : 'off');
  $('header-meta').textContent = (s.machine_id ? ('本机 ' + s.machine_id + ' · ') : '')
    + (s.connected ? ('已连接 ' + (s.server || '')) : '未连接信令')
    + ' · 程序 v' + (s.app_version || '?') + ' · 协议 ' + (s.protocol_version || '?');
}
/* 第 176 步：C# 面板 `tunnel/tunnel.js:88-95` 的 NAT 字符串解析（`Nat` 形如 `映射/过滤/地址-成功率`） */
function natParse(nat) {
  const arr = String(nat || '').split('-');
  const arr1 = String(arr[0] || '').split('/');
  const n = parseInt(arr[1] || '0', 10) || 0;
  const text = 'RFC 5780\n映射类型 : ' + (arr1[0] || 'Unknown')
    + '\n过滤类型 : ' + (arr1[1] || 'Unknown')
    + '\n地址类型 : ' + (arr1[2] || '')
    + '\n成功几率 : ' + n + '%';
  return { n: n, text: text };
}
/* 第 182 步：C# `tunnel/Tunnel.vue` 的 `imgMap`（ISP → 本地 svg）；离线面板没有那些 svg → 用短字徽标代替 */
function ispLabel(isp) {
  const s = String(isp || '').toLowerCase();
  if (!s) return '';
  const map = [
    ['china telecom', '电信'], ['chinanet', '电信'], ['china169', '电信'],
    ['china unicom', '联通'], ['china mobile', '移动'],
    ['huawei', '华为'], ['amazon', 'AWS'], ['aliyun', '阿里'], ['alibaba', '阿里'],
    ['jdcom', '京东'], ['cloudflare', 'CF'],
  ];
  for (const [k, v] of map) { if (s.indexOf(k) >= 0) return v; }
  return '';
}
function renderOverview() {
  // 对齐 C# 管理端「设备列表」：设备名 | 版本 | 网络 | 网卡IP | 代理转发 | 显示项 | 操作
  const s = statusData || {};
  const conns = s.connections || [];
  const list = s._list || [];
  const vn = s._vnet || {};
  const peerInfos = vn.peer_infos || {};
  const delays = vn.delays || {};
  const socksList = s._socks5 || {};
  const myFwd = (s._fwd || []).filter(i => !i.machine_id || i.machine_id === s.machine_id).length;
  const online = list.filter(n => n.connected).length;
  let html = '';
  if (!s.connected) {
    html += `<div class="card mb-16" style="border-color:#f59e0b">
      <div class="section-title" style="color:#f59e0b">⚠ 尚未连接信令服务（当前尝试 ${esc(s.server || '')}）</div>
      <div class="muted">若服务端在其它机器（或改了端口）：到「⚙ 配置」页把「信令服务器地址」和「控制端口」填对 → 点「保存配置」<b>立即热重连，不用重启程序</b>（面板每 10s 也会自动重试登录，服务端起来后自动连上）。</div>
    </div>`;
  }
  html += `
  <div class="stats-grid mb-16">
    <div class="stat"><div class="stat-val ${s.connected ? 'ok-txt' : 'bad-txt'}">${s.connected ? '已连接' : '未连接'}</div><div class="stat-lbl">信令服务</div></div>
    <div class="stat"><div class="stat-val">${online} / ${list.length}</div><div class="stat-lbl">在线设备 / 同组</div></div>
    <div class="stat"><div class="stat-val">${conns.length}</div><div class="stat-lbl">隧道连接</div></div>
    <div class="stat"><div class="stat-val ip mono">${esc(vn.vip || '未配')}${vn.vip && vn.prefix ? '/' + vn.prefix : ''}</div><div class="stat-lbl">本机虚拟 IP</div></div>
  </div>`;

  html += '<div class="card"><div class="section-title">设备列表（同组，点单元格即可配置对应项）</div>';
  if (!list.length) {
    html += '<div class="empty-state"><div class="empty-icon">👥</div>名单为空（未登录信令或无同组设备）</div>';
  } else {
    let maxVer = '';
    for (const n of list) { if (n.version && n.version > maxVer) maxVer = n.version; }
    html += '<table class="csl-table"><tr><th>设备名</th><th>版本</th><th>网络</th><th>网卡IP</th><th>代理转发</th><th>显示项</th><th style="text-align:right">操作</th></tr>';
    for (const n of list) {
      const me = n.machine_id === s.machine_id;
      const pi = peerInfos[n.machine_id] || null;
      const conn = conns.find(c => c.peer === n.machine_id);
      // 本机自己的 Socks5Info 不在 `/api/socks5/get`（decenter 同步排除自己，C# 同口径）→ 用 `/api/status` 的 socks5_own
      const sk = socksList[n.machine_id] || (me ? (s.socks5_own || null) : null);
      const delay = delays[n.machine_id];
      const idq = esc(n.machine_id);
      const name = (n.machine_name || '').trim() || n.machine_id;
      // 设备名（点击 → 改名）
      const devCell = `<div class="csl-cell" title="点击改名" onclick="renameDevice('${idq}')">`
        + `<div class="svc-name">${esc(name)}${me ? ' <span class="csl-tip">本机 ★</span>' : ''}</div>`
        + `<div class="csl-sub mono" style="font-size:11px">${idq}</div></div>`;
      // 版本（旧于最高版本标红）
      // 第 208 步：版本列 = 协议版本（C# `VersionHelper.Version` v2.0.22）+ 程序版本（登录 args 的 `appver`，0.1.31）
      const appver = (n.args && n.args.appver) || '';
      const verCell = `<span class="csl-ver${(maxVer && n.version && n.version !== maxVer) ? ' bad' : ''}">${esc(n.version || '')}</span>`
        + (appver ? `<div class="csl-sub mono" style="font-size:11px" title="程序版本">${esc(appver)}</div>` : '');
      // 网络（照 C# `tunnel/Tunnel.vue`：ISP / NAT 成功率% / 网关层级 `RouteLevel+RouteLevelPlus`；点击 → 打洞/连接弹窗）
      const ti = (s.tunnel_infos || {})[n.machine_id] || null;
      const tiNet = (ti && ti.Net) ? ti.Net : null;
      const nat = natParse(tiNet ? tiNet.Nat : '');
      const natCls = nat.n >= 50 ? 'green' : (nat.n > 0 ? 'yellow' : 'red');
      const rlTxt = ti ? String((ti.RouteLevel || 0) + '+' + (ti.RouteLevelPlus || 0)) : '';
      const rlCls = (ti && ti.NeedReboot) ? ' yellow' : '';
      const ispTxt = (tiNet && tiNet.Isp) ? tiNet.Isp : '';
      const ispBadge = ispLabel(ispTxt);
      // 第 180 步：C# `tunnel/Tunnel.vue` 的国家旗（离线面板用 emoji 国旗，不用 unpkg svg）
      const cc = ((tiNet && tiNet.CountryCode) || '').toUpperCase();
      const flag = (cc.length === 2)
        ? String.fromCodePoint(0x1F1E6 + cc.charCodeAt(0) - 65, 0x1F1E6 + cc.charCodeAt(1) - 65)
        : '';
      // 第 180 步：C# `hook_counter['upnp-*']`（`upnp-w` 公网 IP / `upnp-d` 设备 / `upnp-l` 本地映射 / `upnp-r` 远端映射）
      const ctr = (s._counter || {})[n.machine_id] || {};
      const upw = ctr['upnp-w'] || 0, upd = ctr['upnp-d'] || 0, upl = ctr['upnp-l'] || 0, upr = ctr['upnp-r'] || 0;
      const upCls = (upw > 0 && upd > 0) ? ' green' : ((upw > 0 || upd > 0) ? ' yellow' : '');
      const upTitle = 'UPnP\n1、公网IP(upnp-w) : ' + upw + (upw > 0 ? ' ✅' : ' ❌')
        + '\n2、设备(upnp-d) : ' + upd + (upd > 0 ? ' ✅' : ' ❌')
        + '\n3、本地映射(upnp-l) : ' + upl + (upl > 0 ? ' ✅' : ' ❌')
        + '\n4、远端映射(upnp-r) : ' + upr + (upr > 0 ? ' ✅' : ' ❌');
      const netCell = `<div class="csl-cell" title="点击进入打洞/连接" onclick="openDevice('${idq}','connect')">`
        + (n.connected ? '<div class="csl-sub"><span class="csl-dot"></span>在线</div>' : '<div class="csl-sub"><span class="csl-dot off"></span>离线</div>')
        + (ti ? ('<div class="csl-net">'
            + (flag ? `<span title="${esc(cc)}">${flag}</span>` : '')
            + `<span class="csl-nat ${natCls}" title="${esc(nat.text)}">${nat.n}%</span>`
            + `<span class="csl-rl${rlCls}" title="${esc(((ti.Net && ti.Net.City) || '') + (ti.Mesh && ti.Mesh.Enabled ? ' · 节点中继已启用' : ''))}">${esc(rlTxt)}</span>`
            + `<span class="csl-upnp${upCls}" title="${esc(upTitle)}">${upl}-${upr}</span>`
            + (ispTxt ? `<span class="csl-sub">${ispBadge ? `<span class="csl-isp">${esc(ispBadge)}</span>` : ''}${esc(ispTxt)}</span>` : '')
            + '</div>')
          : `<div class="csl-sub">—${flag ? ' ' + flag : ''}</div>`)
        + '</div>';
      // 网卡IP（点击 → 「配置本组的网络」弹窗，照 C#）
      let ip = '';
      if (me) {
        ip = vn.vip ? (vn.vip + (vn.prefix ? '/' + vn.prefix : '')) : '';
      } else if (pi && pi.ip && pi.ip !== '0.0.0.0') {
        ip = pi.ip + '/' + (pi.prefix_length || 24);
      } else if (vn.peers) {
        for (const k of Object.keys(vn.peers)) { if (vn.peers[k] === n.machine_id) { ip = k; break; } }
      }
      // 网卡IP（照 C#：绿点 = 已与该对端建立 P2P 打洞隧道；点绿点 → 「与[x]的链接」窗口；点 IP → 配置本组的网络）
      const p2p = !!(conn && (conn.type === 0 || conn.type === undefined));
      // 第 188 步：对端上报的 `TuntapInfo.Status` 不含 Running → 对端虚拟网卡没运行（`own_tuntap_info` 已按真实设备状态上报）
      const peerNicDown = !me && pi ? ((Number(pi.status) & 2) !== 2) : false;
      const delayTitle = '虚拟网卡 ICMP 延迟（C# TuntapPingTransfer：每 30s 一轮，ping 对端虚拟 IP，500ms 超时）\n'
        + '「ICMP 不通」= 对端虚拟 IP 没回 ICMP（对端虚拟网卡没运行 / 系统防火墙拦了 ICMP），不是打洞或隧道不通；\n'
        + '隧道级延迟（3s 一轮 PING/PONG）看左侧绿点弹窗「与[x]的链接」';
      // 第 197 步：**本机这一行不显示 ICMP 延迟**（ping 自己恒 0ms 没意义；后端仍照 C# `TuntapPingTransfer` 含自己，
      // 只是这一列不展示；对端的「ICMP 不通 / Nms」保留）
      let ipDelay = '';
      if (me) {
        ipDelay = '';
      } else if (peerNicDown) {
        ipDelay = `<div class="csl-sub" title="对端 TuntapInfo.Status 不含 Running：对端虚拟网卡没在运行（不做 ICMP 延迟测试）；打洞/隧道状态看左侧绿点">对端网卡未运行</div>`;
      } else if (delay !== undefined && delay !== null) {
        // 第 201 步：「ICMP 不通」把本机到该对端的隧道状态一起写进 tooltip（区分「没隧道」与「隧道在但对端没回 ICMP」）
        const linkTxt = p2p ? '本机到该对端：隧道在（P2P）' : (conn ? '本机到该对端：隧道在中继' : '本机到该对端：暂无隧道');
        const badHint = delay < 0
          ? '\n' + linkTxt + (conn ? ' → 对端没回 ICMP：对端防火墙未放行（对端 agent 需管理员，且 0.1.19+ 才写规则）/ 对端虚拟网卡没运行 / 对端版本旧' : ' → 先让打洞/连接建立起来')
          : '';
        ipDelay = `<div class="csl-ms${delay < 0 ? ' bad' : ''}" title="${esc(delayTitle + badHint)}">${delay < 0 ? 'ICMP 不通' : delay + 'ms'}</div>`;
      }
      // 第 194 步：本机虚拟网段冲突（本机别的网卡占同一网段，如 C# 版 linker 的 `linker` 网卡）→ 面板提示
      let conflictWarn = '';
      if (me && vn.conflicts && vn.conflicts.length) {
        conflictWarn = `<div class="csl-ms bad" title="${esc('虚拟网段冲突：本机网卡 ' + vn.conflicts.join('、') + ' 与虚拟网卡同网段（如同一台机器上同时跑着 C# 版 linker）。路由/ARP 冲突 → 对端 ping 全超时（ICMP 不通）。请停掉另一套客户端，或在「配置本组的网络」里改网段')}">⚠ 网段冲突</div>`;
      }
      const ipCell = `<div style="display:flex;align-items:center;gap:4px">`
        + `<span class="csl-dot csl-dot-btn${p2p ? '' : ' off'}" title="${p2p ? 'P2P 打洞成功：点击查看与 ' + esc(name) + ' 的链接' : '暂无隧道连接（点击查看链接）'}" onclick="openConnDialog('${idq}')"></span>`
        + (ip ? `<span class="csl-ip csl-ipclick" title="点击配置本组的网络" onclick="openNetDialog()">${esc(ip)}</span>`
              : '<span class="csl-sub csl-ipclick" title="点击配置本组的网络" onclick="openNetDialog()">—</span>')
        + '</div>'
        + ipDelay
        + conflictWarn;
      // 代理转发（点击 → SOCKS5 弹窗）
      const skOn = !!(sk && sk.Status === 2);
      let skInner = '';
      if (sk && sk.Port) {
        const host = (sk.Wan && sk.Wan !== '0.0.0.0') ? sk.Wan : (n.ip ? String(n.ip).split(':')[0] : '');
        skInner = `<span class="mono csl-sub">socks5://${esc(host)}:${sk.Port}</span><span class="csl-tgl${skOn ? ' on' : ''}"><i></i></span>`;
      } else skInner = '<span class="csl-sub">点击配置…</span>';
      const skCell = `<div class="csl-cell" title="点击配置 SOCKS5 代理转发" onclick="openDevice('${idq}','socks5')">${skInner}</div>`;
      // 显示项（点击 → 端口转发弹窗）
      const fcount = me ? myFwd : (pi ? (pi.forwards || 0) : 0);
      // 第 181 步：C# `wlist/Device.vue` 的 `hook_wlist`（`list['m_'+MachineId]` → 第一个值：<0 禁止 / ==0 不限 / >0 限速）
      const wlGroup = (s._wlist || {})['m_' + n.machine_id] || null;
      let wlTxt = '', wlCls = '';
      if (wlGroup) {
        const vals = Object.keys(wlGroup).map(k => wlGroup[k]);
        const v = vals.length ? Number(vals[0]) : 0;
        if (v < 0) { wlTxt = '中继禁止'; wlCls = ' bad'; }
        else if (v === 0) { wlTxt = '中继不限'; wlCls = ' ok'; }
        else { wlTxt = '中继限速 ' + v + 'Mbps'; wlCls = ' ok'; }
      }
      const fwdCell = `<div class="csl-cell" title="点击进入端口转发" onclick="openDevice('${idq}','forward')">`
        + `<div class="csl-sub">端口转发(${fcount})</div><div class="csl-sub">内网穿透(—)</div>`
        + (wlTxt ? `<div class="csl-wl${wlCls}" title="中继白名单（C# hook_wlist）：${esc(wlTxt)}">${esc(wlTxt)}</div>` : '')
        + '</div>';
      const ops = `<button class="csl-op" onclick="toggleOpMenu(event,'${idq}')">操作 ▾</button>`;
      html += `<tr><td>${devCell}</td><td>${verCell}</td><td>${netCell}</td><td>${ipCell}</td><td>${skCell}</td><td>${fwdCell}</td><td style="text-align:right">${ops}</td></tr>`;
    }
    html += '</table>';
  }
  html += '</div>';

  html += '<div class="card"><div class="section-title">当前隧道连接（点对端打洞成功后出现）</div>';
  if (!conns.length) html += '<div class="empty-state"><div class="empty-icon">🔗</div>暂无隧道连接：在设备列表点「打洞」或到「打洞连接」页输入对端机 ID</div>';
  else {
    html += '<table class="svc-table"><tr><th>对端</th><th>传输</th><th>协议</th><th>对端地址</th><th>KCP / FEC</th></tr>';
    for (const c of conns) {
      html += `<tr><td class="svc-name">${esc(c.peer)}</td><td>${esc(c.transport || '')}</td><td>${esc(c.protocol || '')}</td>`
        + `<td class="mono">${esc(c.remote_addr || '')}</td><td>${c.kcp ? 'KCP ' : ''}${c.fec ? 'FEC' : ''}${(!c.kcp && !c.fec) ? '—' : ''}</td></tr>`;
    }
    html += '</table>';
  }
  html += '</div>';
  $('panel-overview').innerHTML = html;
}

/* 设备列表操作：改名（C# SignInApiController.SetName → /api/signin/setname）、设为默认中继（relay syncdefault） */
async function renameDevice(id) {
  const cur = ((statusData._list || []).find(n => n.machine_id === id) || {}).machine_name || '';
  const v = await dlgPrompt('修改设备名', '输入新的设备名称（对方在线时由服务端转发 4 SetNameForward → 3 SetName）：', { value: cur, placeholder: '设备名' });
  if (v === null || v === undefined) return;
  const j = await api('/api/signin/setname', { method: 'POST', body: JSON.stringify({ id: id, name: (v || '').trim(), avatar: '' }) });
  if (j && j.ok) { toast('已改名', 'success'); refreshSigninListNow(); loadStatus(); }
  else { toast('改名失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
async function setDefaultRelay(id) {
  const j = await api('/api/relay/syncdefault', { method: 'POST', body: JSON.stringify({ Ids: [], Data: { Key: id, Value: 1 } }) });
  if (j && j.ok) { toast('已设为默认中继节点', 'success'); loadRelay(); }
  else { toast('设置失败：' + ((j && j.error) || '未知原因'), 'error'); }
}

/* ── 操作 ▾ 下拉菜单（照 C# 管理端：点「操作 ▾」弹菜单，不再直接开大面板）────────── */
let opMenuEl = null;
function closeOpMenu() { if (opMenuEl) { opMenuEl.remove(); opMenuEl = null; } }
function toggleOpMenu(ev, id) {
  if (ev && ev.stopPropagation) ev.stopPropagation();
  const same = opMenuEl && opMenuEl.dataset.for === id;
  closeOpMenu();
  if (same) return;
  const dev = ((statusData && statusData._list) || []).find(n => n.machine_id === id) || {};
  const me = id === ((statusData || {}).machine_id || '');
  const q = s => String(s == null ? '' : s).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
  const iq = q(id);
  const items = [
    { t: '🔗 打洞连接', f: `openDevice('${iq}','connect')` },
    { t: '🔀 端口转发', f: `openDevice('${iq}','forward')` },
    { t: '🧦 SOCKS5', f: `openDevice('${iq}','socks5')` },
    { t: '🕸 虚拟网卡', f: `openDevice('${iq}','vnet')` },
    { t: '🚪 端口映射', f: `openDevice('${iq}','portmap')` },
    { t: '🛰 中继节点', f: `openDevice('${iq}','relay')` },
    { t: '📈 流量统计', f: `openDevice('${iq}','flow')` },
    { sep: true },
    { t: '🖧 与它的链接', f: `openConnDialog('${iq}')` },
    { t: '✏ 改名', f: `renameDevice('${iq}')` }
  ];
  if (!me) items.push({ t: '🗑 删除（移出名单）', danger: true, f: `delDevice('${iq}','${q(((dev.machine_name || '').trim()) || id)}')` });
  const el = document.createElement('div');
  el.className = 'op-menu';
  el.dataset.for = id;
  el.innerHTML = items.map(it => it.sep ? '<div class="op-sep"></div>'
    : `<div class="op-item${it.danger ? ' danger' : ''}">${it.t}</div>`).join('');
  const nodes = el.querySelectorAll('.op-item');
  let k = 0;
  for (const it of items) {
    if (it.sep) continue;
    const node = nodes[k++];
    if (node) node.addEventListener('click', () => { closeOpMenu(); try { (new Function(it.f))(); } catch (e) { toast('操作失败：' + e.message, 'error'); } });
  }
  document.body.appendChild(el);
  const r = (ev && ev.currentTarget && ev.currentTarget.getBoundingClientRect) ? ev.currentTarget.getBoundingClientRect() : { right: 240, bottom: 120, top: 100 };
  const w = el.offsetWidth, h = el.offsetHeight;
  let left = Math.min(r.right - w, window.innerWidth - w - 8); if (left < 8) left = 8;
  let top = r.bottom + 4; if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 4);
  el.style.left = left + 'px';
  el.style.top = top + 'px';
  opMenuEl = el;
}
async function delDevice(id, name) {
  const ok = await dlgConfirm('删除设备', '确定把「' + name + '」从登录名单里删除？（服务端 2 Delete：删记录与在线表）', '删除', true);
  if (!ok) return;
  const j = await api('/api/signin/delete', { method: 'POST', body: JSON.stringify({ machine_id: id }) });
  if (j && j.ok) {
    toast('已删除（移出名单）', 'success');
    // 第 206 步：删除后**立即**刷设备名单（原来要等 8s 缓存过期，看上去像「删除无效」）
    refreshSigninListNow();
    loadStatus();
  }
  else { toast('删除失败：' + ((j && j.error) || '未知原因'), 'error'); }
}

/* ── 与[x]的链接（照 C# 管理端：点网卡IP 左侧绿点打开；列：目标/服务器·事务·协议·延迟·通信·中继节点·操作）── */
const connCtx = { open: false, peer: '', prev: {}, timer: null, tick: 0 };
const CONN_TXN = { tuntap: '虚拟网卡', forward: '端口转发', socks5: '代理转发', '': '打洞连接', default: '打洞连接' };
const CONN_TYPES = { 0: '打洞', 1: '中继', 2: '节点' };
function fmtRate(bps) {
  if (!isFinite(bps) || bps < 0) bps = 0;
  if (bps < 1024) return bps.toFixed(2) + 'B/s';
  if (bps < 1024 * 1024) return (bps / 1024).toFixed(2) + 'KB/s';
  return (bps / 1024 / 1024).toFixed(2) + 'MB/s';
}
function connKeyOf(c) { return [c.peer, c.transaction_id || '', c.transport || '', c.remote_addr || ''].join('|'); }
function connRates(c, now) {
  const k = connKeyOf(c);
  const cur = { t: now, tx: Number(c.tx_bytes || 0), rx: Number(c.rx_bytes || 0) };
  const old = connCtx.prev[k];
  connCtx.prev[k] = cur;
  if (!old) return { up: 0, down: 0 };
  const dt = Math.max(0.2, (now - old.t) / 1000);
  return { up: Math.max(0, (cur.tx - old.tx) / dt), down: Math.max(0, (cur.rx - old.rx) / dt) };
}
function openConnDialog(peer) {
  closeOpMenu();
  connCtx.open = true; connCtx.peer = peer; connCtx.prev = {}; connCtx.tick = 0;
  const dev = ((statusData && statusData._list) || []).find(n => n.machine_id === peer) || {};
  const name = ((dev.machine_name || '').trim()) || peer;
  $('conn-title').textContent = '与[' + name + ']的链接';
  renderConnDialog();
  $('conn-overlay').classList.remove('hidden');
  if (!connCtx.timer) {
    connCtx.timer = setInterval(async () => {
      if (!connCtx.open || document.hidden) return;
      try {
        // 第 187 步：每 3 轮顺便拉一次 /api/vnet（延迟回退用）；连接行每秒刷
        const [st, vn] = await Promise.all([
          api('/api/status'),
          (connCtx.tick++ % 3 === 0) ? api('/api/vnet').catch(() => null) : Promise.resolve(null),
        ]);
        if (st && typeof st === 'object') statusData = Object.assign({}, statusData || {}, st);
        if (vn && typeof vn === 'object') statusData._vnet = vn;
      } catch (e) { }
      if (connCtx.open) renderConnDialog();
    }, 1000);
  }
}
function closeConnDialog() {
  connCtx.open = false; connCtx.peer = ''; connCtx.prev = {};
  if (connCtx.timer) { clearInterval(connCtx.timer); connCtx.timer = null; }
  const el = $('conn-overlay');
  if (el) el.classList.add('hidden');
}
function renderConnDialog() {
  const body = $('conn-body');
  if (!body) return;
  const s = statusData || {};
  const conns = (s.connections || []).filter(c => c.peer === connCtx.peer);
  const delay = (((s._vnet || {}).delays) || {})[connCtx.peer];
  if (!conns.length) {
    body.innerHTML = '<tr><td colspan="7" class="conn-empty">暂无隧道连接（P2P 打洞成功后这里会出现）</td></tr>';
    return;
  }
  const now = Date.now();
  const pq = s => String(s == null ? '' : s).replace(/'/g, "\\'");
  let html = '';
  for (const c of conns) {
    const r = connRates(c, now);
    const txnKey = (c.transaction_id || '').trim();
    const txn = CONN_TXN[txnKey] || txnKey || '打洞连接';
    const t = (c.type === undefined || c.type === null) ? -1 : Number(c.type);
    // 第 187 步：把「打洞成功 / 走中继 / 节点中继」直接写清楚（三色照 C# `ConnectionShow.vue` 的 p2p/relay/mesh）
    const typeName = t === 0 ? '打洞成功（P2P 直连）'
      : (t === 1 ? '中继（经中继节点）'
      : (t === 2 ? '节点中继（Mesh）' : (CONN_TYPES[t] || '未知')));
    const typeCls = t === 0 ? 'conn-ok' : (t === 1 ? 'conn-relay' : (t === 2 ? 'conn-mesh' : 'conn-dim'));
    // 延迟：优先用隧道级 PING/PONG（C# `ITunnelConnection.Delay`，3s 一次）；没值时回退虚拟网卡 ICMP 延迟
    const cd = Number(c.delay);
    let d = '—', dcls = '';
    if (Number.isFinite(cd) && cd >= 0) { d = cd + 'ms'; }
    else if (delay !== undefined && delay !== null) {
      if (delay >= 0) { d = delay + 'ms'; } else { d = 'ICMP 不通'; dcls = 'conn-bad'; }
    }
    // 中继节点：当前实际走的通道（不再只是按钮）
    const relayNow = t === 1 ? '当前：经中继节点转发'
      : (t === 2 ? '当前：经节点中继（Mesh）' : '当前：直连（未走中继）');
    html += `<tr>`
      + `<td><div class="${t === 0 ? 'conn-ok' : ''}"><p class="mono">${esc(c.remote_addr || '')}</p><p class="conn-dim">ssl : ${c.ssl ? 'true' : 'false'}</p></div></td>`
      + `<td>${esc(txn)}</td>`
      + `<td><p class="mono">${esc(c.transport || '')}(${esc(String(c.protocol || '').toLowerCase())})</p><p class="${typeCls}">${esc(typeName)}</p></td>`
      + `<td class="${dcls}" title="隧道级 PING/PONG 往返（C# ITunnelConnection.Delay，每 3s 一次）；没测到时回退虚拟网卡 ICMP 延迟">${esc(d)}</td>`
      + `<td title="只统计走这条隧道的流量（虚拟网卡/端口转发/代理）；两机之间没有通信时永远是 0.00B/s"><p>up : ${fmtRate(r.up)}</p><p>down : ${fmtRate(r.down)}</p></td>`
      + `<td><p>${esc(relayNow)}</p><p>打洞 : <span class="conn-link" onclick="doConnect('${esc(connCtx.peer)}')">尝试打洞</span></p></td>`
      + `<td><button class="conn-del" title="确定关闭此连接?" onclick="removeTunnel('${esc(connCtx.peer)}','${pq(txnKey)}')">🗑</button></td>`
      + `</tr>`;
  }
  body.innerHTML = html;
}
async function removeTunnel(peer, txn) {
  const ok = await dlgConfirm('关闭连接', '确定关闭此连接?', '确认', true);
  if (!ok) return;
  const j = await api('/api/tunnel/remove', { method: 'POST', body: JSON.stringify({ peer: peer, transaction_id: txn || '' }) });
  if (j && j.ok) { toast('已关闭连接', 'success'); renderConnDialog(); }
  else { toast('关闭失败：' + ((j && j.error) || '未知原因'), 'error'); }
}

/* ── 设备操作弹窗（参考 C# 管理端行内「操作」弹窗：子页签在弹窗内切换，不占导航） ── */
const devCtx = { open: false, peer: '', tab: '' };
const DEV_TABS = [
  { k: 'connect', label: '🔗 打洞连接' },
  { k: 'forward', label: '🔀 端口转发' },
  { k: 'socks5', label: '🧦 SOCKS5' },
  { k: 'vnet', label: '🕸 虚拟网卡' },
  { k: 'portmap', label: '🚪 端口映射' },
  { k: 'relay', label: '🛰 中继节点' },
  { k: 'flow', label: '📈 流量统计' }
];
function openDevice(id, tab) {
  devCtx.open = true; devCtx.peer = id || '';
  const dev = ((statusData && statusData._list) || []).find(n => n.machine_id === id) || {};
  $('dev-title').textContent = '操作 · ' + (((dev.machine_name || '').trim()) || id || '设备');
  $('dev-overlay').classList.remove('hidden');
  switchDevTab(tab || 'connect');
}

/* ── 配置本组的网络（照 C# 管理端弹窗：点设备行「网卡IP」格打开）─────────── */
function ip4ToU32(s) {
  const p = String(s == null ? '' : s).trim().split('.');
  if (p.length !== 4) return null;
  let v = 0;
  for (const x of p) {
    if (!/^\d{1,3}$/.test(x)) return null;
    const n = Number(x); if (n > 255) return null;
    v = v * 256 + n;
  }
  return v >>> 0;
}
function u32ToIp4(v) { return [24, 16, 8, 0].map(sh => (v >>> sh) & 255).join('.'); }
function netCalc() {
  const ipv = ip4ToU32($('net-prefix').value);
  const plen = Number($('net-plen').value || 0);
  const ids = ['net-v-network', 'net-v-gw', 'net-v-first', 'net-v-last', 'net-v-bcast', 'net-v-count'];
  if (ipv === null || !(plen >= 16 && plen <= 31)) { ids.forEach(x => { const el = $(x); if (el) el.textContent = '—'; }); return null; }
  const mask = plen === 0 ? 0 : (0xFFFFFFFF << (32 - plen)) >>> 0;
  const network = (ipv & mask) >>> 0;
  const bcast = (network | (~mask >>> 0)) >>> 0;
  const gw = (network + 1) >>> 0;
  const first = (network + 2) >>> 0;
  const last = bcast - 1;
  $('net-v-network').textContent = u32ToIp4(network);
  $('net-v-gw').textContent = u32ToIp4(gw);
  $('net-v-first').textContent = u32ToIp4(first);
  $('net-v-last').textContent = u32ToIp4(last);
  $('net-v-bcast').textContent = u32ToIp4(bcast);
  $('net-v-count').textContent = String(last - first + 1);
  return { network: network, gw: gw, prefix: plen };
}
function netReset() {
  const vn = (statusData && statusData._vnet) || {};
  let plen = Number(vn.prefix || 24);
  if (!(plen >= 16 && plen <= 31)) plen = 24;
  let base = '10.18.18.0';
  const v = ip4ToU32(vn.vip || '');
  if (v !== null) {
    const mask = (0xFFFFFFFF << (32 - plen)) >>> 0;
    base = u32ToIp4((v & mask) >>> 0);
  }
  $('net-prefix').value = base;
  $('net-plen').value = plen;
  netCalc();
}
function openNetDialog() {
  const vn = (statusData && statusData._vnet) || {};
  const me = (statusData && statusData.machine_id) || '';
  const pi = ((vn.peer_infos || {})[me]) || {};
  $('net-name').value = pi.name || (vn.device && vn.device.name) || '';
  netReset();
  $('net-overlay').classList.remove('hidden');
}
function closeNetDialog() { $('net-overlay').classList.add('hidden'); }
async function submitNetDialog() {
  const c = netCalc();
  if (!c) { toast('网络前缀或掩码非法（掩码 16~31）', 'error'); return; }
  const body = { ip: u32ToIp4(c.gw), prefix: c.prefix, name: ($('net-name').value || '').trim() };
  const j = await api('/api/lease/network', { method: 'POST', body: JSON.stringify(body) });
  if (j && j.ok) {
    // 第 196 步：改网段后服务端会重申请书 + 广播同组其它端重新申请 → 把新 VIP 一起提示并立即刷新
    const nv = j.vip ? ('，本机新虚拟 IP ' + j.vip + (j.prefix ? '/' + j.prefix : '')) : '';
    toast('本组网络已提交（网关 ' + body.ip + '/' + c.prefix + nv + '）', 'success');
    closeNetDialog();
    loadStatus();
  }
  else { toast('提交失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
function closeDevice() {
  const main = document.querySelector('main');
  const body = $('dev-body');
  while (body.firstChild) { const c = body.firstChild; if (c.classList) c.classList.remove('active'); main.appendChild(c); }
  $('dev-overlay').classList.add('hidden');
  devCtx.open = false; devCtx.peer = '';
  switchPanel('overview');
}
function renderDevTabs() {
  let html = '';
  for (const t of DEV_TABS) {
    html += `<button class="btn btn-ghost btn-sm${devCtx.tab === t.k ? ' active' : ''}" onclick="switchDevTab('${t.k}')">${t.label}</button>`;
  }
  $('dev-tabs').innerHTML = html;
}
function devQuickHtml() {
  const id = devCtx.peer || '';
  const me = id === ((statusData || {}).machine_id || '');
  const dev = ((statusData && statusData._list) || []).find(n => n.machine_id === id) || {};
  let h = '<span class="muted">当前设备：</span><span class="mono">' + esc(id || '（未选）') + '</span>';
  if (!me && dev.connected) h += ` <button class="btn btn-primary btn-sm" onclick="doConnect('${esc(id)}')">打洞</button>`;
  if (dev.connected) h += ` <button class="btn btn-ghost btn-sm" onclick="renameDevice('${esc(id)}')">改名</button>`;
  if (!me && id) h += ` <button class="btn btn-ghost btn-sm" onclick="setDefaultRelay('${esc(id)}')">设为默认中继</button>`;
  h += ' <span class="muted">（子页签为全局面板，尚未按设备过滤）</span>';
  return h;
}
document.addEventListener('keydown', function (e) {
  const dv = $('dev-overlay');
  const nv = $('net-overlay');
  const cv = $('conn-overlay');
  const dlg = $('dlg-overlay');
  if (dlg && !dlg.classList.contains('hidden')) return;
  if (e.key !== 'Escape') return;
  if (opMenuEl) { closeOpMenu(); return; }
  if (cv && !cv.classList.contains('hidden')) { closeConnDialog(); return; }
  if (nv && !nv.classList.contains('hidden')) { closeNetDialog(); return; }
  if (dv && !dv.classList.contains('hidden')) closeDevice();
});
document.addEventListener('click', function (e) {
  if (opMenuEl && !opMenuEl.contains(e.target)) closeOpMenu();
});

function switchDevTab(tab) {
  devCtx.tab = tab;
  const main = document.querySelector('main');
  const body = $('dev-body');
  // 把上个子页签的 panel 挪回 main，再把本次的要的 panel 挪进来
  while (body.firstChild) { const c = body.firstChild; if (c.classList) c.classList.remove('active'); main.appendChild(c); }
  const el = document.getElementById('panel-' + tab);
  if (el) { el.classList.add('active'); body.appendChild(el); }
  curPanel = tab;
  renderDevTabs();
  refreshDevTab();
}
function refreshDevTab() {
  if (!token || !devCtx.open) return;
  // 用户正在弹窗里的输入框/下拉输入时不重绘（否则 3s 一次会清掉正在输入的值，且感觉卡）
  const ae = document.activeElement;
  const body = $('dev-body');
  if (ae && body && body.contains(ae) && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName)) return;
  const q = $('dev-quick'); if (q) q.innerHTML = devQuickHtml();
  const tab = devCtx.tab;
  if (tab === 'connect' || tab === 'socks5') loadStatus(true);
  else if (tab === 'forward') loadForwards();
  else if (tab === 'vnet') loadVnet();
  else if (tab === 'portmap') renderPortmap();
  else if (tab === 'relay') loadRelay();
  else if (tab === 'flow') loadFlows();
}

/* ── 打洞连接 ──────────────────────────────────────────── */
function renderConnect() {
  const s = statusData || {};
  const conns = s.connections || [];
  let html = `
  <div class="card mb-16">
    <div class="section-title">发起打洞</div>
    <div class="toolbar">
      <input id="peer-id" type="text" placeholder="对端机 ID（如 B）">
      <button class="btn btn-primary" id="btn-connect" onclick="doConnect($('peer-id').value.trim())">发起打洞连接</button>
    </div>
    <div class="muted">会按传输项顺序尝试（UdpPortMap → TcpPortMap → UdpP2PNAT → TcpP2PNAT），失败时按配置回退服务端中继。</div>`;
  if (lastConnect) {
    html += `<div style="margin-top:12px">最近一次结果：<span class="${lastConnect.ok ? 'ok-txt' : 'bad-txt'}">`
      + `${lastConnect.ok ? ('成功 · ' + esc(lastConnect.connection.transport) + ' · ' + esc(lastConnect.connection.remote_addr)) : esc(lastConnect.error || '失败')}</span></div>`;
  }
  html += '</div>';
  html += '<div class="card"><div class="section-title">当前隧道连接</div>';
  if (!conns.length) html += '<div class="empty-state"><div class="empty-icon">🔗</div>暂无隧道连接</div>';
  else {
    html += '<table class="svc-table"><tr><th>对端</th><th>传输</th><th>协议</th><th>对端地址</th></tr>';
    for (const c of conns) {
      html += `<tr><td class="svc-name">${esc(c.peer)}</td><td>${esc(c.transport || '')}</td><td>${esc(c.protocol || '')}</td><td class="mono">${esc(c.remote_addr || '')}</td></tr>`;
    }
    html += '</table>';
  }
  html += '</div>';
  $('panel-connect').innerHTML = html;
}
async function doConnect(peer) {
  if (!peer) { toast('请输入对端机 ID', 'error'); return; }
  const btn = $('btn-connect');
  if (btn) { btn.disabled = true; btn.textContent = '正在打洞…'; }
  toast('正在与 ' + peer + ' 打洞，请稍候…');
  try {
    const j = await api('/api/connect', { method: 'POST', body: JSON.stringify({ to: peer }) });
    lastConnect = j;
    if (j && j.ok) { toast('打洞成功：' + j.connection.transport + ' ' + j.connection.remote_addr, 'success'); }
    else { toast('打洞失败：' + ((j && j.error) || '未知原因'), 'error'); }
  } catch (e) {
    lastConnect = { ok: false, error: (e && e.message) ? e.message : String(e) };
  }
  if (curPanel !== 'connect') {
    curPanel = 'connect';
    location.hash = 'connect';
    document.querySelectorAll('#nav-bar a').forEach(a => a.classList.toggle('active', a.dataset.panel === 'connect'));
    document.querySelectorAll('main .panel').forEach(p => p.classList.toggle('active', p.id === 'panel-connect'));
  }
  await loadStatus();
  renderConnect();
}

/* ── 端口转发 ──────────────────────────────────────────── */
async function loadForwards() {
  renderForward();
  const j = await api('/api/forward/list');
  if (curPanel !== 'forward') return;
  const list = (j && j.list) ? j.list : [];
  const box = $('fwd-list');
  if (!box) return;
  if (!list.length) { box.innerHTML = '<div class="empty-state"><div class="empty-icon">🔀</div>暂无转发规则</div>'; return; }
  let html = '<table class="svc-table"><tr><th>ID</th><th>对端</th><th>本机监听端口</th><th>目标</th><th>名称</th><th>状态</th><th style="text-align:right">操作</th></tr>';
  for (const f of list) {
    html += `<tr><td>${esc(f.Id)}</td><td class="svc-name">${esc(f.MachineId || f.MachineName || '')}</td>`
      + `<td class="mono">${esc(f.Port)}</td><td class="mono">${esc(f.TargetEP || '')}</td><td>${esc(f.Name || '')}</td>`
      + `<td>${f.Started ? '<span class="badge badge-green">运行中</span>' : '<span class="badge badge-gray">未启动</span>'}</td>`
      + `<td style="text-align:right"><button class="btn btn-danger btn-sm" onclick="fwdRemove(${esc(f.Id)}, '${esc(f.MachineId || '')}')">删除</button></td></tr>`;
  }
  html += '</table>';
  box.innerHTML = html;
}
function renderForward() {
  if ($('panel-forward').innerHTML) return;
  $('panel-forward').innerHTML = `
  <div class="card mb-16">
    <div class="section-title">新增转发规则</div>
    <div class="toolbar">
      <input id="fw-peer" type="text" placeholder="对端机 ID（本机规则留空）">
      <input id="fw-port" type="number" placeholder="本机监听端口">
      <input id="fw-target" type="text" placeholder="目标 IP:端口（对端侧）">
      <input id="fw-name" type="text" placeholder="名称（可选）">
      <button class="btn btn-primary" onclick="fwdAdd()">添加</button>
      <button class="btn btn-ghost" onclick="loadForwards()">刷新</button>
    </div>
    <div class="muted">添加后自动起监听（对端侧目标须可达）；删除为不可逆操作。</div>
  </div>
  <div class="card"><div class="section-title">转发规则（/api/forward/list）</div><div id="fwd-list"><div class="muted">加载中…</div></div></div>`;
}
async function fwdAdd() {
  const peer = ($('fw-peer').value || '').trim();
  const port = Number(($('fw-port').value || '0'));
  const target = ($('fw-target').value || '').trim();
  const name = ($('fw-name').value || '').trim();
  if (!port || port < 1 || port > 65535) { toast('请输入 1-65535 的监听端口', 'error'); return; }
  if (!/^\d+\.\d+\.\d+\.\d+:\d+$/.test(target)) { toast('目标须为 IPv4:端口', 'error'); return; }
  const body = {
    machine_id: peer, MachineId: peer, MachineName: peer, Name: name || ('fwd-' + port),
    Port: port, TargetEP: target, Started: true, BufferSize: 3, BindIPAddress: '0.0.0.0'
  };
  const j = await api('/api/forward/add', { method: 'POST', body: JSON.stringify(body) });
  if (j && j.ok) { toast('已添加转发规则', 'success'); loadForwards(); }
  else { toast('添加失败：' + ((j && j.error) || (j && j.ok === false ? '被拒绝（见服务端日志）' : '未知原因')), 'error'); }
}
async function fwdRemove(id, machineId) {
  const ok = await dlgConfirm('删除转发规则', '确定删除规则 #' + id + '（对端 ' + (machineId || '本机') + '）吗？删除后本机监听会停止。', '删除', true);
  if (!ok) return;
  const j = await api('/api/forward/remove', { method: 'POST', body: JSON.stringify({ machine_id: machineId || '', Id: id }) });
  if (j && j.ok) { toast('已删除', 'success'); loadForwards(); }
  else { toast('删除失败：' + ((j && j.error) || '未知原因'), 'error'); }
}

/* ── SOCKS5 ────────────────────────────────────────────── */
function renderSocks5() {
  if ($('panel-socks5').innerHTML) return;
  $('panel-socks5').innerHTML = `
  <div class="card mb-16">
    <div class="section-title">通过隧道启用 SOCKS5 代理</div>
    <div class="toolbar">
      <input id="sk-peer" type="text" placeholder="出口对端机 ID（如 B）">
      <input id="sk-port" type="number" value="1080" placeholder="本地端口">
      <button class="btn btn-primary" onclick="socksStart()">启用 SOCKS5</button>
    </div>
    <div class="muted">启用后本机 127.0.0.1:端口 走 SOCKS5，出口从对端机发出（会先确保 socks5 通道隧道）。</div>
  </div>
  <div class="card"><div class="section-title">当前 SOCKS5 状态</div><div id="sk-state"><div class="muted">加载中…</div></div></div>`;
}
async function socksStart() {
  const peer = ($('sk-peer').value || '').trim();
  const port = Number(($('sk-port').value || '0'));
  if (!peer) { toast('请输入出口对端机 ID', 'error'); return; }
  if (!port || port < 1 || port > 65535) { toast('请输入 1-65535 的端口', 'error'); return; }
  const j = await api('/api/socks5', { method: 'POST', body: JSON.stringify({ peer: peer, local_port: port }) });
  if (j && j.ok) { toast('SOCKS5 已启用 127.0.0.1:' + j.local_port + ' → ' + peer, 'success'); loadStatus(); }
  else { toast('启用失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
function socks5StateHtml() {
  const s = (statusData && statusData.socks5) || {};
  const ls = s.listeners || [], ps = s.peers || [];
  if (!ls.length) return '<div class="empty-state"><div class="empty-icon">🧦</div>没有运行中的 SOCKS5 监听</div>';
  return `<table class="svc-table"><tr><th>监听端口</th><th>活动连接</th><th>对端</th></tr>`
    + `<tr><td class="mono">${ls.map(esc).join(', ')}</td><td>${esc(s.active_streams || 0)}</td><td class="mono">${ps.map(esc).join(', ')}</td></tr></table>`;
}
// renderSocks5 会在 loadStatus 后刷新 #sk-state（见 loadStatus）

/* ── 虚拟网卡 ──────────────────────────────────────────── */
async function loadVnet() {
  renderVnet();
  const j = await api('/api/vnet');
  if (curPanel !== 'vnet' || !j) return;
  if ($('vn-vip')) {
    $('vn-vip').value = j.vip ? (j.vip + '/' + j.prefix) : '';
    $('vn-peers').value = Object.entries(j.peers || {}).map(([k, v]) => k + '=' + v).join(',');
  }
  const box = $('vn-state');
  if (!box) return;
  let html = '<table class="info-table">'
    + `<tr><td>本机虚拟 IP</td><td class="mono">${esc(j.vip ? (j.vip + '/' + j.prefix) : '（未配置）')}</td></tr>`
    + `<tr><td>虚拟网卡</td><td>${j.device ? ('<span class="badge badge-green">运行中</span> ' + esc(j.device.name || '')) : '<span class="badge badge-gray">未启动</span>'}</td></tr>`
    + `<tr><td>对端 VIP</td><td class="mono">${Object.entries(j.peers || {}).map(([k, v]) => esc(k + '=' + v)).join(' ') || '—'}</td></tr>`
    + '</table>';
  const routes = (j.routes || []).concat(j.lan_routes || []);
  if (routes.length) {
    html += '<div class="section-title" style="margin-top:12px">路由</div><table class="svc-table"><tr><th>网段</th><th>经对端</th></tr>';
    for (const r of routes) html += `<tr><td class="mono">${esc(r.cidr)}</td><td>${esc(r.peer)}</td></tr>`;
    html += '</table>';
  }
  const delays = j.delays || {};
  // 第 197 步：这张「对端延迟」表也只列对端（本机 ping 自己恒 0ms，不展示）
  const meDelays = (statusData && statusData.machine_id) || '';
  const dks = Object.keys(delays).filter((k) => k !== meDelays);
  if (dks.length) {
    html += '<div class="section-title" style="margin-top:12px">对端延迟</div><table class="svc-table"><tr><th>机 ID</th><th>延迟(ms)</th></tr>';
    for (const k of dks) html += `<tr><td class="mono">${esc(k)}</td><td>${delays[k] < 0 ? '<span class="bad-txt">不通</span>' : esc(delays[k])}</td></tr>`;
    html += '</table>';
  }
  box.innerHTML = html;
}
function renderVnet() {
  if ($('panel-vnet').innerHTML) return;
  $('panel-vnet').innerHTML = `
  <div class="card mb-16">
    <div class="section-title">虚拟组网配置</div>
    <div class="row-2">
      <div><div class="form-group"><label>本机虚拟 IP（如 10.0.0.1/24）</label><input id="vn-vip" type="text" placeholder="10.0.0.1/24"></div></div>
      <div><div class="form-group"><label>对端 VIP（如 10.0.0.2=B，多个逗号分隔）</label><input id="vn-peers" type="text" placeholder="10.0.0.2=B"></div></div>
    </div>
    <div class="toolbar">
      <button class="btn btn-primary" onclick="saveVnet()">保存虚拟组网</button>
      <button class="btn btn-secondary" onclick="vnetDevice(true)">启动虚拟网卡</button>
      <button class="btn btn-ghost" onclick="vnetDevice(false)">关闭虚拟网卡</button>
      <button class="btn btn-ghost" onclick="vnetPing()">Ping 对端</button>
      <button class="btn btn-ghost" onclick="loadVnet()">刷新</button>
    </div>
    <div class="muted">「启动虚拟网卡」需要系统已安装 wintun.dll（或 Linux /dev/net/tun）且以管理员身份运行。</div>
  </div>
  <div class="card"><div class="section-title">虚拟网卡状态</div><div id="vn-state"><div class="muted">加载中…</div></div></div>`;
}
function parsePeersText(t) {
  const o = {};
  (t || '').split(',').forEach(p => {
    const i = p.indexOf('=');
    if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  });
  return o;
}
async function saveVnet() {
  const vip = ($('vn-vip').value || '').trim();
  if (!vip) { toast('请填本机虚拟 IP', 'error'); return; }
  const j = await api('/api/vnet', { method: 'POST', body: JSON.stringify({ vip: vip, peers: parsePeersText($('vn-peers').value) }) });
  if (j && j.ok) { toast('虚拟组网已保存', 'success'); loadVnet(); }
  else { toast('保存失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
async function vnetDevice(start) {
  if (start) {
    const j = await api('/api/vnet/device', { method: 'POST', body: JSON.stringify({ kind: 'os', name: 'rlinker' }) });
    if (j && j.ok) toast('虚拟网卡已启动：' + ((j.device && j.device.name) || ''), 'success');
    else toast('启动失败：' + ((j && j.error) || '未知原因'), 'error');
  } else {
    const ok = await dlgConfirm('关闭虚拟网卡', '关闭后虚拟组网流量会中断，确定继续？', '关闭', true);
    if (!ok) return;
    const j = await api('/api/vnet/device/close', { method: 'POST', body: '{}' });
    toast(j && j.closed ? '虚拟网卡已关闭' : '没有运行中的虚拟网卡');
  }
  loadVnet();
}
async function vnetPing() {
  const j = await api('/api/tuntap/subscribeping', { method: 'POST', body: '{}' });
  if (j && j.ok) { toast('已发起对端延迟探测', 'success'); loadVnet(); }
  else toast('探测失败：' + ((j && j.error) || '未知原因'), 'error');
}

/* ── 端口映射 ──────────────────────────────────────────── */
function renderPortmap() {
  if ($('panel-portmap').innerHTML) return;
  $('panel-portmap').innerHTML = `
  <div class="card mb-16">
    <div class="section-title">UPnP IGD / NAT-PMP 端口映射</div>
    <div class="toolbar">
      <button class="btn btn-secondary" onclick="pmAct('discover')">扫描网关</button>
      <button class="btn btn-ghost" onclick="pmAct('list')">查看映射</button>
    </div>
    <div class="toolbar">
      <input id="pm-in" type="number" placeholder="内网端口">
      <input id="pm-out" type="number" placeholder="外网端口（留空=同内网）">
      <select id="pm-proto"><option value="udp">UDP</option><option value="tcp">TCP</option></select>
      <button class="btn btn-primary" onclick="pmAdd()">添加映射</button>
    </div>
    <div class="muted">用于让对端能主动连到本机（P2P 打洞更稳）；网关不支持时提示失败。</div>
  </div>
  <div class="card"><div class="section-title">结果</div><div id="pm-out-box"><div class="muted">点上面按钮</div></div></div>`;
}
async function pmAct(action, extra) {
  const body = Object.assign({ action: action }, extra || {});
  const j = await api('/api/portmap', { method: 'POST', body: JSON.stringify(body) });
  const box = $('pm-out-box');
  if (!box) return;
  if (!j) { box.innerHTML = '<div class="bad-txt">请求失败</div>'; return; }
  if (action === 'discover') {
    const ds = j.devices || [];
    if (!ds.length) { box.innerHTML = `<div class="muted">${esc(j.error || '没有发现 UPnP / NAT-PMP 网关')}</div>`; return; }
    box.innerHTML = '<table class="svc-table"><tr><th>类型</th><th>名称/型号</th><th>地址</th></tr>'
      + ds.map(d => `<tr><td>${esc(d.kind || '')}</td><td>${esc(d.name || d.model || '')}</td><td class="mono">${esc(d.addr || '')}</td></tr>`).join('')
      + '</table>';
  } else if (action === 'list') {
    const ms = j.mappings || [];
    if (!ms.length) { box.innerHTML = `<div class="muted">${esc(j.error || '网关上没有映射条目')}</div>`; return; }
    box.innerHTML = '<table class="svc-table"><tr><th>协议</th><th>内网</th><th>外网</th></tr>'
      + ms.map(m => `<tr><td>${esc(m.protocol || '')}</td><td class="mono">${esc(m.internal_port || '')}</td><td class="mono">${esc(m.external_port || '')}</td></tr>`).join('')
      + '</table>';
  } else {
    box.innerHTML = `<div class="muted">${esc(JSON.stringify(j))}</div>`;
  }
}
async function pmAdd() {
  const internal = Number(($('pm-in').value || '0'));
  const external = Number(($('pm-out').value || '0')) || internal;
  if (!internal) { toast('请填内网端口', 'error'); return; }
  const j = await api('/api/portmap', { method: 'POST', body: JSON.stringify({ action: 'add', protocol: $('pm-proto').value, internal_port: internal, external_port: external }) });
  const box = $('pm-out-box');
  if (j && j.ok) { toast('端口映射已添加', 'success'); if (box) box.innerHTML = '<div class="ok-txt">已添加：' + esc(String(internal)) + ' → ' + esc(String(external)) + '</div>'; }
  else {
    const errs = (j && j.errors && j.errors.length) ? j.errors.join('；') : ((j && j.error) || '未知原因');
    toast('添加失败：' + errs, 'error');
    if (box) box.innerHTML = '<div class="bad-txt">' + esc(errs) + '</div>';
  }
}

/* ── 中继节点 ──────────────────────────────────────────── */
function renderRelay() {
  if ($('panel-relay').innerHTML) return;
  $('panel-relay').innerHTML = `
  <div class="card mb-16">
    <div class="section-title">中继节点（/api/relay/subscribe 缓存表，含 ping 延迟）</div>
    <div class="toolbar">
      <button class="btn btn-ghost" onclick="loadRelay()">刷新</button>
      <button class="btn btn-secondary" onclick="relayImport()">导入节点（shareKey）</button>
      <button class="btn btn-ghost" onclick="relaySetDefault()">设为默认节点</button>
    </div>
    <div id="rl-nodes"><div class="muted">加载中…</div></div>
  </div>
  <div class="card"><div class="section-title">默认中继节点（RelayDefault 同步）</div><div id="rl-default" class="muted">—</div></div>`;
}
async function loadRelay() {
  renderRelay();
  const [sub, def] = await Promise.all([api('/api/relay/subscribe'), api('/api/relay/getdefault')]);
  const box = $('rl-nodes');
  if (box) {
    const ns = (sub && sub.nodes) || [];
    if (!ns.length) box.innerHTML = '<div class="empty-state"><div class="empty-icon">🛰</div>暂无中继节点（可导入节点 shareKey，或由主控编排）</div>';
    else {
      box.innerHTML = '<table class="svc-table"><tr><th>节点 ID</th><th>名称</th><th>地址</th><th>协议</th><th>延迟(ms)</th><th style="text-align:right">操作</th></tr>'
        + ns.map(n => `<tr><td class="mono">${esc(n.node_id)}</td><td>${esc(n.name || '')}</td><td class="mono">${esc(n.host || '')}</td>`
          + `<td>${n.protocol === 1 ? 'TCP' : (n.protocol === 2 ? 'UDP' : esc(n.protocol))}</td>`
          + `<td>${n.delay < 0 ? '<span class="bad-txt">不通</span>' : esc(n.delay)}</td>`
          + `<td style="text-align:right"><button class="btn btn-ghost btn-sm" onclick="relayShare('${esc(n.node_id)}')">分享</button> `
          + `<button class="btn btn-danger btn-sm" onclick="relayRemove('${esc(n.node_id)}')">移除</button></td></tr>`).join('')
        + '</table>';
    }
  }
  const dbox = $('rl-default');
  if (dbox && def) dbox.textContent = (def.key || '（未设）') + ' / 协议 ' + (def.value === 1 ? 'TCP' : (def.value === 2 ? 'UDP' : String(def.value)));
}
async function relayImport() {
  const v = await dlgPrompt('导入中继节点', '粘贴节点分享的 shareKey（base64）：', { placeholder: 'shareKey' });
  if (!v) return;
  const j = await api('/api/relay/import', { method: 'POST', body: JSON.stringify({ share_key: v.trim() }) });
  if (j && j.ok && j.result === '') { toast('导入成功', 'success'); loadRelay(); }
  else { toast('导入失败：' + ((j && j.result) || (j && j.error) || '未知原因'), 'error'); }
}
async function relayShare(nodeId) {
  const j = await api('/api/relay/share', { method: 'POST', body: JSON.stringify({ node_id: nodeId }) });
  if (j && j.ok && j.result) {
    const ok = await dlgConfirm('节点 shareKey', '节点 ' + nodeId + ' 的 shareKey：\n\n' + j.result, '复制', false);
    if (ok) copyText(j.result);
  } else { toast('获取 shareKey 失败：' + ((j && j.result) || (j && j.error) || '未知原因'), 'error'); }
}
async function relayRemove(nodeId) {
  const ok = await dlgConfirm('移除中继节点', '确定从节点表移除 ' + nodeId + ' 吗？', '移除', true);
  if (!ok) return;
  const j = await api('/api/relay/remove', { method: 'POST', body: JSON.stringify({ node: nodeId }) });
  if (j && j.ok) { toast('已移除', 'success'); loadRelay(); }
  else { toast('移除失败：' + ((j && j.result) || (j && j.error) || '未知原因'), 'error'); }
}
async function relaySetDefault() {
  const keys = ((statusData && statusData._names) || []).map(n => n.machine_id);
  const v = await dlgPrompt('设为默认中继节点', '输入节点 ID（或留空表示清空默认）：', { placeholder: 'node-id' });
  if (v === null) return;
  const j = await api('/api/relay/syncdefault', { method: 'POST', body: JSON.stringify({ Ids: [], Data: { Key: (v || '').trim(), Value: 1 } }) });
  if (j && j.ok) { toast('默认中继节点已更新', 'success'); loadRelay(); }
  else { toast('更新失败：' + ((j && j.error) || '未知原因'), 'error'); }
}

/* ── 流量统计 ──────────────────────────────────────────── */
async function loadFlows() {
  if (!$('panel-flow').innerHTML) {
    $('panel-flow').innerHTML = `<div class="card mb-16"><div class="section-title">各 flow 汇总（/api/flow/getflows）</div><div id="fl-items"><div class="muted">加载中…</div></div></div>
    <div class="card"><div class="section-title">Messenger 按 ID 收发（/api/flow/getmessengerflows）</div><div id="fl-mid"><div class="muted">加载中…</div></div></div>`;
  }
  const j = await api('/api/flow/getflows');
  if (curPanel !== 'flow') return;
  const items = (j && j.Items) || {};
  const box = $('fl-items');
  if (box) {
    const rows = Object.entries(items).map(([k, v]) => `<tr><td class="svc-name">${esc(k)}</td><td>${esc(v.ReceiveBytes)}</td><td>${esc(v.SendtBytes)}</td></tr>`).join('');
    box.innerHTML = '<table class="svc-table"><tr><th>flow</th><th>ReceiveBytes</th><th>SendtBytes</th></tr>' + rows + '</table>'
      + `<div class="muted" style="margin-top:8px">Start ${esc(j.Start || '')} · Now ${esc(j.Now || '')}</div>`;
  }
  const m = await api('/api/flow/getmessengerflows', { method: 'POST', body: '{}' }).catch(() => null);
  const mbox = $('fl-mid');
  if (mbox && m) {
    const items2 = (m && m.Items) || {};
    const rows2 = Object.entries(items2).map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td>${esc(v.ReceiveBytes)}</td><td>${esc(v.SendtBytes)}</td></tr>`).join('');
    mbox.innerHTML = rows2 ? '<table class="svc-table"><tr><th>messenger id</th><th>ReceiveBytes</th><th>SendtBytes</th></tr>' + rows2 + '</table>'
      : '<div class="muted">暂无数据</div>';
  }
}

/* ── 配置 ──────────────────────────────────────────────── */
async function loadConfig() {
  renderConfig();
  const j = await api('/api/config');
  if (!j || curPanel !== 'config') return;
  $('cfg-host').value = j.server_host || '';
  $('cfg-cport').value = j.control_port || '';
  $('cfg-host1').value = j.server_host1 || '';
  $('cfg-hosts').value = (j.server_hosts || []).join(',');
  $('cfg-bport').value = j.beacon_port || '';
  $('cfg-mid').value = j.machine_id || '';
  $('cfg-mname').value = j.machine_name || '';
  $('cfg-group').value = j.group_id || '';
  $('cfg-gpwd').value = j.group_password || '';
  $('cfg-superkey').value = j.super_key || '';
  $('cfg-superpwd').value = j.super_password || '';
  $('cfg-webuser').value = j.web_user || '';
  $('cfg-webpwd').value = j.web_password || '';
  $('cfg-userid').value = j.userid || '';
  $('cfg-avatar').value = j.avatar || '';
  $('cfg-onlynode').checked = !!j.only_node;
  $('cfg-relaynode').value = j.relay_default_node_id || '';
  $('cfg-relayproto').value = j.relay_default_protocol != null ? j.relay_default_protocol : 0;
  $('cfg-kcp').checked = !!j.kcp;
  $('cfg-fec').checked = !!j.fec;
  $('cfg-relay').checked = !!j.relay;
  $('cfg-relayonly').checked = !!j.relay_only;
  $('cfg-tls').checked = !!j.web_tls;
  $('cfg-tls-sans').value = (j.web_tls_sans || []).join(',');
  $('cfg-upurl').value = j.upgrade_url || '';
  $('cfg-upint').value = j.upgrade_interval || 1800;
  $('cfg-upauto').checked = j.upgrade_auto !== false;
  $('cfg-autoconn').checked = j.vnet_auto_connect !== false;
  $('cfg-srcproxy').checked = !!j.vnet_src_proxy;
  $('cfg-disablenat').checked = !!j.vnet_disable_nat;
  $('cfg-meta').textContent = '机 ID ' + (j.machine_id || '') + ' · 机名 ' + (j.machine_name || '（默认）') + ' · 分组 ' + (j.group_id || '');
  loadTls();
  loadUpgradeStatus();
}
/* 自动升级状态（/api/status.upgrade）+ 立即检查（POST /api/upgrade/check） */
async function loadUpgradeStatus() {
  const el = $('up-meta');
  if (!el) return;
  const st = await api('/api/status').catch(() => null);
  if (!st || !st.upgrade) { el.textContent = '（未取到升级状态）'; return; }
  const u = st.upgrade;
  el.innerHTML = '本机 v' + esc(st.app_version) + '（平台 ' + esc(u.platform) + '）'
    + ' · 状态：' + (u.enabled ? '已启用' : '已关闭')
    + ' · 周期：' + esc(u.interval) + ' 秒'
    + ' · 升级源：<span class="mono">' + esc(u.url || '（未推导）') + '</span>'
    + (u.last_check ? ('<br>最近检查：' + esc(u.last_check) + (u.message ? (' · ' + esc(u.message)) : '')) : '');
}
async function checkUpgradeNow() {
  toast('正在向服务端检查新版本…', 'info');
  const j = await api('/api/upgrade/check', { method: 'POST', body: '{}' });
  if (j && j.ok) { toast(j.note || '检查完成', 'success'); loadUpgradeStatus(); }
  else { toast('检查失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
function renderConfig() {
  if ($('panel-config').innerHTML) return;
  $('panel-config').innerHTML = `
  <div class="card">
    <div class="section-title">运行配置（/api/config）</div>
    <div class="muted mb-16" id="cfg-meta"></div>
    <div class="row-2">
      <div class="form-group"><label>信令服务器地址（IP 或域名）</label><input id="cfg-host" type="text" placeholder="如 1.2.3.4"></div>
      <div class="form-group"><label>控制端口（默认 61802）</label><input id="cfg-cport" type="number" placeholder="61802"></div>
      <div class="form-group"><label>备用信令地址 2（server_host1；主地址连不上时试它）</label><input id="cfg-host1" type="text" placeholder="如 backup.example.com 或 1.2.3.5:61802"></div>
      <div class="form-group"><label>更多备用地址（逗号分隔，可空）</label><input id="cfg-hosts" type="text" placeholder="如 1.2.3.5:61802,b.example.com"></div>
      <div class="form-group"><label>信标端口（默认 61803）</label><input id="cfg-bport" type="number" placeholder="61803"></div>
    </div>
    <div class="row-2">
      <div class="form-group"><label>本机唯一 ID（machine_id；留空=首次登录由服务端分配并写入配置）</label><input id="cfg-mid" type="text" placeholder="留空 = 服务端分配（如 65f1a2b3c4d5e6f7a8b9c0d1）"></div>
      <div class="form-group"><label>本机名称（machine_name；空=计算机名）</label><input id="cfg-mname" type="text"></div>
      <div class="form-group"><label>分组（group_id；同组才能互打洞）</label><input id="cfg-group" type="text" placeholder="default"></div>
      <div class="form-group"><label>分组密码（group_password，可空）</label><input id="cfg-gpwd" type="text"></div>
      <div class="form-group"><label>超级口令 key（super_key；需与服务端一致才能拿 super 权限）</label><div class="inp-row"><input id="cfg-superkey" type="text"><button class="btn btn-ghost btn-sm" type="button" onclick="genSecret('cfg-superkey', 12)">生成</button><button class="btn btn-ghost btn-sm" type="button" onclick="copyField('cfg-superkey')">复制</button></div></div>
      <div class="form-group"><label>超级口令 password（super_password）</label><div class="inp-row"><input id="cfg-superpwd" type="text"><button class="btn btn-ghost btn-sm" type="button" onclick="genSecret('cfg-superpwd', 20)">生成</button><button class="btn btn-ghost btn-sm" type="button" onclick="copyField('cfg-superpwd')">复制</button></div></div>
      <div class="form-group"><label>用户 ID（userid，可选；白名单/额度按它分配）</label><input id="cfg-userid" type="text"></div>
      <div class="form-group"><label>头像（avatar，可选）</label><input id="cfg-avatar" type="text"></div>
      <div class="form-group"><label>默认中继节点 ID（relay_default_node_id，可空）</label><input id="cfg-relaynode" type="text"></div>
      <div class="form-group"><label>默认中继协议（relay_default_protocol，0=None 1=Tcp 2=Udp）</label><input id="cfg-relayproto" type="number" placeholder="0"></div>
      <div class="form-group"><label><input id="cfg-onlynode" type="checkbox"> 导出/分享配置时作为独立节点（only_node，C# ConfigClientInfo.OnlyNode：分配新 ID·名字、不覆盖 API 口令）</label></div>
    </div>
    <div class="form-group"><label><input id="cfg-autoconn" type="checkbox"> <b>自动连接（默认组网）</b>：同组在线设备自动打洞建隧道（= C# TuntapSwitch.AutoConnect；关掉则只对已有隧道的对端通信）</label></div>
    <div class="form-group"><label><input id="cfg-srcproxy" type="checkbox"> <b>源代理</b>：把本机→对端的 TCP 连接拦下走本机代理端口（= C# TuntapConfig.SrcProxy / Switch 位 1024；<b>需双方都开</b>）</label></div>
    <div class="form-group"><label><input id="cfg-disablenat" type="checkbox"> <b>禁用 NAT</b>（= C# TuntapSwitch.DisableNat / 位 32）：开 → 不启动目标代理（<code>LinkerDstProxy</code>；需在配置 json 的 <code>vnet_lans</code> 里配本机 LAN 才会启动）</label></div>
    <div class="form-group"><label><input id="cfg-kcp" type="checkbox"> UDP 隧道启用 KCP 可靠层</label></div>
    <div class="form-group"><label><input id="cfg-fec" type="checkbox"> UDP 隧道启用块级 FEC（优先于 KCP）</label></div>
    <div class="form-group"><label><input id="cfg-relay" type="checkbox"> P2P 失败时回退服务端中继</label></div>
    <div class="form-group"><label><input id="cfg-relayonly" type="checkbox"> 跳过 P2P，直接走服务端中继</label></div>
    <div class="form-group"><label><input id="cfg-tls" type="checkbox"> 启用面板 HTTPS（自签证书；<b>同一端口</b>同时接受 http:// 与 https://）</label></div>
    <div class="form-group"><label>证书额外 SAN（域名 / 公网 IP，逗号分隔；默认含 localhost + 本机网卡 IPv4）</label><input id="cfg-tls-sans" type="text" placeholder="如 1.2.3.4,linker.example.com"></div>
    <div class="toolbar">
      <button class="btn btn-primary" onclick="saveConfig()">保存配置</button>
      <button class="btn btn-ghost" onclick="loadConfig()">重新读取</button>
    </div>
    <div class="muted">保存会写 rlinker-agent.config.json；kcp/fec/relay 与信令服务器地址/端口（自动重连）均热生效，面板端口/HTTPS 需重启。</div>
    <div class="muted">端口提示：客户端无需手开端口（出站 + 程序自动 UPnP/NAT-PMP 映射）；本面板端口 61804 仅远程访问时才需开放（本机 127.0.0.1 不用）；服务端对外必开 TCP 61802、UDP+TCP 61803。</div>
  </div>
  <div class="card">
    <div class="section-title">客户端面板（本页面）</div>
    <div class="row-2">
      <div class="form-group"><label>面板账号（web_user；登录本面板的账号）</label><input id="cfg-webuser" type="text" placeholder="admin"></div>
      <div class="form-group"><label>面板口令（web_password；登录本面板的密码）</label><div class="inp-row"><input id="cfg-webpwd" type="text"><button class="btn btn-ghost btn-sm" type="button" onclick="genSecret('cfg-webpwd', 16)">生成</button><button class="btn btn-ghost btn-sm" type="button" onclick="copyField('cfg-webpwd')">复制</button></div></div>
    </div>
    <div class="muted">就是你现在登录这个页面用的账号密码（不是 super 口令）；改完点「保存配置」<b>立即热更新</b>（不用重启），已登录的会话仍有效，下一次登录用新口令。口令留空 = 不修改。</div>
  </div>
  <div class="card">
    <div class="section-title">客户端自动升级（定时查服务端「客户端升级包」）</div>
    <div class="muted mb-16" id="up-meta">读取中…</div>
    <div class="row-2">
      <div class="form-group"><label>升级源地址（服务端面板，如 http://1.2.3.4:61805；空 = 按信令服务器地址 + 61805 推导）</label><input id="cfg-upurl" type="text" placeholder="留空 = http://<信令服务器>:61805"></div>
      <div class="form-group"><label>检查周期（秒，默认 1800）</label><input id="cfg-upint" type="number" placeholder="1800"></div>
    </div>
    <div class="form-group"><label><input id="cfg-upauto" type="checkbox"> 启用自动升级（有新版本就下载 → Upgrade/ → 自检替换重启）</label></div>
    <div class="toolbar">
      <button class="btn btn-secondary" onclick="checkUpgradeNow()">立即检查升级</button>
      <button class="btn btn-ghost" onclick="loadUpgradeStatus()">刷新状态</button>
    </div>
    <div class="muted">流程：定时 GET 服务端 <span class="mono">/upgrade/agent/catalog</span> → 比版本 → 下载并校 SHA-256 → 落 <span class="mono">{部署根}/Upgrade/</span> → 5 秒内自检通过自动替换重启（无需停服）。</div>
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
  const body = {
    server_host: ($('cfg-host').value || '').trim(),
    control_port: Number(($('cfg-cport').value || '0')),
    server_host1: ($('cfg-host1').value || '').trim(),
    server_hosts: ($('cfg-hosts').value || '').split(',').map(s => s.trim()).filter(s => s),
    beacon_port: Number(($('cfg-bport').value || '0')),
    machine_id: ($('cfg-mid').value || '').trim(),
    machine_name: ($('cfg-mname').value || '').trim(),
    group_id: ($('cfg-group').value || '').trim(),
    group_password: ($('cfg-gpwd').value || '').trim(),
    super_key: $('cfg-superkey').value,
    super_password: $('cfg-superpwd').value,
    web_user: ($('cfg-webuser').value || '').trim(),
    web_password: ($('cfg-webpwd').value || '').trim(),
    userid: ($('cfg-userid').value || '').trim(),
    avatar: ($('cfg-avatar').value || '').trim(),
    only_node: $('cfg-onlynode').checked,
    relay_default_node_id: ($('cfg-relaynode').value || '').trim(),
    relay_default_protocol: Number(($('cfg-relayproto').value || '0')),
    kcp: $('cfg-kcp').checked, fec: $('cfg-fec').checked,
    relay: $('cfg-relay').checked, relay_only: $('cfg-relayonly').checked,
    web_tls: $('cfg-tls').checked,
    web_tls_sans: ($('cfg-tls-sans').value || '').split(',').map(s => s.trim()).filter(s => s),
    upgrade_url: ($('cfg-upurl').value || '').trim(),
    upgrade_interval: Number(($('cfg-upint').value || '1800')),
    upgrade_auto: $('cfg-upauto').checked,
    vnet_auto_connect: $('cfg-autoconn').checked,
    vnet_src_proxy: $('cfg-srcproxy').checked,
    vnet_disable_nat: $('cfg-disablenat').checked
  };
  const j = await api('/api/config', { method: 'POST', body: JSON.stringify(body) });
  if (j && j.ok) { toast(j.note || '已保存', 'success'); loadConfig(); }
  else { toast('保存失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
/* 面板 HTTPS：自签证书状态 / 下载 / 重签（证书由 dhrust::net::panel_cert 统一生成） */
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

/* ── 管理：白名单 / 网络唤醒 / 防火墙（第 174 步补面板入口；API 早在第 82/85/88/161 步就有）── */
const manageCtx = { wlPage: 1, wlSize: 15, wakeups: [] };
const WAKE_TYPES = [[1, '网络唤醒 Wol'], [2, '串口继电器 Com'], [4, 'USB 继电器 Hid']];
const FW_PROTOS = [[1, 'TCP'], [2, 'UDP'], [3, 'TCP+UDP']];
function wakeTypeText(t) {
  const hit = WAKE_TYPES.find(x => x[0] === t);
  return hit ? hit[1] : ('类型 ' + t);
}
function fwProtoText(p) {
  if (p === 1) return 'TCP';
  if (p === 2) return 'UDP';
  if (p === 3) return 'TCP+UDP';
  return String(p);
}
/* 24 位十六进制 ID（C# ObjectId 同形；唤醒条目新增时由前端生成） */
function newObjectIdHex() {
  const t = Math.floor(Date.now() / 1000).toString(16).padStart(8, '0');
  let r = '';
  for (let i = 0; i < 16; i++) r += Math.floor(Math.random() * 16).toString(16);
  return t + r;
}
function renderManage() {
  if ($('panel-manage').innerHTML) return;
  $('panel-manage').innerHTML = `
  <div class="card mb-16">
    <div class="section-title">白名单（/api/wlist/page，数据在服务端；Type 留空会返回空页）</div>
    <div class="toolbar">
      <input id="wl-type" type="text" list="wl-types" placeholder="类型" value="Relay" style="max-width:140px">
      <datalist id="wl-types"><option value="Relay"></option><option value="Reverse"></option><option value="all"></option></datalist>
      <input id="wl-machine" type="text" placeholder="机器 ID（留空=全部）" style="max-width:170px">
      <input id="wl-name" type="text" placeholder="名称包含" style="max-width:140px">
      <button class="btn btn-primary btn-sm" onclick="wlSearch(1)">查询</button>
      <button class="btn btn-secondary btn-sm" onclick="wlAdd()">新增条目</button>
    </div>
    <div id="wl-list"><div class="muted">加载中…</div></div>
    <div class="toolbar" id="wl-pager"></div>
    <div class="toolbar" style="margin-top:8px">
      <select id="wl-stype" style="max-width:150px"><option value="Relay">Relay</option><option value="Reverse">Reverse</option></select>
      <button class="btn btn-secondary btn-sm" onclick="wlStatusCheck()">我的订单状态（3704）</button>
      <button class="btn btn-ghost btn-sm" onclick="wlListQuery()">按机器查带宽（3706）</button>
    </div>
    <div id="wl-status-out" class="muted">—</div>
    <div id="wl-list-out"></div>
  </div>
  <div class="card mb-16">
    <div class="section-title">网络唤醒（/api/wakeup/*：Wol=1 网络唤醒 · Com=2 串口继电器 · Hid=4 USB 继电器）</div>
    <div class="toolbar">
      <button class="btn btn-ghost btn-sm" onclick="loadWakeups()">刷新</button>
      <button class="btn btn-secondary btn-sm" onclick="wakeupAdd()">新增设备</button>
    </div>
    <div id="wk-list"><div class="muted">加载中…</div></div>
  </div>
  <div class="card">
    <div class="section-title">防火墙（/api/firewall/*；启用后默认拒绝，按 OrderBy 顺序匹配规则）</div>
    <div class="toolbar">
      <button class="btn btn-ghost btn-sm" onclick="loadFirewall()">刷新</button>
      <button class="btn btn-secondary btn-sm" onclick="fwAdd()">新增规则</button>
      <label style="display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
        <input id="fw-enabled" type="checkbox" style="width:auto" onchange="fwSetState(this.checked)"> 启用防火墙（默认拒绝）
      </label>
    </div>
    <div id="fw-list"><div class="muted">加载中…</div></div>
  </div>`;
}
async function loadManage() {
  renderManage();
  await wlSearch(manageCtx.wlPage);
  await loadWakeups();
  await loadFirewall();
}
/* ---- 白名单 ---- */
async function wlSearch(page) {
  manageCtx.wlPage = Math.max(1, page || 1);
  const body = {
    Page: manageCtx.wlPage, Size: manageCtx.wlSize,
    Type: ($('wl-type') ? $('wl-type').value : '').trim(),
    MachineId: ($('wl-machine') ? $('wl-machine').value : '').trim(),
    Name: ($('wl-name') ? $('wl-name').value : '').trim(),
    Remark: '',
  };
  const j = await api('/api/wlist/page', { method: 'POST', body: JSON.stringify(body) });
  const box = $('wl-list'); if (!box) return;
  if (!j || j.error) {
    box.innerHTML = '<div class="empty-state"><div class="empty-icon">🔐</div>' + esc((j && j.error) || '读取失败（未登录信令时白名单不可用）') + '</div>';
    return;
  }
  const list = j.List || [];
  const count = j.Count || 0;
  if (!list.length) {
    box.innerHTML = '<div class="empty-state"><div class="empty-icon">🔐</div>暂无白名单条目</div>';
  } else {
    box.innerHTML = '<table class="svc-table"><tr><th>ID</th><th>类型</th><th>用户</th><th>机器</th><th>名称</th><th>节点</th><th>带宽 MB/s</th><th>到期</th><th style="text-align:right">操作</th></tr>'
      + list.map(r => `<tr><td class="mono">${esc(r.Id)}</td><td>${esc(r.Type)}</td><td class="mono">${esc(r.UserId || '')}</td>`
        + `<td class="mono">${esc(r.MachineId || '')}</td><td>${esc(r.Name || '')}</td>`
        + `<td class="mono">${esc((r.Nodes || []).join(', '))}</td><td>${esc(r.Bandwidth)}</td>`
        + `<td class="mono">${esc(String(r.EndTime || '').replace('T', ' ').slice(0, 19))}</td>`
        + `<td style="text-align:right"><button class="btn btn-danger btn-sm" onclick="wlDel(${esc(r.Id)})">删除</button></td></tr>`).join('')
      + '</table>';
  }
  const pg = $('wl-pager');
  if (pg) {
    const total = Math.max(1, Math.ceil(count / manageCtx.wlSize));
    pg.innerHTML = `<span class="muted">共 ${esc(count)} 条 · 第 ${manageCtx.wlPage}/${total} 页</span>`
      + (manageCtx.wlPage > 1 ? ` <button class="btn btn-ghost btn-sm" onclick="wlSearch(${manageCtx.wlPage - 1})">上一页</button>` : '')
      + (manageCtx.wlPage < total ? ` <button class="btn btn-ghost btn-sm" onclick="wlSearch(${manageCtx.wlPage + 1})">下一页</button>` : '');
  }
}
function wlAdd() {
  dialogOpen({
    title: '新增白名单条目',
    okLabel: '添加',
    body: `
      <div class="form-group"><label>类型（Type）</label><input id="wl-a-type" type="text" value="Relay" placeholder="Relay / Reverse / all"></div>
      <div class="row-2">
        <div class="form-group"><label>机器 ID（MachineId）</label><input id="wl-a-machine" type="text" placeholder="留空则按用户匹配"></div>
        <div class="form-group"><label>用户 ID（UserId）</label><input id="wl-a-user" type="text" placeholder="留空"></div>
      </div>
      <div class="row-2">
        <div class="form-group"><label>节点（Nodes，逗号分隔；* = 全部）</label><input id="wl-a-nodes" type="text" value="*"></div>
        <div class="form-group"><label>带宽 MB/s（0=不限，小于 0=禁止）</label><input id="wl-a-bw" type="number" value="0"></div>
      </div>
      <div class="row-2">
        <div class="form-group"><label>名称</label><input id="wl-a-name" type="text" placeholder="备注名"></div>
        <div class="form-group"><label>有效天数（从现在起）</label><input id="wl-a-days" type="number" value="30"></div>
      </div>`,
    onOk: async () => {
      const type = ($('wl-a-type').value || '').trim();
      if (!type) throw new Error('类型不能为空');
      const nodes = ($('wl-a-nodes').value || '').split(',').map(s => s.trim()).filter(s => s);
      const days = Number($('wl-a-days').value || '0');
      const now = new Date();
      const end = new Date(now.getTime() + Math.max(0, days) * 86400000);
      const iso = d => d.toISOString().replace(/\.\d+Z$/, 'Z');
      const body = {
        Type: type,
        UserId: ($('wl-a-user').value || '').trim(),
        MachineId: ($('wl-a-machine').value || '').trim(),
        Name: ($('wl-a-name').value || '').trim(),
        Remark: '',
        Nodes: nodes,
        Bandwidth: Number($('wl-a-bw').value || '0'),
        UseTime: iso(now),
        EndTime: iso(end),
      };
      const j = await api('/api/wlist/add', { method: 'POST', body: JSON.stringify(body) });
      if (j && j.ok) { toast('白名单已添加', 'success'); wlSearch(1); return true; }
      throw new Error('添加失败：' + ((j && j.error) || '被服务端拒绝（需要超管且已登录信令）'));
    },
  });
}
async function wlDel(id) {
  const ok = await dlgConfirm('删除白名单', '确定删除白名单条目 #' + id + ' 吗？', '删除', true);
  if (!ok) return;
  const j = await api('/api/wlist/del', { method: 'POST', body: JSON.stringify({ Id: id }) });
  if (j && j.ok) { toast('已删除', 'success'); wlSearch(manageCtx.wlPage); }
  else { toast('删除失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
/* 第 179 步：C# `WhiteListApiController.Status`（3704）—— `(type, 本机机器 ID)` → `{Enabled, Type, Info}` */
async function wlStatusCheck() {
  const type = ($('wl-stype') ? $('wl-stype').value : 'Relay').trim() || 'Relay';
  const me = (statusData && statusData.machine_id) || '';
  const box = $('wl-status-out');
  const j = await api('/api/wlist/status', { method: 'POST', body: JSON.stringify({ Key: type, Value: me }) });
  if (!j) { if (box) box.textContent = '查询失败（未登录信令时不可用）'; return; }
  const info = j.Info || null;
  const enabled = !!j.Enabled;
  const bw = info ? (info.Bandwidth < 0 ? '禁止' : (info.Bandwidth === 0 ? '不限' : (info.Bandwidth + 'Mbps'))) : '无权益';
  const span = info ? (String(info.UseTime || '').replace('T', ' ').slice(0, 19) + ' ~ ' + String(info.EndTime || '').replace('T', ' ').slice(0, 19)) : '';
  if (box) {
    box.innerHTML = '订单状态：' + (enabled ? ('<b>可下单</b>（' + esc(j.Type || type) + '）') : '未开放下单')
      + ' · 当前权益：<b>' + esc(bw) + '</b>' + (info && info.Name ? ('「' + esc(info.Name) + '」') : '')
      + (span ? (' <span class="muted mono">' + esc(span) + '</span>') : '')
      + (enabled ? ' <button class="btn btn-primary btn-sm" onclick="wlOrderBuy()">使用订单（下单）</button>' : '')
      + (info && info.Id ? ' <button class="btn btn-danger btn-sm" onclick="wlDel(' + esc(info.Id) + ')">删除权益</button>' : '');
  }
}
/* C# `WhiteListApiController.AddOrder`（3705）：`(type, 订单号)` → 服务端回字符串（`success` 或其他文案） */
async function wlOrderBuy() {
  const type = ($('wl-stype') ? $('wl-stype').value : 'Relay').trim() || 'Relay';
  const v = await dlgPrompt('使用订单（' + type + '）', '输入订单号（= C# 面板 `wlist/order` 的输入）：', { placeholder: '订单号' });
  if (v === null) return;
  const trade = (v || '').trim();
  if (!trade) { toast('订单号不能为空', 'error'); return; }
  const r = await api('/api/wlist/addorder', { method: 'POST', body: JSON.stringify({ Key: type, Value: trade }) });
  if (r && r.ok) { toast('下单结果：' + (r.data || 'success'), 'success'); wlStatusCheck(); wlSearch(manageCtx.wlPage); }
  else { toast('下单失败：' + ((r && (r.data || r.error)) || '未知原因'), 'error'); }
}
/* C# `WhiteListApiController.List`（3706）：`(type, 机器 ID 列表)` → `{m_<id>: {节点: 带宽}}` / `{u_<userid>: …}` */
async function wlListQuery() {
  const type = ($('wl-stype') ? $('wl-stype').value : 'Relay').trim() || 'Relay';
  const v = await dlgPrompt('按机器查白名单带宽（' + type + '）', '输入机器 ID（逗号分隔；留空 = 查本机）：', { placeholder: 'A,B' });
  if (v === null) return;
  let ids = (v || '').split(',').map(s => s.trim()).filter(s => s);
  if (!ids.length) ids = [(statusData && statusData.machine_id) || ''];
  const box = $('wl-list-out'); if (!box) return;
  const r = await api('/api/wlist/list', { method: 'POST', body: JSON.stringify({ Key: type, Value: ids }) });
  if (!r || r.ok === false) { box.innerHTML = '<div class="muted">查询失败：' + esc((r && r.error) || '未登录信令时不可用') + '</div>'; return; }
  const keys = Object.keys(r).filter(k => k !== 'ok');
  if (!keys.length) { box.innerHTML = '<div class="muted">没有白名单命中（' + esc(type) + '）</div>'; return; }
  box.innerHTML = '<table class="svc-table"><tr><th>键</th><th>节点 → 带宽（MB/s；0=不限，&lt;0=禁止）</th></tr>'
    + keys.map(k => `<tr><td class="mono">${esc(k)}</td><td class="mono">`
      + Object.keys(r[k] || {}).map(n => esc(n) + '=' + esc(r[k][n])).join(', ') + '</td></tr>').join('')
    + '</table>';
}
/* ---- 网络唤醒 ---- */
async function loadWakeups() {
  const box = $('wk-list'); if (!box) return;
  const j = await api('/api/wakeup/list');
  if (!j || j.ok === false) {
    box.innerHTML = '<div class="empty-state"><div class="empty-icon">⏰</div>' + esc((j && j.error) || '读取失败') + '</div>';
    return;
  }
  const list = j.list || [];
  manageCtx.wakeups = list;
  if (!list.length) { box.innerHTML = '<div class="empty-state"><div class="empty-icon">⏰</div>暂无唤醒设备</div>'; return; }
  box.innerHTML = '<table class="svc-table"><tr><th>名称</th><th>类型</th><th>设备/MAC（Value）</th><th>参数（Content）</th><th>备注</th><th style="text-align:right">操作</th></tr>'
    + list.map(w => `<tr><td>${esc(w.Name || '')}</td><td>${esc(wakeTypeText(w.Type))}</td><td class="mono">${esc(w.Value || '')}</td>`
      + `<td class="mono">${esc(w.Content || '')}</td><td>${esc(w.Remark || '')}</td>`
      + `<td style="text-align:right"><button class="btn btn-primary btn-sm" onclick="wakeupSend('${esc(w.Id)}')">唤醒</button> `
      + `<button class="btn btn-danger btn-sm" onclick="wakeupDel('${esc(w.Id)}')">删除</button></td></tr>`).join('')
    + '</table>';
}
function wakeupAdd() {
  dialogOpen({
    title: '新增唤醒设备',
    okLabel: '添加',
    body: `
      <div class="form-group"><label>类型</label>
        <select id="wk-a-type">
          <option value="1">1 · 网络唤醒 Wol（Value=MAC，Content=广播地址 默认 255.255.255.255）</option>
          <option value="2">2 · 串口继电器 Com（Value=串口如 COM3，Content=继电器路号，Ms=保持毫秒）</option>
          <option value="4">4 · USB 继电器 Hid（Value=设备路径，Content=继电器路号，Ms=保持毫秒）</option>
        </select></div>
      <div class="row-2">
        <div class="form-group"><label>名称</label><input id="wk-a-name" type="text" placeholder="如 办公室主机"></div>
        <div class="form-group"><label>备注</label><input id="wk-a-remark" type="text" placeholder="可选"></div>
      </div>
      <div class="form-group"><label>Value（MAC / 串口 / 设备路径）</label><input id="wk-a-value" type="text" placeholder="如 00:11:22:33:44:55"></div>
      <div class="form-group"><label>Content（Wol 广播地址，留空=255.255.255.255；Com/Hid 为继电器路号）</label><input id="wk-a-content" type="text" placeholder="255.255.255.255"></div>`,
    onOk: async () => {
      const value = ($('wk-a-value').value || '').trim();
      if (!value) throw new Error('Value 不能为空');
      const body = {
        Id: newObjectIdHex(),
        Type: Number($('wk-a-type').value || '1'),
        Name: ($('wk-a-name').value || '').trim(),
        Value: value,
        Content: ($('wk-a-content').value || '').trim(),
        Remark: ($('wk-a-remark').value || '').trim(),
      };
      const j = await api('/api/wakeup/add', { method: 'POST', body: JSON.stringify(body) });
      if (j && j.ok) { toast('唤醒设备已添加', 'success'); loadWakeups(); return true; }
      throw new Error('添加失败：' + ((j && j.error) || '被拒绝（未登录信令？）'));
    },
  });
}
async function wakeupSend(id) {
  const w = (manageCtx.wakeups || []).find(x => x.Id === id);
  if (!w) { toast('找不到该设备（请刷新）', 'error'); return; }
  // 继电器保持时长（C# 面板默认 500ms；Com/Hid 写继电器后等 Ms 再复位）
  const body = { Id: w.Id, Type: w.Type, Value: w.Value, Content: w.Content, Ms: 500 };
  const j = await api('/api/wakeup/send', { method: 'POST', body: JSON.stringify(body) });
  if (j && j.ok) { toast('唤醒指令已执行', 'success'); loadWakeups(); }
  else { toast('唤醒失败：' + ((j && j.error) || '设备未就绪或正忙（见服务端日志）'), 'error'); }
}
async function wakeupDel(id) {
  const ok = await dlgConfirm('删除唤醒设备', '确定删除该唤醒设备吗？', '删除', true);
  if (!ok) return;
  const j = await api('/api/wakeup/remove', { method: 'POST', body: JSON.stringify({ id: id }) });
  if (j && j.ok) { toast('已删除', 'success'); loadWakeups(); }
  else { toast('删除失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
/* ---- 防火墙 ---- */
async function loadFirewall() {
  const box = $('fw-list'); if (!box) return;
  const j = await api('/api/firewall/get', { method: 'POST', body: '{}' });
  if (!j) { box.innerHTML = '<div class="muted">读取失败</div>'; return; }
  const cb = $('fw-enabled');
  if (cb) cb.checked = (j.State === 0);
  const list = j.List || [];
  if (!list.length) { box.innerHTML = '<div class="empty-state"><div class="empty-icon">🧱</div>暂无规则（启用后默认拒绝全部）</div>'; return; }
  box.innerHTML = '<table class="svc-table"><tr><th>共享</th><th>来源（SrcId）</th><th>目标网段</th><th>目标端口</th><th>协议</th><th>动作</th><th>状态</th><th>备注</th><th style="text-align:right">操作</th></tr>'
    + list.map(r => `<tr><td><input type="checkbox" ${r.Checked ? 'checked' : ''} style="width:auto" title="勾选 = 随 Firewall 配置同步共享给同组" onchange="fwCheck('${esc(r.Id)}', this.checked)"></td>`
      + `<td class="mono">${esc(r.SrcId || '*')}</td><td class="mono">${esc(r.DstCIDR || '')}</td>`
      + `<td class="mono">${esc(r.DstPort || '')}</td><td>${esc(fwProtoText(r.Protocol))}</td>`
      + `<td>${r.Action === 1 ? '<span class="badge badge-green">放行</span>' : '<span class="badge badge-gray">拒绝</span>'}</td>`
      + `<td>${r.Disabled ? '停用' : '生效'}</td><td>${esc(r.Remark || '')}</td>`
      + `<td style="text-align:right"><button class="btn btn-danger btn-sm" onclick="fwRemove('${esc(r.Id)}')">删除</button></td></tr>`).join('')
    + '</table>';
}
async function fwCheck(id, checked) {
  // C# `FirewallApiController.Check`（`FirewallCheckInfo{Ids,IsChecked}`）
  const j = await api('/api/firewall/check', { method: 'POST', body: JSON.stringify({ Ids: [id], IsChecked: !!checked }) });
  if (j && j.ok) toast(checked ? '已勾选（随 Firewall 同步共享）' : '已取消勾选', 'success');
  else { toast('勾选失败：' + ((j && j.error) || '未知原因'), 'error'); loadFirewall(); }
}
function fwAdd() {
  dialogOpen({
    title: '新增防火墙规则',
    okLabel: '添加',
    body: `
      <div class="row-2">
        <div class="form-group"><label>来源机器 ID（SrcId，* = 任意）</label><input id="fw-a-src" type="text" value="*"></div>
        <div class="form-group"><label>目标网段（DstCIDR）</label><input id="fw-a-cidr" type="text" value="0.0.0.0/0" placeholder="0.0.0.0/0"></div>
      </div>
      <div class="row-2">
        <div class="form-group"><label>目标端口（DstPort，如 80 / 1-1024 / 80,443）</label><input id="fw-a-port" type="text" value="0"></div>
        <div class="form-group"><label>协议（Protocol）</label>
          <select id="fw-a-proto"><option value="3">TCP+UDP</option><option value="1">TCP</option><option value="2">UDP</option></select></div>
      </div>
      <div class="row-2">
        <div class="form-group"><label>动作（Action）</label>
          <select id="fw-a-action"><option value="1">放行</option><option value="2">拒绝</option></select></div>
        <div class="form-group"><label>顺序（OrderBy，小的先匹配）</label><input id="fw-a-order" type="number" value="0"></div>
      </div>
      <div class="form-group"><label>备注</label><input id="fw-a-remark" type="text" placeholder="可选"></div>`,
    onOk: async () => {
      const body = {
        Id: '',
        SrcId: ($('fw-a-src').value || '*').trim(),
        DstCIDR: ($('fw-a-cidr').value || '0.0.0.0/0').trim(),
        DstPort: ($('fw-a-port').value || '0').trim(),
        Protocol: Number($('fw-a-proto').value || '3'),
        Action: Number($('fw-a-action').value || '1'),
        Disabled: false,
        OrderBy: Number($('fw-a-order').value || '0'),
        Remark: ($('fw-a-remark').value || '').trim(),
      };
      const j = await api('/api/firewall/add', { method: 'POST', body: JSON.stringify(body) });
      if (j && j.ok) { toast('规则已添加', 'success'); loadFirewall(); return true; }
      throw new Error('添加失败：' + ((j && j.error) || '被拒绝（缺 Access 权限？）'));
    },
  });
}
async function fwRemove(id) {
  const ok = await dlgConfirm('删除防火墙规则', '确定删除该规则吗？', '删除', true);
  if (!ok) return;
  const j = await api('/api/firewall/remove', { method: 'POST', body: JSON.stringify({ Id: id }) });
  if (j && j.ok) { toast('已删除', 'success'); loadFirewall(); }
  else { toast('删除失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
async function fwSetState(checked) {
  const j = await api('/api/firewall/state', { method: 'POST', body: JSON.stringify({ State: checked ? 0 : 1 }) });
  if (j && j.ok) { toast(checked ? '防火墙已启用（默认拒绝）' : '防火墙已停用（全部放行）', 'success'); loadFirewall(); }
  else { toast('切换失败：' + ((j && j.error) || '被拒绝（缺 Access 权限？）'), 'error'); loadFirewall(); }
}

/* ── 系统：更新 / 权限 / 动作参数（第 175 步补面板入口；API 早在第 62/85/88/169 步就有）── */
const sysCtx = { accessValues: null, accessList: {}, updateList: [] };
const UP_STATUS = ['未检查', '检查中', '已检查', '下载中', '已下载', '解压中', '已解压'];
function upStatusText(s) { return UP_STATUS[s] !== undefined ? UP_STATUS[s] : ('状态 ' + s); }
function renderSys() {
  if ($('panel-sys').innerHTML) return;
  $('panel-sys').innerHTML = `
  <div class="card mb-16">
    <div class="section-title">更新（/api/updater/*；C# UpdaterApiController）</div>
    <div class="toolbar">
      <button class="btn btn-ghost btn-sm" onclick="loadSysUpdater()">刷新</button>
      <label style="display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
        <input id="up-sync" type="checkbox" style="width:auto" onchange="upToggleSync(this.checked)"> 同步到服务器（sync2_server）
      </label>
      <input id="up-interval" type="number" min="0" style="max-width:130px" placeholder="检查间隔（秒）">
      <button class="btn btn-secondary btn-sm" onclick="upSaveInterval()">保存间隔</button>
      <button class="btn btn-secondary btn-sm" onclick="upCheckSelf()">检查更新（本机）</button>
      <button class="btn btn-ghost btn-sm" onclick="upSubscribe()">订阅更新</button>
    </div>
    <div id="up-self" class="muted" style="margin-bottom:8px">本机状态：—</div>
    <div id="up-list"><div class="muted">加载中…</div></div>
    <div class="toolbar" style="margin-top:10px">
      <button class="btn btn-ghost btn-sm" onclick="upQueryServer()">查服务器版本</button>
      <button class="btn btn-ghost btn-sm" onclick="upQueryMsg()">查服务器消息</button>
      <button class="btn btn-secondary btn-sm" onclick="upConfirmServer()">确认服务器升级</button>
      <button class="btn btn-danger btn-sm" onclick="upExitServer()">服务器退出升级</button>
    </div>
    <div id="up-server" class="muted" style="white-space:pre-wrap">—</div>
  </div>
  <div class="card mb-16">
    <div class="section-title">权限（/api/access/*；位图 66 位 = C# AccessValue）</div>
    <div class="toolbar">
      <button class="btn btn-ghost btn-sm" onclick="loadSysAccess()">刷新</button>
      <button class="btn btn-secondary btn-sm" onclick="acRefresh()">推送刷新（刷新版本）</button>
    </div>
    <div id="ac-list"><div class="muted">加载中…</div></div>
  </div>
  <div class="card">
    <div class="section-title">动作参数（/api/action/*；SNLTTY_ACTION_ARGS · 登录动作验证用）</div>
    <div class="row-2">
      <div class="form-group"><label>动态参数（登录优先用；/api/action/setargs）</label>
        <div class="inp-row"><input id="ac-dyn" type="text" placeholder="留空=不覆盖静态值"><button class="btn btn-primary btn-sm" onclick="acSaveDyn()">保存</button></div></div>
      <div class="form-group"><label>服务器参数（静态 action arg；/api/action/get|setserverargs）</label>
        <div class="inp-row"><input id="ac-stat" type="text" placeholder="留空=清空"><button class="btn btn-primary btn-sm" onclick="acSaveStat()">保存</button></div></div>
    </div>
    <div class="muted">读取服务器参数时可指定机器 ID（留空 = 本机）：</div>
    <div class="toolbar">
      <input id="ac-target" type="text" placeholder="机器 ID（留空=本机）" style="max-width:180px">
      <button class="btn btn-ghost btn-sm" onclick="acLoadStat()">读取</button>
    </div>
  </div>
  <div class="card" style="margin-top:16px">
    <div class="section-title">配置同步（/api/sync/*；C# SyncTreansfer · 9 个 ISync）</div>
    <div class="toolbar">
      <button class="btn btn-ghost btn-sm" onclick="loadSysSync()">刷新</button>
    </div>
    <div id="ac-sync" class="muted">加载中…</div>
  </div>`;
}
async function loadSys() {
  renderSys();
  await loadSysUpdater();
  await loadSysAccess();
  await loadSysAction();
  await loadSysSync();
}
/* ---- 配置同步（C# `sync/Index.vue`：每项一个「同步」→ 选目标机 → `setSync({names:[name], ids})`）---- */
async function loadSysSync() {
  const box = $('ac-sync'); if (!box) return;
  const j = await api('/api/sync/names');
  if (!j || j.ok === false) {
    box.innerHTML = '<div class="muted">读取失败：' + esc((j && j.error) || '未知原因') + '</div>';
    return;
  }
  const names = j.list || [];
  box.innerHTML = '<table class="svc-table"><tr><th>同步项（ISync.Name）</th><th>含义</th><th style="text-align:right">操作</th></tr>'
    + names.map(n => `<tr><td class="mono">${esc(n)}</td><td class="csl-sub">${esc(syncNameText(n))}</td>`
      + `<td style="text-align:right"><button class="btn btn-primary btn-sm" onclick="sysSyncAsk('${esc(n)}')">同步</button></td></tr>`).join('')
    + '</table><div class="muted" style="margin-top:6px">点「同步」选目标机（不选 = 发给同组全部在线端；对端收到后立即落地，见 C# ISync.SetData）</div>';
}
function syncNameText(n) {
  const m = {
    ActionStatic: '动作静态参数（action_arg）',
    Firewall: '勾选了「共享」的防火墙规则（整表替换）',
    RelayDefault: '默认中继节点 / 协议',
    SignInServer: '信令服务器地址（Host / Host1，对端会热重连）',
    SignInSuperKey: '超管 key / 口令',
    SignInUserId: '用户 ID（userid）',
    GroupSecretKey: '分组口令（group_password）',
    UpdaterSecretKey: '自动升级「同步到服务器」开关',
    TunnelTransports: '打洞传输项表',
  };
  return m[n] || '';
}
async function sysSyncAsk(name) {
  const j = await api('/api/signin/names');
  if (!j || j.ok === false) { toast('读取设备列表失败：' + ((j && j.error) || '尚未连接信令'), 'error'); return; }
  const me = (statusData && statusData.machine_id) || '';
  const list = (j.list || []).filter(x => x.machine_id !== me);
  // 第 182 步：C# `sync/Index.vue` 的 `el-transfer` 形态（左：未选 / 右：已选，中间 → ←）
  const item = x => `<div class="tr-item" data-id="${esc(x.machine_id)}" onclick="syncTrPick(this)" ondblclick="syncTrMove('${esc(x.machine_id)}')">`
    + `<span>${esc((x.machine_name || '').trim() || x.machine_id)}</span>`
    + `<span class="muted mono" style="font-size:11px"> ${esc(x.machine_id)}</span>`
    + (x.online ? '' : '<span class="muted"> （离线）</span>') + '</div>';
  dialogOpen({
    title: '同步【' + name + '】到…',
    okLabel: '同步',
    body: `<div class="muted">把要接收的设备选到右边（<b>一个也不选 = 发给同组全部在线端</b>）；双击条目可快速移栏</div>`
      + '<div class="tr-wrap">'
      + `<div class="tr-pane"><div class="tr-title">未选</div><div id="tr-left" class="tr-list">${list.length ? list.map(item).join('') : '<div class="muted">同组没有其它设备</div>'}</div></div>`
      + '<div class="tr-mid"><button type="button" class="btn btn-ghost btn-sm" onclick="syncTrAdd()">→</button>'
      + '<button type="button" class="btn btn-ghost btn-sm" onclick="syncTrDel()">←</button></div>'
      + '<div class="tr-pane"><div class="tr-title">已选</div><div id="tr-right" class="tr-list"></div></div>'
      + '</div>',
    onOk: async () => {
      const ids = [...document.querySelectorAll('#tr-right .tr-item')].map(el => el.dataset.id);
      const r = await api('/api/sync/sync', { method: 'POST', body: JSON.stringify({ Names: [name], Ids: ids }) });
      if (r && r.ok) {
        toast(ids.length ? ('已发给 ' + ids.join(', ')) : '已发给同组全部在线端', 'success');
        return true;
      }
      throw new Error('发送失败：' + ((r && r.error) || '尚未连接信令'));
    },
  });
}
function syncTrPick(el) { el.classList.toggle('pick'); }
function syncTrMove(id) {
  const l = document.getElementById('tr-left'), r = document.getElementById('tr-right');
  if (!l || !r) return;
  const inL = [...l.querySelectorAll('.tr-item')].find(x => x.dataset.id === id);
  if (inL) { inL.classList.remove('pick'); r.appendChild(inL); return; }
  const inR = [...r.querySelectorAll('.tr-item')].find(x => x.dataset.id === id);
  if (inR) { inR.classList.remove('pick'); l.appendChild(inR); }
}
function syncTrAdd() {
  const l = document.getElementById('tr-left'), r = document.getElementById('tr-right');
  if (!l || !r) return;
  [...l.querySelectorAll('.tr-item.pick')].forEach(el => { el.classList.remove('pick'); r.appendChild(el); });
}
function syncTrDel() {
  const l = document.getElementById('tr-left'), r = document.getElementById('tr-right');
  if (!l || !r) return;
  [...r.querySelectorAll('.tr-item.pick')].forEach(el => { el.classList.remove('pick'); l.appendChild(el); });
}
/* ---- 更新 ---- */
async function loadSysUpdater() {
  const cfg = await api('/api/updater/secretkey');
  if (cfg && cfg.ok) {
    if ($('up-sync')) $('up-sync').checked = !!cfg.sync2_server;
    if ($('up-interval') && !$('up-interval').value) $('up-interval').value = cfg.interval;
  }
  const cur = await api('/api/updater/current');
  const selfBox = $('up-self');
  if (selfBox && cur && cur.ok && cur.info) {
    const i = cur.info;
    selfBox.textContent = '本机 ' + (i.machine_id || '—') + ' · 版本 ' + (i.version || '—')
      + ' · 状态 ' + upStatusText(i.status) + ' · 进度 ' + (i.current || 0) + '/' + (i.length || 0)
      + ' · 服务器版本 ' + (i.server_version || '—') + ' · sync2_server=' + (i.sync2_server ? '开' : '关');
  }
  const j = await api('/api/updater/list');
  const box = $('up-list'); if (!box) return;
  if (!j || j.ok === false) {
    box.innerHTML = '<div class="empty-state"><div class="empty-icon">🔄</div>' + esc((j && j.error) || '读取失败') + '</div>';
    return;
  }
  const list = j.list || [];
  sysCtx.updateList = list;
  if (!list.length) { box.innerHTML = '<div class="muted">订阅表为空（点「订阅更新」或等对端上报）</div>'; return; }
  box.innerHTML = '<table class="svc-table"><tr><th>机器</th><th>版本</th><th>状态</th><th>进度</th><th>服务器版本</th><th>同步</th><th style="text-align:right">操作</th></tr>'
    + list.map(i => `<tr><td class="mono">${esc(i.machine_id || '')}</td><td class="mono">${esc(i.version || '—')}</td>`
      + `<td>${esc(upStatusText(i.status))}</td><td class="mono">${esc(i.current || 0)}/${esc(i.length || 0)}</td>`
      + `<td class="mono">${esc(i.server_version || '—')}</td><td>${i.sync2_server ? '开' : '关'}</td>`
      + `<td style="text-align:right"><button class="btn btn-primary btn-sm" onclick="upConfirmOne('${esc(i.machine_id || '')}','${esc(i.version || '')}')">确认升级</button> `
      + `<button class="btn btn-danger btn-sm" onclick="upExitOne('${esc(i.machine_id || '')}')">升级退出</button></td></tr>`).join('')
    + '</table>';
}
async function upToggleSync(v) {
  const j = await api('/api/updater/setsync2server', { method: 'POST', body: JSON.stringify({ sync2_server: v }) });
  if (j && j.ok) toast('sync2_server = ' + (j.sync2_server ? '开' : '关'), 'success');
  else { toast('保存失败：' + ((j && j.error) || '未知原因'), 'error'); loadSysUpdater(); }
}
async function upSaveInterval() {
  const sec = Number(($('up-interval').value || '0'));
  if (!(sec >= 0)) { toast('间隔要填非负整数（秒）', 'error'); return; }
  const j = await api('/api/updater/setinterval', { method: 'POST', body: JSON.stringify({ interval: sec }) });
  if (j && j.ok) toast('检查间隔已设为 ' + j.interval + ' 秒', 'success');
  else { toast('保存失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
async function upCheckSelf() {
  const j = await api('/api/updater/check', { method: 'POST', body: JSON.stringify({ machine_id: '' }) });
  if (j && j.ok) { toast('已触发检查（本机）', 'success'); loadSysUpdater(); }
  else { toast('检查失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
async function upSubscribe() {
  const j = await api('/api/updater/subscribe', { method: 'POST', body: '{}' });
  if (j && j.ok) { toast('已订阅（订阅表已刷新）', 'success'); loadSysUpdater(); }
  else { toast('订阅失败：' + ((j && j.error) || '尚未连接信令'), 'error'); }
}
async function upConfirmOne(machineId, version) {
  if (!machineId) { toast('该行没有 machine_id', 'error'); return; }
  const j = await api('/api/updater/confirm', { method: 'POST', body: JSON.stringify({ machine_id: machineId, version: version }) });
  if (j && j.ok) { toast('已确认 ' + machineId + ' 的升级（' + (version || '') + '）', 'success'); loadSysUpdater(); }
  else { toast('确认失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
async function upExitOne(machineId) {
  if (!machineId) { toast('该行没有 machine_id', 'error'); return; }
  const ok = await dlgConfirm('升级退出（远端）', '让 ' + machineId + ' 走 2605 升级退出（对端会 exit(1) 再靠守护重启）？', '退出', true);
  if (!ok) return;
  const j = await api('/api/updater/exit', { method: 'POST', body: JSON.stringify({ machine_id: machineId }) });
  if (j && j.ok) toast('已发送退出指令给 ' + machineId, 'success');
  else { toast('发送失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
function upServerOut(title, obj) {
  const el = $('up-server');
  if (el) el.textContent = title + '：' + JSON.stringify(obj);
}
async function upQueryServer() {
  const j = await api('/api/updater/server');
  upServerOut('服务器版本', j);
  toast(j && j.ok ? '已读取服务器版本' : '读取失败：' + ((j && j.error) || '未知原因'), j && j.ok ? 'success' : 'error');
}
async function upQueryMsg() {
  const j = await api('/api/updater/msg');
  upServerOut('服务器消息', j);
  toast(j && j.ok ? '已读取服务器消息' : '读取失败：' + ((j && j.error) || '未知原因'), j && j.ok ? 'success' : 'error');
}
async function upConfirmServer() {
  const v = await dlgPrompt('确认服务器升级', '输入服务器版本号（= C# ConfirmServer 的 Version）：', { placeholder: '如 v2.0.22' });
  if (v === null) return;
  const j = await api('/api/updater/confirmserver', { method: 'POST', body: JSON.stringify({ version: (v || '').trim() }) });
  if (j && j.ok) toast('已确认服务器版本 ' + (v || ''), 'success');
  else { toast('发送失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
async function upExitServer() {
  const ok = await dlgConfirm('服务器退出升级', '让服务器走 2609 退出升级（服务器会自行重启）？', '退出', true);
  if (!ok) return;
  const j = await api('/api/updater/exitserver', { method: 'POST', body: '{}' });
  if (j && j.ok) toast('已发送服务器退出指令', 'success');
  else { toast('发送失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
/* ---- 权限 ---- */
async function loadSysAccess() {
  const box = $('ac-list'); if (!box) return;
  if (!sysCtx.accessValues) {
    const v = await api('/api/access/values');
    if (v && v.ok) sysCtx.accessValues = v.list || [];
  }
  const j = await api('/api/access/getaccesss');
  if (!j || j.ok === false) {
    box.innerHTML = '<div class="empty-state"><div class="empty-icon">🔑</div>' + esc((j && j.error) || '读取失败') + '</div>';
    return;
  }
  const list = j.List || {};
  sysCtx.accessList = list;
  const myId = (statusData && statusData.machine_id) || '';
  const keys = Object.keys(list).sort();
  if (!keys.length) {
    box.innerHTML = '<div class="empty-state"><div class="empty-icon">🔑</div>暂无对端权限位图（同组对端上线后 decenter 同步）</div>';
    return;
  }
  const total = (sysCtx.accessValues || []).length || 66;
  box.innerHTML = '<table class="svc-table"><tr><th>机器</th><th>已授权限</th><th style="text-align:right">操作</th></tr>'
    + keys.map(m => {
      const bits = list[m] || [];
      const n = bits.filter(Boolean).length;
      const isMe = (m === myId);
      return `<tr><td class="mono">${esc(m)}${isMe ? ' <span class="badge badge-gray">本机</span>' : ''}</td>`
        + `<td>${esc(n)} / ${esc(total)}</td>`
        + `<td style="text-align:right">${isMe ? '<span class="muted">不能改自己</span>' : (
          `<button class="btn btn-primary btn-sm" onclick="acEditAsk('${esc(m)}')">编辑</button> `
          + `<button class="btn btn-secondary btn-sm" onclick="acSetAll('${esc(m)}',true)">全权</button> `
          + `<button class="btn btn-secondary btn-sm" onclick="acSetAll('${esc(m)}',false)">清空</button> `
          + `<button class="btn btn-danger btn-sm" onclick="acSetApiPassword('${esc(m)}')">改 API 口令</button>`)}</td></tr>`;
    }).join('') + '</table>';
}
async function acRefresh() {
  const j = await api('/api/access/refresh', { method: 'POST', body: '{}' });
  if (j && j.ok) { toast('已推送刷新（版本 ' + j.hash_code + '）', 'success'); loadSysAccess(); }
  else { toast('刷新失败：' + ((j && j.error) || '未知原因'), 'error'); }
}
function acEditAsk(mid) {
  const vals = sysCtx.accessValues || [];
  const bits = sysCtx.accessList[mid] || [];
  const rows = vals.map(x => `<label style="display:flex;gap:6px;align-items:center;font-size:12px;cursor:pointer">`
    + `<input type="checkbox" class="ac-bit" data-v="${x.Value}" ${bits[x.Value] ? 'checked' : ''} style="width:auto">`
    + `<span>${esc(x.Value)}· ${esc(x.Text)} <span class="muted">${esc(x.Name)}</span></span></label>`).join('');
  dialogOpen({
    title: '编辑权限：' + mid,
    okLabel: '保存',
    body: `<div class="muted">勾选 ${esc(mid)} 的权限位（共 ${vals.length || 66} 项，= C# AccessValue）：</div>`
      + '<div style="display:grid;grid-template-columns:1fr 1fr;gap:4px 12px;max-height:50vh;overflow:auto;margin-top:8px">' + rows + '</div>',
    onOk: async () => {
      const arr = new Array(vals.length || 66).fill(false);
      document.querySelectorAll('#dlg-body .ac-bit').forEach(el => { arr[Number(el.dataset.v)] = el.checked; });
      const j = await api('/api/access/setaccess', { method: 'POST', body: JSON.stringify({ ToMachineId: mid, Access: arr }) });
      if (j && j.ok) { toast('权限已下发', 'success'); loadSysAccess(); return true; }
      throw new Error('保存失败：' + ((j && j.error) || '被拒绝（需 Access 权限位 27，且不能改自己）'));
    },
  });
}
async function acSetAll(mid, full) {
  const ok = await dlgConfirm(full ? '授予全部权限' : '清空权限', full ? ('把 ' + mid + ' 的权限设为全权（FullAccess）？') : ('把 ' + mid + ' 的所有权限位清空？'), full ? '授予' : '清空', !full);
  if (!ok) return;
  const body = full
    ? { ToMachineId: mid, FullAccess: true }
    : { ToMachineId: mid, Access: new Array((sysCtx.accessValues || []).length || 66).fill(false) };
  const j = await api('/api/access/setaccess', { method: 'POST', body: JSON.stringify(body) });
  if (j && j.ok) { toast(full ? '已授予全权' : '已清空权限', 'success'); loadSysAccess(); }
  else { toast('下发失败：' + ((j && j.error) || '被拒绝（需 Access 权限位 27）'), 'error'); }
}
async function acSetApiPassword(mid) {
  const v = await dlgPrompt('修改 API 口令：' + mid, '输入新的 API 口令（留空 = 清空）：', { placeholder: '新口令' });
  if (v === null) return;
  const j = await api('/api/access/setapipassword', { method: 'POST', body: JSON.stringify({ MachineId: mid, Password: v }) });
  if (j && j.ok) toast('已下发 API 口令修改', 'success');
  else { toast('失败：' + ((j && j.error) || '被拒绝（需 SetApiPassword 权限位 42，或未登录信令）'), 'error'); }
}
/* ---- 动作参数 ---- */
async function loadSysAction() {
  const cfg = await api('/api/config');
  if (cfg && $('ac-dyn')) $('ac-dyn').value = cfg.action_dyn_arg || '';
  await acLoadStat();
}
async function acLoadStat() {
  const mid = ($('ac-target') ? $('ac-target').value : '').trim();
  const j = await api('/api/action/getserverargs' + (mid ? ('?machine_id=' + encodeURIComponent(mid)) : ''));
  if (j && j.ok && $('ac-stat')) $('ac-stat').value = j.arg || '';
  else if (j && j.ok === false) toast('读取失败：' + ((j && j.error) || '未知原因'), 'error');
}
async function acSaveDyn() {
  const v = ($('ac-dyn').value || '').trim();
  const j = await api('/api/action/setargs', { method: 'POST', body: v });
  if (j && j.ok) toast('动态动作参数已保存', 'success');
  else { toast('保存失败：' + ((j && j.error) || '被拒绝（需 Action 权限位 29）'), 'error'); }
}
async function acSaveStat() {
  const v = ($('ac-stat').value || '').trim();
  const mid = ($('ac-target') ? $('ac-target').value : '').trim();
  const j = await api('/api/action/setserverargs', { method: 'POST', body: JSON.stringify({ Key: mid, Value: v }) });
  if (j && j.ok) toast(mid ? ('已下发给 ' + mid) : '服务器动作参数已保存', 'success');
  else { toast('保存失败：' + ((j && j.error) || '被拒绝（需 Action 权限位 29，或对端不在线）'), 'error'); }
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
