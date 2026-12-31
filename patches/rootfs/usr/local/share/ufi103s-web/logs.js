'use strict';
const $ = (id) => document.getElementById(id);
const LOG_HINTS = {
  system: '系统日志来自 journalctl（当前启动周期），按时间顺序显示最近日志。',
  kernel: '内核日志来自 dmesg（内核环形缓冲区），按时间顺序显示最近日志。'
};

let logType = 'system';
let loading = false;
let timer = null;
let lastText = null;

function setLogMsg(text, kind = 'ok') {
  const el = $('log-msg');
  if (!el) return;
  if (!text) { el.hidden = true; return; }
  el.textContent = text;
  el.className = 'msg' + (kind === 'error' ? ' error' : kind === 'warn' ? ' warn' : '');
  el.hidden = false;
}

function renderLog(data, forceBottom) {
  const view = $('log-view');
  const nearBottom = view.scrollHeight - view.scrollTop - view.clientHeight < 36;
  const prevTop = view.scrollTop;
  const text = data.text || '';
  view.textContent = text || '（当前没有日志）';
  if (forceBottom || nearBottom) {
    view.scrollTop = view.scrollHeight;
  } else {
    view.scrollTop = prevTop;
  }
}

async function loadLogs(manual = false) {
  if (loading) return;
  loading = true;
  const btn = $('log-refresh-btn');
  btn.disabled = true;
  if (manual) btn.textContent = '刷新中…';
  try {
    const lines = $('log-lines').value || '1000';
    const res = await fetch(`/api/logs?type=${encodeURIComponent(logType)}&lines=${encodeURIComponent(lines)}`, {
      credentials: 'same-origin',
      cache: 'no-store'
    });
    if (res.status === 401) {
      window.location.href = '/login';
      return;
    }
    let body = {};
    try { body = await res.json(); } catch (e) {}
    if (!res.ok || body.ok === false) {
      throw new Error(body.error || `加载日志失败 (${res.status})`);
    }
    const data = body.data || {};
    const text = data.text || '';
    if (lastText === null || text !== lastText) {
      renderLog(data, lastText === null);
      lastText = text;
    }
    setLogMsg('');
    $('log-stat').textContent = `${data.title || ''} · 显示 ${data.count || 0} 行 · 更新于 ${data.fetched_time || '-'}`;
  } catch (e) {
    setLogMsg(e.message || '加载日志失败', 'error');
    $('log-stat').textContent = '加载失败';
  } finally {
    loading = false;
    btn.disabled = false;
    btn.textContent = '刷新';
  }
}

function switchType(type, updateUrl = true) {
  if (type !== 'system' && type !== 'kernel') type = 'system';
  logType = type;
  document.querySelectorAll('.log-tab').forEach((btn) => {
    const active = btn.dataset.log === logType;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  $('log-hint').textContent = LOG_HINTS[logType];
  lastText = null;
  $('log-view').textContent = '加载中…';
  $('log-stat').textContent = '等待加载';
  setLogMsg('');
  if (updateUrl) {
    try {
      history.replaceState(null, '', logType === 'kernel' ? '/logs?tab=kernel' : '/logs');
    } catch (e) {}
  }
  loadLogs(false);
}

function downloadLog() {
  const text = $('log-view').textContent || '';
  if (!text) return;
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  const blob = new Blob([text + '\n'], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `ufi103s-${logType}-log-${stamp}.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function scheduleAutoRefresh() {
  if (timer) clearInterval(timer);
  timer = null;
  if ($('log-auto').checked) {
    timer = setInterval(() => {
      if (!document.hidden) loadLogs(false);
    }, 10000);
  }
}

document.querySelectorAll('.log-tab').forEach((btn) => {
  btn.addEventListener('click', () => switchType(btn.dataset.log, true));
});
$('log-lines').addEventListener('change', () => loadLogs(false));
$('log-refresh-btn').addEventListener('click', () => loadLogs(true));
$('log-download-btn').addEventListener('click', downloadLog);
$('log-auto').addEventListener('change', scheduleAutoRefresh);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && $('log-auto').checked) loadLogs(false);
});

const qs = new URLSearchParams(window.location.search);
switchType(qs.get('tab') === 'kernel' ? 'kernel' : 'system', false);
scheduleAutoRefresh();
