'use strict';
let csrf = '';
let currentData = null;
let selectedFile = null;
let uploading = false;

const $ = (id) => document.getElementById(id);

function fmtBytes(n) {
  if (n === null || n === undefined || isNaN(n)) return '-';
  n = Number(n);
  if (n < 1024) return n + ' B';
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
  return n.toFixed(n >= 100 ? 1 : 2) + ' ' + units[i];
}

function fmtDuration(sec) {
  sec = Math.floor(sec || 0);
  const d = Math.floor(sec / 86400); sec %= 86400;
  const h = Math.floor(sec / 3600); sec %= 3600;
  const m = Math.floor(sec / 60); sec %= 60;
  if (d) return `${d}天 ${h}小时 ${m}分`;
  if (h) return `${h}小时 ${m}分`;
  if (m) return `${m}分 ${sec}秒`;
  return `${sec}秒`;
}

function showMsg(id, text, kind = 'ok') {
  const el = $(id);
  if (!el) return;
  if (!text) { el.hidden = true; return; }
  el.textContent = text;
  el.className = 'msg' + (kind === 'error' ? ' error' : kind === 'warn' ? ' warn' : '');
  el.hidden = false;
}

function msg(text, kind = 'ok') { showMsg('upgrade-msg', text, kind); }

function setText(id, text) {
  const el = $(id);
  if (!el) return;
  const next = text || '-';
  if (el.textContent !== next) el.textContent = next;
}

function setBar(id, value) {
  const el = $(id);
  if (!el) return;
  const pct = Math.max(0, Math.min(100, Number(value) || 0));
  const next = pct.toFixed(1) + '%';
  if (el.style.width !== next) el.style.width = next;
}

function parseNetwork(lines) {
  return (Array.isArray(lines) ? lines : []).map((line) => {
    const parts = String(line || '').trim().split(/\s+/).filter(Boolean);
    if (!parts.length) return null;
    return { name: parts[0], state: parts[1] || 'UNKNOWN', addrs: parts.slice(2) };
  }).filter(Boolean);
}

function renderNetwork(lines) {
  const box = $('st-net');
  if (!box) return;
  const key = JSON.stringify(Array.isArray(lines) ? lines : []);
  if (box.dataset.networkKey === key) return;
  const wasOpen = !!box.querySelector('details.net-more[open]');
  box.dataset.networkKey = key;
  box.textContent = '';
  const items = parseNetwork(lines);
  if (!items.length) {
    const empty = document.createElement('div');
    empty.className = 'net-empty';
    empty.textContent = '暂无网络接口信息';
    box.appendChild(empty);
    return;
  }
  const active = items.filter((it) => it.name !== 'lo' && it.state !== 'DOWN');
  const rest = items.filter((it) => !active.includes(it));
  if (active.length) {
    const grid = document.createElement('div');
    grid.className = 'net-grid';
    active.forEach((it) => {
      const card = document.createElement('div');
      card.className = 'net-card';
      const head = document.createElement('div');
      head.className = 'net-card-head';
      const dot = document.createElement('span');
      dot.className = 'net-dot' + (it.state === 'UP' ? ' ok' : '');
      const name = document.createElement('span');
      name.className = 'net-name mono';
      name.textContent = it.name;
      const tag = document.createElement('span');
      tag.className = 'tag ' + (it.state === 'UP' ? 'ok' : '');
      tag.textContent = it.state === 'UP' ? '运行中' : it.state;
      head.append(dot, name, tag);
      card.appendChild(head);
      const addrs = document.createElement('div');
      addrs.className = 'net-addrs';
      if (it.addrs.length) {
        it.addrs.forEach((addr) => {
          const chip = document.createElement('span');
          chip.className = 'net-addr mono';
          chip.textContent = addr;
          addrs.appendChild(chip);
        });
      } else {
        const none = document.createElement('span');
        none.className = 'net-no-addr';
        none.textContent = '无 IP 地址';
        addrs.appendChild(none);
      }
      card.appendChild(addrs);
      grid.appendChild(card);
    });
    box.appendChild(grid);
  }
  if (rest.length) {
    const details = document.createElement('details');
    details.className = 'net-more';
    const summary = document.createElement('summary');
    summary.textContent = `其他接口（${rest.length} 个）`;
    details.appendChild(summary);
    if (wasOpen) details.open = true;
    const grid = document.createElement('div');
    grid.className = 'net-more-grid';
    rest.forEach((it) => {
      const item = document.createElement('span');
      item.className = 'net-more-item';
      const name = document.createElement('span');
      name.className = 'mono';
      name.textContent = it.name;
      const state = document.createElement('span');
      state.textContent = it.state;
      item.append(name, state);
      if (it.addrs.length) item.title = it.addrs.join('\n');
      grid.appendChild(item);
    });
    details.appendChild(grid);
    box.appendChild(details);
  }
}

function summarizeMounts(mounts) {
  const raw = Array.isArray(mounts) ? mounts : [];
  const hasOverlay = raw.some((line) => /^overlay \/ /.test(line) || line.includes('lowerdir='));
  const persist = raw.find((line) => line.split(/\s+/)[1] === '/mnt/ufi103s');
  const lines = [];
  lines.push(hasOverlay ? '系统：只读系统 + 可写配置层' : '系统：未检测到只读系统覆盖层');
  if (hasOverlay && persist) {
    const parts = persist.split(/\s+/);
    const fstype = parts[2] || 'f2fs';
    return `持久化 /mnt/ufi103s · ${fstype} 可读写 · 只读系统+配置层`;
  }
  if (persist) {
    const parts = persist.split(/\s+/);
    const fstype = parts[2] || 'f2fs';
    lines.push(`持久化：/mnt/ufi103s（${fstype}，可读写）`);
  } else {
    lines.push('持久化：/mnt/ufi103s（未挂载）');
  }
  return lines.join('\n');
}

let clockBaseEpoch = 0;
let clockBaseAt = 0;
let clockOffsetSec = 0;
let clockTz = '';
let clockNtpSynced = null;
let clockOffsetText = '';

function pad2(n) { return String(n).padStart(2, '0'); }

function renderClock() {
  const valueEl = $('system-clock');
  if (!valueEl) return;
  if (!clockBaseEpoch) {
    valueEl.textContent = '--:--:--';
    const shortEl = $('system-clock-short');
    if (shortEl) shortEl.textContent = '--:--';
    return;
  }
  const epoch = clockBaseEpoch + Math.floor((Date.now() - clockBaseAt) / 1000);
  const d = new Date((epoch + clockOffsetSec) * 1000);
  const date = `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
  const tm = `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`;
  valueEl.textContent = `${date} ${tm}`;
  const shortEl = $('system-clock-short');
  if (shortEl) shortEl.textContent = `${date.slice(5)} ${tm.slice(0, 5)}`;
  const tzEl = $('system-clock-tz');
  if (tzEl) tzEl.textContent = clockTz ? `(${clockTz})` : '';
  const ntpEl = $('system-clock-ntp');
  if (ntpEl) {
    if (clockNtpSynced === null) {
      ntpEl.textContent = 'NTP 检测中';
      ntpEl.className = 'clock-ntp';
    } else if (clockNtpSynced) {
      ntpEl.textContent = 'NTP 已同步';
      ntpEl.className = 'clock-ntp ok';
    } else {
      ntpEl.textContent = 'NTP 未同步';
      ntpEl.className = 'clock-ntp warn';
    }
  }
  const box = $('top-clock');
  if (box) {
    const ntpText = clockNtpSynced ? 'NTP 已同步' : 'NTP 未同步';
    box.title = `设备系统时间：${date} ${tm} ${clockTz}${clockOffsetText ? ' ' + clockOffsetText : ''} · ${ntpText}`;
  }
}

async function syncClock() {
  try {
    const res = await apiFetch('/api/system/time');
    const t = res.data || {};
    clockBaseEpoch = Number(t.epoch || 0);
    clockBaseAt = Date.now();
    clockOffsetSec = Number(t.utc_offset || 0);
    clockTz = t.timezone || '';
    clockOffsetText = t.utc_offset_text || '';
    clockNtpSynced = !!t.ntp_synced;
    renderClock();
  } catch (e) {
    // 时钟同步失败时保留上次显示，不干扰正常刷新与升级操作。
  }
}

async function apiFetch(path, opts = {}) {
  const res = await fetch(path, opts);
  if (res.status === 401) {
    window.location.href = '/login';
    throw new Error('未登录');
  }
  let data = {};
  try { data = await res.json(); } catch (e) {}
  if (!res.ok || data.ok === false) {
    throw new Error(data.error || `请求失败 (${res.status})`);
  }
  return data;
}

async function postJson(path, body = {}) {
  return apiFetch(path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrf
    },
    body: JSON.stringify(body)
  });
}

let storagePollTimer = null;

function setModeBadge(el, text, tone) {
  if (!el) return;
  el.textContent = text;
  el.className = 'res-value mode-badge ' + (tone || 'neutral');
}

function renderModeFacts(el, rows) {
  if (!el) return;
  while (el.firstChild) el.removeChild(el.firstChild);
  (rows || []).forEach((row) => {
    if (!row || !row.length) return;
    const label = row[0];
    const text = row[1];
    if (!text) return;
    const item = document.createElement('div');
    item.className = 'mode-fact' + (row[2] ? ' ' + row[2] : '');
    const key = document.createElement('span');
    key.className = 'mode-fact-label';
    key.textContent = label || '';
    const val = document.createElement('span');
    val.className = 'mode-fact-text';
    val.textContent = text;
    item.appendChild(key);
    item.appendChild(val);
    el.appendChild(item);
  });
}

function renderStorageMode(data) {
  const st = data.storage || {};
  const op = st.operation || {};
  const enabled = !!st.usb_mode_enabled;
  const ready = !!st.usb_ready;
  const fallbackActive = !!st.usb_fallback_active;
  const fallbackInfo = st.usb_fallback || {};
  const boot = st.usb_boot || {};
  const running = op.state === 'running';
  const title = $('storage-mode-title');
  const detail = $('storage-mode-detail');
  const badge = $('storage-mode-badge');
  const facts = $('storage-mode-facts');
  if (!title || !detail || !badge || !facts) return;
  let warning = st.usb_warning || '';
  const reason = fallbackInfo.reason || st.usb_failure || '挂载或校验失败';
  if (!enabled) {
    setModeBadge(badge, 'eMMC', 'neutral');
    title.textContent = '内置 eMMC（默认模式）';
    detail.textContent = '升级包暂存当前存放在内置 eMMC。';
    renderModeFacts(facts, [
      ['作用', '把升级包暂存放进 U 盘。'],
      ['不影响', '系统设置与应用数据仍在内置 eMMC。'],
      ['前提', '接入 1 个 ext4 格式、卷标 ufi103s-usb 的 U 盘。'],
      ['启用流程', '点“启用 U 盘模式” → 自动检查、迁移并校验 → 通过后才生效。'],
    ]);
  } else if (ready) {
    setModeBadge(badge, 'U 盘', 'ok');
    title.textContent = 'U 盘模式（已启用）';
    detail.textContent = `升级包暂存已存到 U 盘（${st.usb_mount || '-'}）。`;
    renderModeFacts(facts, [
      ['保持不变', '系统设置与应用数据仍在内置 eMMC，系统 overlay 不放到 U 盘。', 'keep'],
      ['更换 U 盘', '接入新的 ext4、卷标 ufi103s-usb 的 U 盘（旧盘可用时保持同时接入）。'],
      ['切换方式', '点“迁移到新 U 盘”，校验通过后自动切换。'],
    ]);
  } else if (fallbackActive) {
    setModeBadge(badge, '已回退', 'danger');
    title.textContent = 'U 盘模式（已回退 eMMC）';
    detail.textContent = `U 盘不可用（${reason}）。已改用内置 eMMC，期间升级包暂存写入 eMMC。`;
    renderModeFacts(facts, [
      ['数据保护', '回退数据保留在 eMMC，U 盘恢复后不会自动切回，避免两份数据不一致。', 'warn'],
      ['继续用原盘', '先点“回退到 eMMC（保留回退数据）”，再重新启用并迁移。'],
      ['换新盘', '接入新盘后直接点“迁移到新 U 盘”，用 eMMC 回退数据迁移。'],
    ]);
    if (!warning) warning = `U 盘模式已启用，但当前 U 盘不可用，已回退 eMMC：${reason}`;
  } else if (st.usb_state === 'failed' || boot.result === 'fallback') {
    const why = st.usb_state === 'failed' ? reason : '这次启动没有找到 U 盘';
    setModeBadge(badge, '未启用', 'danger');
    title.textContent = 'U 盘模式（当前使用 eMMC）';
    detail.textContent = `${why}。升级包暂存先写入内置 eMMC。`;
    renderModeFacts(facts, [
      ['重试', '重新插好 U 盘后，可再次点“启用 U 盘模式”。'],
      ['关闭', '或点“强制回退到 eMMC”，仅关闭 U 盘模式并保留 eMMC 数据。'],
      ['换新盘', '接入新盘后可直接点“迁移到新 U 盘”。'],
    ]);
    if (!warning) warning = `U 盘模式已启用，但当前 U 盘不可用，已改用内置 eMMC：${why}`;
  } else {
    setModeBadge(badge, '检查中', 'warn');
    title.textContent = '正在检查 U 盘…';
    detail.textContent = '正在检查并挂载 U 盘；检查完成前，升级包先暂存在 eMMC。';
    renderModeFacts(facts, [
      ['完成后', '校验通过会自动切换为 U 盘模式。'],
      ['说明', '系统设置与应用数据始终保留在内置 eMMC。', 'keep'],
    ]);
  }
  showMsg('storage-mode-warning', warning, 'warn');
  if (op.message) {
    const kind = op.state === 'error' ? 'error' : op.state === 'running' ? 'warn' : 'ok';
    const prefix = op.state === 'running' ? '处理中：' : (op.state === 'error' ? '失败：' : '完成：');
    showMsg('storage-mode-msg', prefix + op.message, kind);
  } else {
    showMsg('storage-mode-msg', '');
  }
  const ssdPending = !!((st.ssd || {}).pending_active);
  const busy = running || !!data.pending || uploading || ssdPending;
  const enBtn = $('storage-enable-btn');
  const disBtn = $('storage-disable-btn');
  const migBtn = $('storage-migrate-btn');
  const usbUnavailable = enabled && !ready && st.usb_state === 'failed' && !fallbackActive;
  if (enBtn) {
    enBtn.hidden = enabled;
    enBtn.disabled = busy;
  }
  if (disBtn) {
    disBtn.hidden = !enabled;
    disBtn.disabled = busy;
    disBtn.textContent = fallbackActive
      ? '回退到 eMMC（保留回退数据）'
      : (usbUnavailable ? '强制回退到 eMMC' : '回退到 eMMC');
    disBtn.className = 'btn ' + (usbUnavailable && !fallbackActive ? 'danger' : 'ghost');
  }
  if (migBtn) {
    migBtn.hidden = !enabled;
    migBtn.disabled = busy;
  }
  if (running && !storagePollTimer) {
    storagePollTimer = setTimeout(() => {
      storagePollTimer = null;
      refresh(false);
    }, 1500);
  } else if (!running && storagePollTimer) {
    clearTimeout(storagePollTimer);
    storagePollTimer = null;
  }
}

function renderSsdMode(data) {
  const sd = ((data.storage || {}).ssd) || {};
  const enabled = !!sd.enabled;
  const pendingInfo = sd.pending || {};
  const hasPending = !!sd.pending_active;
  const fallbackActive = !!sd.fallback_active;
  const fallbackInfo = sd.fallback || {};
  const boot = sd.boot || {};
  const lastOp = sd.last_op || {};
  const active = !!sd.active;
  const title = $('ssd-mode-title');
  const detail = $('ssd-mode-detail');
  const badge = $('ssd-mode-badge');
  const facts = $('ssd-mode-facts');
  if (!title || !detail || !badge || !facts) return;
  let warning = sd.warning || '';
  if (hasPending) {
    const act = pendingInfo.action || '';
    const actName = { enable: '启用', disable: '回退 eMMC', migrate: '迁移到新 SSD' }[act] || '变更';
    const whenReboot = act === 'disable'
      ? '把外接 SSD 上的整个 overlay 与应用数据迁回内置 eMMC 并校验。'
      : (act === 'migrate'
        ? '把整个 overlay 与应用数据迁移到新 SSD 并校验。'
        : '把整个 overlay 与应用数据迁移到外接 SSD 并校验。');
    setModeBadge(badge, '待重启', 'warn');
    title.textContent = '高性能外置模式（待重启生效）';
    detail.textContent = `待应用任务：${actName}。点击“重启并应用”后才会迁移并校验。`;
    const rows = [
      ['重启时', whenReboot],
      ['失败处理', '迁移校验失败会保留原模式，不会只切换一部分数据。'],
      ['注意', '迁移期间保持供电，不要断电或拔盘。', 'warn'],
    ];
    if (act === 'enable' || act === 'migrate') {
      rows.push(['清理范围', '旧盘只清理旧的 overlay 与应用数据目录，不影响 /music 和其他文件。']);
    }
    renderModeFacts(facts, rows);
  } else if (!enabled) {
    setModeBadge(badge, 'eMMC', 'neutral');
    title.textContent = '内置 eMMC（默认模式）';
    detail.textContent = '整个系统可写层（overlay）与应用数据当前都在内置 eMMC，未使用外接 SSD。';
    renderModeFacts(facts, [
      ['启用后', '整个 overlay（设置、配置和运行改动）与应用数据改在外接 SSD 上运行。'],
      ['主要收益', '减少内置 eMMC 写入与磨损，并提升读写速度；eMMC 保留回退副本。', 'keep'],
      ['前提', '接入 1 个 ext4 格式、卷标 ufi103s-ssd 的外接 SSD。'],
      ['启用流程', '点“启用”生成任务 → 点“重启并应用” → 启动时检查速度、容量并迁移校验，通过才启用。'],
    ]);
  } else if (fallbackActive || !active) {
    setModeBadge(badge, '已回退', 'danger');
    title.textContent = '高性能外置模式（已回退 eMMC）';
    const reason = fallbackInfo.reason || boot.reason || '外接 SSD 不可用';
    detail.textContent = `外接 SSD 不可用（${reason}）。已改用内置 eMMC 运行，回退数据仍保留在 eMMC。`;
    renderModeFacts(facts, [
      ['数据保护', 'SSD 恢复后不会自动切回，避免两份数据不一致。', 'warn'],
      ['恢复使用', '接入新 SSD 后点“迁移到新 SSD”，重启时迁移校验。'],
      ['关闭模式', '点“回退到 eMMC”，保留回退数据并回到默认 eMMC。'],
    ]);
    if (!warning) warning = `高性能外置模式已启用，但外接 SSD 不可用，已改用内置 eMMC：${reason}`;
  } else {
    setModeBadge(badge, 'SSD', 'ok');
    title.textContent = '高性能外置模式（已启用）';
    detail.textContent = `整个 overlay 与应用数据正在外接 SSD 上运行（${sd.source || sd.mount || '-'}）；eMMC 保留回退副本。`;
    renderModeFacts(facts, [
      ['主要收益', '系统设置、配置和改动都写入外接 SSD，减少 eMMC 磨损并提升速度。', 'keep'],
      ['更换 SSD', '接入 ext4、卷标 ufi103s-ssd 的新盘（旧盘可同时接着）。'],
      ['切换方式', '点“迁移到新 SSD”，重启时迁移校验并清理旧盘旧数据。'],
      ['回退 eMMC', '点“回退到 eMMC”，重启时迁移校验后切回。'],
    ]);
  }
  showMsg('ssd-mode-warning', warning, 'warn');
  let opMessage = '';
  let opKind = 'ok';
  if (hasPending) {
    const map = { enable: '启用', disable: '回退 eMMC', migrate: '迁移到新 SSD' };
    opMessage = `待应用：${map[pendingInfo.action] || pendingInfo.action || '外置存储变更'}（请重启设备）`;
    opKind = 'warn';
  } else if (lastOp.action) {
    const act = { enable: '启用', disable: '回退', migrate: '迁移' }[lastOp.action] || lastOp.action;
    if (lastOp.result === 'error') {
      opMessage = `${act}失败：${lastOp.reason || '未知原因'}`;
      opKind = 'error';
    } else {
      opMessage = `${act}完成${lastOp.reason ? '：' + lastOp.reason : ''}`;
      opKind = 'ok';
    }
  }
  showMsg('ssd-mode-msg', opMessage, opKind);
  const storageOp = ((data.storage || {}).operation) || {};
  const storageRunning = storageOp.state === 'running';
  const busy = !!data.pending || uploading || hasPending || storageRunning;
  const hardBusy = !!data.pending || uploading || storageRunning;
  const enBtn = $('ssd-enable-btn');
  const disBtn = $('ssd-disable-btn');
  const migBtn = $('ssd-migrate-btn');
  const cancelBtn = $('ssd-cancel-btn');
  const rebootBtn = $('ssd-reboot-btn');
  const unavailable = enabled && !active && !fallbackActive;
  if (enBtn) {
    enBtn.hidden = enabled || hasPending;
    enBtn.disabled = busy;
  }
  if (disBtn) {
    disBtn.hidden = !enabled || hasPending;
    disBtn.disabled = busy;
    disBtn.textContent = fallbackActive
      ? '回退到 eMMC（保留回退数据）'
      : (unavailable ? '强制回退到 eMMC' : '回退到 eMMC');
    disBtn.className = 'btn ' + (unavailable ? 'danger' : 'ghost');
  }
  if (migBtn) {
    migBtn.hidden = !enabled || hasPending;
    migBtn.disabled = busy;
  }
  if (cancelBtn) {
    cancelBtn.hidden = !hasPending;
    cancelBtn.disabled = hardBusy;
  }
  if (rebootBtn) {
    rebootBtn.hidden = !hasPending;
    rebootBtn.disabled = hardBusy;
  }
}

function renderData(data) {
  currentData = data;
  csrf = data.csrf || csrf;
  renderStorageMode(data);
  renderSsdMode(data);
  const rel = data.release || {};
  const cur = data.current || {};
  const version = rel.VERSION || cur.version || '-';
  setText('st-version', version);
  const osInfo = data.os || {};
  const osVer = osInfo.debian_version || osInfo.version_id || '';
  const osStrong = osVer ? `Debian ${osVer}${osInfo.codename ? `（${osInfo.codename}）` : ''}` : (osInfo.pretty_name || osInfo.name || '-');
  setText('st-os', osStrong);
  const osSmallEl = $('st-os-version');
  if (osSmallEl) osSmallEl.style.display = 'none';
  setText('st-kernel', (rel.KERNEL || cur.kernel || '-').replace(/-ufi103s$/, ''));
  setText('st-uptime', `已运行 ${fmtDuration(data.uptime)}`);
  const curSize = Number(cur.squashfs_size || 0);
  let rootfsText = curSize ? `rootfs · ${fmtBytes(curSize)}` : 'rootfs';
  if (cur.version && cur.version !== version && curSize) rootfsText = `rootfs ${cur.version} · ${fmtBytes(curSize)}`;
  setText('st-rootfs', rootfsText);
  setText('st-sha', cur.sha256 ? cur.sha256.slice(0, 10) + '…' : '-');
  const bootEl = $('st-bootok');
  if (bootEl) {
    bootEl.className = data.boot_ok ? '' : 'warn';
    bootEl.textContent = data.boot_ok
      ? `已确认启动 · 尝试 ${data.boot_tries ?? 0}`
      : `未确认启动 · 尝试 ${data.boot_tries ?? 0}`;
  }

  const mem = data.memory || {};
  if (mem.total) {
    const memPct = Math.round((mem.total - mem.available) * 100 / mem.total);
    setText('st-mem', `可用 ${fmtBytes(mem.available)} / 总计 ${fmtBytes(mem.total)}`);
    setText('st-mem-pct', `已用 ${memPct}%`);
    setBar('st-mem-bar', memPct);
  } else {
    setText('st-mem', '-');
    setText('st-mem-pct', '-');
    setBar('st-mem-bar', 0);
  }
  const z = data.zram || {};
  const sw = data.swap || {};
  if (sw.total) {
    const used = Number.isFinite(sw.used) ? sw.used : Math.max(0, sw.total - (sw.free || 0));
    const swapPct = Math.round(used * 100 / sw.total);
    setText('st-zram', `已用 ${fmtBytes(used)} / ${fmtBytes(sw.total)} · 空闲 ${fmtBytes(Math.max(0, sw.total - used))}`);
    setText('st-zram-pct', `已用 ${swapPct}%`);
    setBar('st-zram-bar', swapPct);
  } else if (z.present) {
    setText('st-zram', 'zram 已启用，未作为 Swap 挂载');
    setText('st-zram-pct', '-');
    setBar('st-zram-bar', 0);
  } else {
    setText('st-zram', '未启用');
    setText('st-zram-pct', '-');
    setBar('st-zram-bar', 0);
  }
  const swapUsedNow = Number(sw.used ?? Math.max(0, (sw.total || 0) - (sw.free || 0)));
  if (z.present && swapUsedNow > 0) {
    $('st-zram-mem').style.display = '';
    $('st-zram-ratio').style.display = '';
    setText('st-zram-mem', `物理内存 ${fmtBytes(z.mem_used || 0)} · 压缩数据 ${fmtBytes(z.compr_size || 0)}`);
    if (z.compr_size > 0 && z.orig_size > 0) {
      setText('st-zram-ratio', `压缩比 ${(z.orig_size / z.compr_size).toFixed(2)}x（${z.algo || '-'}）`);
    } else {
      setText('st-zram-ratio', `暂存量很小（${z.algo || '-'}）`);
    }
  } else {
    $('st-zram-mem').style.display = 'none';
    $('st-zram-ratio').style.display = 'none';
    setText('st-zram-mem', '-');
    setText('st-zram-ratio', '-');
  }
  const dr = (data.disks || {}).root || null;
  const dp = (data.disks || {}).persist || null;
  const st = dp || dr;
  if (st && st.total) {
    const diskPct = Math.round(st.used * 100 / st.total);
    setText('st-disk-persist', `已用 ${fmtBytes(st.used)} / ${fmtBytes(st.total)} · 可用 ${fmtBytes(st.free)}`);
    setText('st-disk-pct', `已用 ${diskPct}%`);
    setBar('st-disk-persist-bar', diskPct);
  } else {
    setText('st-disk-persist', '-');
    setText('st-disk-pct', '-');
    setBar('st-disk-persist-bar', 0);
  }
  renderNetwork(data.network || []);

  const pend = data.pending;
  $('pending-box').classList.toggle('is-idle', !pend);
  if (pend) {
    $('upload-area').hidden = true;
    const tb = $('upload-toggle-btn');
    if (tb) tb.textContent = '上传新固件';
  }
  const dot = $('pending-dot');
  const box = $('pending-actions');
  if (pend) {
    dot.className = 'dot warn';
    setText('pending-title', `待重启升级：${pend.version || '-'}`);
    const pendStore = pend.storage === 'usb' ? 'U 盘' : 'eMMC';
    setText('pending-detail', `大小 ${fmtBytes(pend.size)} · 内核 ${pend.kernel || '-'} · 存储 ${pendStore} · SHA256 ${pend.sha256 || '-'} · 文件${pend.payload_present ? '已就绪' : '缺失'}`);
    box.hidden = false;
  } else {
    dot.className = 'dot ok';
    setText('pending-title', '当前没有待重启的升级包');
    setText('pending-detail', '上传固件并校验通过后，点击“重启并升级”应用。');
    box.hidden = true;
  }
  const lu = data.last_upgrade || {};
  if (lu.version) {
    const t = lu.time ? new Date(Number(lu.time) * 1000).toLocaleString() : '';
    setText('st-last-upgrade', `${lu.version}${t ? ' · ' + t : ''}`);
  } else {
    setText('st-last-upgrade', '暂无记录');
  }
  const fail = data.failed || {};
  setText('st-failed', fail.reason ? `${fail.reason}${fail.time ? ' · ' + new Date(Number(fail.time) * 1000).toLocaleString() : ''}` : '无');

  $('plain-reboot-btn').disabled = !!pend || uploading;
  $('factory-reset-btn').disabled = !!pend || uploading;
  $('fullboot-btn').disabled = !!pend || uploading;
  $('upload-btn').disabled = !selectedFile || uploading || !!pend;
  if (pend) {
    $('file-hint').textContent = '请先重启应用或取消当前待升级包';
  } else if (selectedFile) {
    $('file-hint').textContent = `${selectedFile.name} · ${fmtBytes(selectedFile.size)}`;
  } else {
    $('file-hint').textContent = '尚未选择文件';
  }
}

let lastUpdateText = '--:--:--';
function markUpdated(ok) {
  const el = $('st-updated');
  if (!el) return;
  if (ok) {
    const d = new Date();
    const p = (n) => String(n).padStart(2, '0');
    lastUpdateText = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }
  el.textContent = ok ? `最后更新 ${lastUpdateText}` : `连接中断 · 最后更新 ${lastUpdateText}`;
  el.classList.toggle('stale', !ok);
}

let refreshInFlight = false;
let refreshQueued = false;

async function refresh(showError = false) {
  if (refreshInFlight) {
    refreshQueued = true;
    return;
  }
  refreshInFlight = true;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await apiFetch('/api/status', {signal: controller.signal, cache: 'no-store'});
    renderData(res.data);
    markUpdated(true);
  } catch (e) {
    markUpdated(false);
    if (showError) {
      const text = e && e.name === 'AbortError' ? '状态读取超时，请稍后刷新重试' : e.message;
      msg(text, 'error');
    }
  } finally {
    clearTimeout(timer);
    refreshInFlight = false;
    if (refreshQueued) {
      refreshQueued = false;
      setTimeout(() => refresh(false), 0);
    }
  }
}

async function uploadFirmware(retried = false) {
  if (!selectedFile || uploading) return;
  if (!retried && !await uiConfirm({
    title: '上传并校验固件',
    badge: fmtBytes(selectedFile.size),
    lead: `将上传 ${selectedFile.name} 并校验 SHA256。`,
    note: '上传完成后仍需点击“重启并升级”才会应用。',
    confirmText: '开始上传',
  })) return;
  uploading = true;
  $('upload-btn').disabled = true;
  $('progress-wrap').hidden = false;
  $('progress-bar').style.width = '0%';
  $('progress-text').textContent = '0%';
  msg('正在上传并计算 SHA256…', 'warn');

  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/api/upgrade', true);
  xhr.setRequestHeader('Content-Type', 'application/octet-stream');
  xhr.setRequestHeader('X-CSRF-Token', csrf);
  xhr.upload.onprogress = (ev) => {
    if (!ev.lengthComputable) return;
    const pct = Math.round((ev.loaded / ev.total) * 100);
    $('progress-bar').style.width = pct + '%';
    $('progress-text').textContent = `${pct}% · ${fmtBytes(ev.loaded)} / ${fmtBytes(ev.total)}`;
  };
  xhr.onload = async () => {
    uploading = false;
    $('upload-btn').disabled = false;
    let data = {};
    try { data = JSON.parse(xhr.responseText || '{}'); } catch (e) {}
    if (xhr.status >= 200 && xhr.status < 300 && data.ok) {
      $('progress-bar').style.width = '100%';
      $('progress-text').textContent = '上传和校验完成';
      msg(`固件 ${data.manifest.version} 上传并校验成功。点击“重启并升级”应用新系统。`, 'ok');
      selectedFile = null;
      $('fw-file').value = '';
    } else if (data.retry_emmc && !retried && selectedFile) {
      msg(data.error || 'U 盘写入失败，自动改用内置存储重试…', 'warn');
      $('progress-bar').style.width = '0%';
      $('progress-text').textContent = '0%';
      setTimeout(() => { uploadFirmware(true); }, 500);
      return;
    } else {
      msg(data.error || `上传失败 (HTTP ${xhr.status})`, 'error');
    }
    await refresh();
  };
  xhr.onerror = async () => {
    uploading = false;
    $('upload-btn').disabled = false;
    msg('上传失败：网络中断或服务器出错', 'error');
    await refresh();
  };
  xhr.send(selectedFile);
}

$('fw-file').addEventListener('change', (e) => {
  selectedFile = e.target.files && e.target.files[0] ? e.target.files[0] : null;
  msg('');
  if (currentData) renderData(currentData);
});
$('upload-toggle-btn').addEventListener('click', () => {
  const area = $('upload-area');
  area.hidden = !area.hidden;
  $('upload-toggle-btn').textContent = area.hidden ? '上传新固件' : '收起上传区';
});
$('upload-btn').addEventListener('click', () => uploadFirmware(false));
$('refresh-btn').addEventListener('click', () => refresh(true));
$('reboot-upgrade-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '重启并写入新系统',
    badge: '升级',
    danger: true,
    lead: '升级会清空持久化配置并使用新固件默认值；重启期间设备会暂时离线。',
    confirmText: '确认并重启',
  })) return;
  try {
    await postJson('/api/upgrade/reboot');
    msg('设备正在重启并升级，请等待 1～2 分钟后重新访问。', 'warn');
    $('pending-actions').hidden = true;
  } catch (e) {
    msg(e.message, 'error');
  }
});
$('cancel-upgrade-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '取消待升级固件',
    badge: '删除暂存',
    danger: true,
    lead: '将删除已上传的待升级固件暂存文件，当前运行系统不受影响。',
    confirmText: '确认取消',
  })) return;
  try {
    await postJson('/api/upgrade/cancel');
    msg('已取消待升级固件。', 'ok');
    await refresh();
  } catch (e) {
    msg(e.message, 'error');
  }
});
$('plain-reboot-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '立即重启设备',
    lead: '设备将重启并暂时离线，重启后恢复当前配置。',
    confirmText: '确认重启',
  })) return;
  try {
    await postJson('/api/reboot');
    $('reboot-msg').textContent = '设备正在重启…';
  } catch (e) {
    $('reboot-msg').textContent = e.message;
  }
});
$('storage-enable-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '启用 U 盘模式',
    badge: '自动检查并迁移',
    lead: '请确认只接入了 1 个 ext4 格式、卷标 ufi103s-usb 的 U 盘。',
    blocks: [
      {
        title: '启用后',
        items: [
          '升级包暂存改存到 U 盘',
          '系统设置与应用数据仍留在内置 eMMC',
        ],
      },
      {
        title: '系统自动执行',
        items: [
          '检查 U 盘是否已挂载、可写，并检查性能与剩余空间',
          '迁移升级暂存，完成后回读校验',
          '全部通过才启用；未通过会保持内置 eMMC',
        ],
      },
    ],
    note: '迁移期间请不要拔出 U 盘或断电。',
    confirmText: '检查并启用',
  })) return;
  try {
    showMsg('storage-mode-msg', '正在启动启用任务…', 'warn');
    await postJson('/api/storage-mode/enable', {});
    await refresh(false);
  } catch (e) {
    showMsg('storage-mode-msg', e.message, 'error');
  }
});
$('storage-disable-btn').addEventListener('click', async () => {
  const st = (currentData || {}).storage || {};
  const fallbackActive = !!st.usb_fallback_active;
  const force = !!st.usb_mode_enabled && !st.usb_ready && st.usb_state === 'failed' && !fallbackActive;
  const opts = fallbackActive ? {
    title: '回退到 eMMC 模式',
    badge: '保留回退数据',
    lead: '将关闭 U 盘模式并卸载 U 盘，保留 eMMC 上的回退数据。',
    blocks: [{
      title: '保留内容',
      tone: 'keep',
      items: [
        'eMMC 上的升级暂存',
        '不会用旧 U 盘数据覆盖 eMMC 回退数据',
      ],
    }],
    note: '之后如果还要使用原 U 盘，请重新启用并完成迁移校验。',
    confirmText: '确认回退',
  } : (force ? {
    title: '强制回退到 eMMC 模式',
    badge: 'U 盘不可用',
    danger: true,
    lead: '当前 U 盘无法读取，不能把 U 盘数据迁回 eMMC。',
    blocks: [{
      title: '将执行',
      tone: 'danger',
      items: [
        '关闭 U 盘模式，不再使用当前 U 盘',
        '保留 eMMC 上的升级暂存',
      ],
    }],
    note: '之后重启将不再探测该 U 盘。',
    confirmText: '强制回退',
  } : {
    title: '回退到 eMMC 模式',
    badge: '迁移并校验',
    lead: '将把 U 盘上的升级暂存迁回内置 eMMC。',
    blocks: [{
      title: '完成后',
      items: [
        '回读校验迁移结果',
        '关闭 U 盘模式并卸载 U 盘',
      ],
    }],
    note: '校验通过后才会关闭 U 盘模式。',
    confirmText: '确认回退',
  });
  if (!await uiConfirm(opts)) return;
  try {
    showMsg('storage-mode-msg', '正在启动回退任务…', 'warn');
    await postJson('/api/storage-mode/disable', {force});
    await refresh(false);
  } catch (e) {
    showMsg('storage-mode-msg', e.message, 'error');
  }
});
$('storage-migrate-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '迁移到新 U 盘',
    badge: '运行期迁移',
    lead: '请接入 1 个 ext4 格式、卷标 ufi103s-usb 的新 U 盘；旧盘可用时请保持同时接入。',
    blocks: [
      {
        title: '迁移内容',
        items: [
          '升级暂存',
          '迁移完成后自动回读校验，通过才切换',
        ],
      },
      {
        title: '旧盘不可用时',
        items: ['使用内置 eMMC 中的回退数据迁移'],
      },
      {
        title: '不会改动',
        tone: 'keep',
        items: ['系统设置与应用数据仍在内置 eMMC'],
      },
    ],
    note: '无需重刷系统；迁移期间请保持供电，不要拔盘或断电。',
    confirmText: '开始迁移',
  })) return;
  try {
    showMsg('storage-mode-msg', '正在启动迁移任务…', 'warn');
    await postJson('/api/storage-mode/migrate', {});
    await refresh(false);
  } catch (e) {
    showMsg('storage-mode-msg', e.message, 'error');
  }
});
$('ssd-enable-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '启用高性能外置模式',
    badge: '需重启生效',
    badgeTone: 'warn',
    lead: '请确认只接入了 1 个 ext4 格式、卷标 ufi103s-ssd 的外接 SSD。',
    blocks: [
      {
        title: '启用后',
        items: [
          '整个 overlay（设置、配置和改动）与应用数据在外接 SSD 运行',
          '减少内置 eMMC 写入与磨损，并提升读写速度',
          '内置 eMMC 保留回退副本，SSD 异常时自动回退',
        ],
      },
      {
        title: '需要注意',
        tone: 'warn',
        items: [
          '会清空该 SSD 上旧的 overlay 与应用数据目录',
          '不会触碰 /music 和其他文件',
          '提交任务不会立刻切换，还需重启并应用',
        ],
      },
    ],
    note: '重启时自动检查 SSD 速度、容量并迁移校验，通过才启用；失败会继续使用 eMMC。迁移期间请保持供电。',
    confirmText: '生成启用任务',
  })) return;
  try {
    showMsg('ssd-mode-msg', '正在检查外接 SSD 并生成迁移任务…', 'warn');
    const res = await postJson('/api/ssd-mode/enable', {});
    await refresh(false);
    showMsg('ssd-mode-msg', res.message || '已生成迁移任务，请重启并应用。', 'warn');
  } catch (e) {
    showMsg('ssd-mode-msg', e.message, 'error');
  }
});
$('ssd-disable-btn').addEventListener('click', async () => {
  const sd = ((currentData || {}).storage || {}).ssd || {};
  const fallbackActive = !!sd.fallback_active;
  const force = !!sd.enabled && !sd.active && !fallbackActive;
  const opts = fallbackActive ? {
    title: '关闭高性能外置模式',
    badge: '当前已回退',
    lead: '当前已回退到内置 eMMC，回退数据仍保留在 eMMC。',
    blocks: [{
      title: '关闭后',
      items: [
        '不再探测外接 SSD',
        '回退数据与当前设置保持不变',
      ],
    }],
    note: '需要重新使用外接模式时，可接入 SSD 后重新启用。',
    confirmText: '确认关闭',
  } : (force ? {
    title: '强制回退到 eMMC',
    badge: 'SSD 未挂载',
    danger: true,
    lead: '当前外接 SSD 未挂载，无法把 SSD 上的更改迁回 eMMC。',
    blocks: [{
      title: '将执行',
      tone: 'danger',
      items: [
        '只关闭高性能外置模式',
        '保留内置 eMMC 数据，不使用 SSD 上的更改',
      ],
    }],
    note: '之后重启将不再探测该 SSD。',
    confirmText: '强制回退',
  } : {
    title: '回退到 eMMC',
    badge: '需重启',
    badgeTone: 'warn',
    lead: '将生成回退任务，把外接 SSD 上的整个 overlay 与应用数据迁回内置 eMMC。',
    blocks: [{
      title: '重启时自动执行',
      items: [
        '检查并迁移整个 overlay 与应用数据',
        '回读校验通过后关闭高性能外置模式',
      ],
    }],
    note: '提交后请点击“重启并应用”，迁移期间保持供电不要断电。',
    confirmText: '生成回退任务',
  });
  if (!await uiConfirm(opts)) return;
  try {
    showMsg('ssd-mode-msg', '正在检查回退条件…', 'warn');
    const res = await postJson('/api/ssd-mode/disable', {force});
    await refresh(false);
    showMsg('ssd-mode-msg', res.message || '操作已提交', res.reboot_required ? 'warn' : 'ok');
  } catch (e) {
    showMsg('ssd-mode-msg', e.message, 'error');
  }
});
$('ssd-migrate-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '迁移到新 SSD',
    badge: '需重启',
    badgeTone: 'warn',
    lead: '请接入 1 个 ext4 格式、卷标 ufi103s-ssd 的新 SSD；旧盘可用时请保持同时接入。',
    blocks: [
      {
        title: '重启时自动执行',
        items: [
          '把整个 overlay 与应用数据迁移到新 SSD 并回读校验',
          '通过后切换到新 SSD；失败保留原模式',
        ],
      },
      {
        title: '旧盘清理范围',
        tone: 'warn',
        items: [
          '只清理旧盘上旧的 overlay 与应用数据目录',
          '不影响旧盘上的 /music 和其他文件',
        ],
      },
    ],
    note: '提交后请点击“重启并应用”，迁移期间保持供电不要断电。',
    confirmText: '生成迁移任务',
  })) return;
  try {
    showMsg('ssd-mode-msg', '正在检查新 SSD 并生成迁移任务…', 'warn');
    const res = await postJson('/api/ssd-mode/migrate', {});
    await refresh(false);
    showMsg('ssd-mode-msg', res.message || '已生成迁移任务，请重启并应用。', 'warn');
  } catch (e) {
    showMsg('ssd-mode-msg', e.message, 'error');
  }
});
$('ssd-cancel-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '取消待应用任务',
    badge: '不会生效',
    danger: true,
    lead: '将取消当前待应用的高性能外置模式变更。',
    blocks: [{
      title: '取消后',
      tone: 'danger',
      items: [
        '已提交但尚未应用的变更不会生效',
        '当前运行模式和已有数据保持不变',
      ],
    }],
    confirmText: '确认取消',
  })) return;
  try {
    const res = await postJson('/api/ssd-mode/cancel', {});
    await refresh(false);
    showMsg('ssd-mode-msg', res.message || '已取消待应用任务', 'ok');
  } catch (e) {
    showMsg('ssd-mode-msg', e.message, 'error');
  }
});
$('ssd-reboot-btn').addEventListener('click', async () => {
  if (!await uiConfirm({
    title: '重启并应用外置存储变更',
    badge: '启动时迁移',
    badgeTone: 'warn',
    lead: '设备将重启，并在启动时迁移、校验外置存储数据。',
    blocks: [{
      title: '重启期间',
      items: [
        '自动迁移并校验；校验失败会保留原模式',
        '请保持供电，不要断电或拔盘',
      ],
    }],
    confirmText: '确认并重启',
  })) return;
  try {
    await postJson('/api/reboot', {});
    showMsg('ssd-mode-msg', '设备正在重启并应用外置存储变更，请等待设备重新上线…', 'warn');
  } catch (e) {
    showMsg('ssd-mode-msg', e.message, 'error');
  }
});
function confirmFullboot() {
  return uiConfirm({
    title: '完整版重启（修复蓝牙）',
    badge: '约 2 分钟',
    lead: '临时切换到带 Modem 的完整版系统，完成后自动返回释放内存版。',
    steps: [
      {
        title: '刷写完整版 boot',
        text: '向 boot 分区写入一次带 Modem 的完整版 boot 镜像，然后重启。',
      },
      {
        title: '自动恢复 Lite v2 boot',
        text: '完整版启动阶段自动刷回 Lite v2 boot（释放内存版）镜像并校验。',
      },
      {
        title: '自动热重启返回',
        text: '初始化完成后自动热重启一次，返回释放内存版。',
      },
    ],
    note: '完整版阶段使用内存模式，不改普通配置。切换中请保持供电，勿断电。',
    confirmText: '确认并重启',
  });
}

function confirmFactoryReset() {
  return uiConfirm({
    title: '恢复出厂设置',
    badge: '不可撤销',
    danger: true,
    lead: '将清空持久化配置与用户数据，并重启进入当前固件默认状态。当前固件版本与 boot.img 保持不变。',
    blocks: [
      {
        title: '将清空',
        items: [
          'Wi-Fi、NAS、音乐目录、播放列表、MPD 数据库等配置与用户数据',
          '待应用的升级/存储任务；外置存储模式会关闭并恢复默认 eMMC',
        ],
      },
      {
        title: '将保留',
        tone: 'keep',
        items: [
          '保留 /mnt/ufi103s/state（含应用数据）',
          'NAS 和音乐盘上的原始文件不会被删除',
        ],
      },
    ],
    note: '此操作不可撤销。确认后设备将重启并恢复出厂设置。',
    confirmText: '确认恢复出厂',
  });
}
$('fullboot-btn').addEventListener('click', async () => {
  if (!await confirmFullboot()) return;
  try {
    await postJson('/api/fullboot');
    $('reboot-msg').textContent = '正在刷写完整版 boot 并重启…启动阶段会自动刷回 Lite v2 boot（释放内存版）镜像并校验，初始化完成后自动热重启一次，返回释放内存版，约 2 分钟，请保持供电不要断电。';
  } catch (e) {
    $('reboot-msg').textContent = e.message;
  }
});

$('factory-reset-btn').addEventListener('click', async () => {
  if (!await confirmFactoryReset()) return;
  try {
    await postJson('/api/factory-reset');
    $('reboot-msg').textContent = '设备正在重启并恢复出厂设置…持久化 state 目录将保留。';
  } catch (e) {
    $('reboot-msg').textContent = e.message;
  }
});
$('logout-btn').addEventListener('click', async () => {
  try { await fetch('/api/logout', {method: 'POST'}); } catch (e) {}
  window.location.href = '/login';
});

// Nav links (wifi/bt/music/nas/logs) are plain same-tab anchors in index.html.

refresh(true);
renderClock();
syncClock();
setInterval(renderClock, 1000);
setInterval(() => { if (!document.hidden) syncClock(); }, 30000);
setInterval(() => { if (!uploading && !document.hidden) refresh(false); }, 10000);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) {
    syncClock();
    refresh(false);
  }
});
