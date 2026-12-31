'use strict';
(function () {
  let csrf = window.UFI_CSRF || '';
  let currentData = null;
  let togglingBt = false;
  let btDevices = [];
  let btScan = { running: false, remaining: 0, error: '' };
  let btScanWasRunning = false;
  let btBusy = false;
  let btPollTimer = null;
  let btDeviceSig = '';
  let btAudioSig = '';
  let btTooltipTarget = null;
  const btAudioDraft = {};

  const $ = (id) => document.getElementById(id);

  function showMsg(id, text, kind = 'ok') {
    const el = $(id);
    if (!el) return;
    if (!text) { el.hidden = true; return; }
    el.textContent = text;
    el.className = 'msg' + (kind === 'error' ? ' error' : kind === 'warn' ? ' warn' : '');
    el.hidden = false;
  }

  function btMsg(text, kind = 'ok') { showMsg('bt-msg', text, kind); }

  function btSwitchMsg(text, kind = 'ok') { showMsg('bt-switch-msg', text, kind); }

  function setText(id, text) {
    const el = $(id);
    if (el) el.textContent = text || '-';
  }

  async function apiFetch(path, opts = {}) {
    const res = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts));
    if (res.status === 401) {
      window.location.href = '/login';
      throw new Error('未登录或会话已过期');
    }
    let data = {};
    try { data = await res.json(); } catch (e) {}
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `请求失败 (${res.status})`);
    }
    return data;
  }

  function postJson(path, body = {}) {
    return apiFetch(path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf
      },
      body: JSON.stringify(body)
    });
  }

  function renderBtSwitch(bt) {
    bt = bt || {};
    const btToggle = $('bt-toggle');
    const btRow = $('bt-row');
    if (!btToggle || !btRow) return;
    const btPresent = !!bt.present;
    const btEnabled = !!bt.enabled;
    const btHardBlocked = !!bt.hard_blocked;
    const btLocked = !btPresent || btHardBlocked;
    btToggle.checked = btEnabled;
    btToggle.disabled = btLocked || togglingBt;
    btRow.classList.toggle('locked', btLocked);
    let btText;
    if (!btPresent) {
      btText = '未检测到蓝牙适配器';
    } else if (btHardBlocked) {
      btText = '蓝牙被硬件开关阻止';
    } else {
      btText = btEnabled ? '已开启' : '已关闭';
      if (bt.adapter) btText += ` · 适配器 ${bt.adapter}`;
      if (bt.alias || bt.name) btText += ` · ${bt.alias || bt.name}`;
      if (bt.address) btText += ` · ${bt.address}`;
    }
    setText('bt-status', btText);
    renderBluetoothPanel();
  }

function audioInfoEntries(dev) {
  const a = (dev && dev.bluealsa) || {};
  const entries = [];
  const add = (key, value) => {
    if (value === undefined || value === null || value === '') return;
    entries.push([key, String(value)]);
  };
  add('传输', a.transport);
  add('模式', a.mode);
  add('运行', a.running ? '运行中' : '未运行');
  add('音频格式', a.format);
  add('声道', a.channels);
  add('通道映射', a.channel_map);
  add('采样率', a.sampling || a.rate);
  const available = Array.isArray(a.available_codecs)
    ? a.available_codecs.join(' ')
    : (a.available_codecs || '');
  add('可用编解码器', available);
  add('当前编解码器', a.selected_codec);
  add('延迟', a.delay);
  add('延迟调整', a.delay_adjustment);
  add('软音量', a.soft_volume ? '是' : '否');
  let vol = a.volume_text || '';
  if (!vol && a.volume !== null && a.volume !== undefined) vol = `L: ${a.volume} R: ${a.volume}`;
  if (vol && a.volume_percent !== null && a.volume_percent !== undefined) {
    vol += `（${a.volume_percent}%）`;
  }
  add('音量', vol);
  add('静音', a.muted ? '是' : '否');
  add('序号', a.sequence);
  return entries;
}

function showAudioTooltip(target, dev) {
  const tip = $('bt-audio-tooltip');
  if (!tip || !dev || !dev.bluealsa) return;
  tip.replaceChildren();
  const title = document.createElement('div');
  title.className = 'tt-title';
  title.textContent = `音频详情 · ${dev.name || dev.mac}`;
  tip.appendChild(title);
  audioInfoEntries(dev).forEach(([key, value]) => {
    const row = document.createElement('div');
    row.className = 'tt-row';
    const k = document.createElement('span');
    k.className = 'tt-key';
    k.textContent = key;
    const v = document.createElement('span');
    v.className = 'tt-val';
    v.textContent = value;
    row.appendChild(k);
    row.appendChild(v);
    tip.appendChild(row);
  });
  tip.hidden = false;
  const rect = target.getBoundingClientRect();
  const margin = 8;
  const tw = tip.offsetWidth;
  const th = tip.offsetHeight;
  const maxLeft = Math.max(margin, window.innerWidth - tw - margin);
  const left = Math.min(Math.max(margin, rect.left), maxLeft);
  let top = rect.bottom + 8;
  if (top + th + margin > window.innerHeight && rect.top - th - 8 >= margin) {
    top = rect.top - th - 8;
  }
  tip.style.left = `${Math.round(left)}px`;
  tip.style.top = `${Math.round(Math.max(margin, top))}px`;
  btTooltipTarget = target;
}

function hideAudioTooltip() {
  const tip = $('bt-audio-tooltip');
  if (tip) tip.hidden = true;
  btTooltipTarget = null;
}

function audioPercent(a) {
  if (
    a.volume_percent !== null && a.volume_percent !== undefined
    && !isNaN(Number(a.volume_percent))
  ) {
    return Math.max(0, Math.min(100, Math.round(Number(a.volume_percent))));
  }
  if (a.volume !== null && a.volume !== undefined && !isNaN(Number(a.volume))) {
    return Math.max(0, Math.min(100, Math.round(Number(a.volume) * 100 / 127)));
  }
  return 0;
}

function clearBtAudioDraft(mac, field) {
  const draft = btAudioDraft[mac];
  if (!draft) return;
  delete draft[field];
  if (!Object.keys(draft).length) delete btAudioDraft[mac];
}

function renderBtAudioPanel(disabled) {
  const body = $('bt-audio-body');
  if (!body) return;
  const audioDevices = (btDevices || []).filter((d) => d.connected && d.bluealsa);
  const audioMacs = new Set(audioDevices.map((d) => d.mac));
  Object.keys(btAudioDraft).forEach((mac) => {
    if (!audioMacs.has(mac)) delete btAudioDraft[mac];
  });
  const sig = JSON.stringify({
    disabled: !!disabled,
    devices: audioDevices.map((d) => [d.mac, d.name, d.bluealsa]),
  });
  if (sig === btAudioSig) return;
  btAudioSig = sig;
  hideAudioTooltip();
  if (!audioDevices.length) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 4;
    td.className = 'table-empty';
    td.textContent = '暂无已连接音频设备';
    tr.appendChild(td);
    body.replaceChildren(tr);
    return;
  }
  const rows = audioDevices.map((dev) => {
    const a = dev.bluealsa || {};
    const draft = btAudioDraft[dev.mac] || {};
    const tr = document.createElement('tr');

    const tdName = document.createElement('td');
    tdName.dataset.label = '设备';
    const nameDiv = document.createElement('div');
    nameDiv.className = 'device-name';
    nameDiv.textContent = dev.name || dev.mac;
    const macDiv = document.createElement('div');
    macDiv.className = 'device-mac';
    macDiv.textContent = dev.mac;
    tdName.appendChild(nameDiv);
    tdName.appendChild(macDiv);

    const tdCodec = document.createElement('td');
    tdCodec.dataset.label = '编解码器';
    const codecWrap = document.createElement('div');
    codecWrap.className = 'audio-controls';
    const select = document.createElement('select');
    select.className = 'audio-select';
    select.disabled = !!disabled;
    select.setAttribute('aria-label', `${dev.name || dev.mac} 编解码器`);
    const codecs = Array.isArray(a.available_codecs) ? a.available_codecs.slice() : [];
    let selectedCodec = String(a.selected_codec || '');
    if (draft.codec) {
      const drafted = codecs.find((c) => c.toLowerCase() === String(draft.codec).toLowerCase());
      if (drafted) selectedCodec = drafted;
    }
    if (!codecs.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = '-';
      select.appendChild(opt);
    } else {
      codecs.forEach((codec) => {
        const opt = document.createElement('option');
        opt.value = codec;
        opt.textContent = codec;
        if (codec.toLowerCase() === selectedCodec.toLowerCase()) opt.selected = true;
        select.appendChild(opt);
      });
    }
    select.addEventListener('change', () => {
      btAudioDraft[dev.mac] = Object.assign({}, btAudioDraft[dev.mac] || {}, { codec: select.value });
    });
    const codecBtn = document.createElement('button');
    codecBtn.type = 'button';
    codecBtn.className = 'btn small primary';
    codecBtn.textContent = '设置';
    codecBtn.disabled = !!disabled || !codecs.length;
    codecBtn.addEventListener('click', () => btSetCodec(dev.mac, select.value, dev.name || dev.mac));
    codecWrap.appendChild(select);
    codecWrap.appendChild(codecBtn);
    tdCodec.appendChild(codecWrap);

    const tdVolume = document.createElement('td');
    tdVolume.dataset.label = '音量';
    const volWrap = document.createElement('div');
    volWrap.className = 'audio-controls';
    const hasVolume = a.volume !== null && a.volume !== undefined && !isNaN(Number(a.volume));
    let pct = audioPercent(a);
    if (draft.volumePercent !== undefined && !isNaN(Number(draft.volumePercent))) {
      pct = Math.max(0, Math.min(100, Math.round(Number(draft.volumePercent))));
    }
    const slider = document.createElement('input');
    slider.type = 'range';
    slider.className = 'audio-volume-slider';
    slider.min = '0';
    slider.max = '100';
    slider.step = '1';
    slider.value = String(pct);
    slider.disabled = !!disabled || !hasVolume;
    slider.setAttribute('aria-label', `${dev.name || dev.mac} 音量`);
    const volVal = document.createElement('span');
    volVal.className = 'audio-volume-value';
    volVal.textContent = hasVolume ? `${pct}%` : '-';
    slider.addEventListener('input', () => {
      volVal.textContent = `${slider.value}%`;
      btAudioDraft[dev.mac] = Object.assign(
        {}, btAudioDraft[dev.mac] || {}, { volumePercent: slider.value }
      );
    });
    const volBtn = document.createElement('button');
    volBtn.type = 'button';
    volBtn.className = 'btn small primary';
    volBtn.textContent = '设置';
    volBtn.disabled = !!disabled || !hasVolume;
    volBtn.addEventListener('click', () => btSetVolume(dev.mac, Number(slider.value), dev.name || dev.mac));
    volWrap.appendChild(slider);
    volWrap.appendChild(volVal);
    volWrap.appendChild(volBtn);
    tdVolume.appendChild(volWrap);

    const tdDelay = document.createElement('td');
    tdDelay.dataset.label = '延迟';
    tdDelay.className = 'audio-delay';
    const delayVal = document.createElement('div');
    delayVal.textContent = a.delay || '-';
    tdDelay.appendChild(delayVal);

    tr.appendChild(tdName);
    tr.appendChild(tdCodec);
    tr.appendChild(tdVolume);
    tr.appendChild(tdDelay);
    return tr;
  });
  body.replaceChildren(...rows);
}

function renderBluetoothPanel() {
  const body = $('bt-devices-body');
  if (!body) return;
  const bt = (currentData && currentData.bluetooth) || {};
  const present = !!bt.present;
  const enabled = !!bt.enabled;
  const hardBlocked = !!bt.hard_blocked;
  const infoEl = $('bt-adapter-info');
  const aliasInput = $('bt-alias-input');
  const aliasBtn = $('bt-alias-btn');
  const scanBtn = $('bt-scan-btn');
  const refreshBtn = $('bt-refresh-btn');
  const scanRunning = !!btScan.running;
  const remaining = Number(btScan.remaining || 0);

  if (!present) {
    infoEl.textContent = '未检测到蓝牙适配器';
  } else if (hardBlocked) {
    infoEl.textContent = '蓝牙被硬件开关阻止';
  } else {
    const parts = [];
    parts.push(enabled ? '适配器已开启' : '蓝牙已关闭');
    if (bt.alias || bt.name) parts.push(`名称 ${bt.alias || bt.name}`);
    if (bt.address) parts.push(`地址 ${bt.address}`);
    if (bt.adapter) parts.push(`接口 ${bt.adapter}`);
    if (scanRunning) parts.push(`扫描中 ${remaining}s`);
    else if (enabled && bt.discovering) parts.push('正在扫描');
    infoEl.textContent = parts.join(' · ');
  }

  const controlsDisabled = btBusy || togglingBt || !present || hardBlocked;
  aliasInput.disabled = controlsDisabled || !enabled;
  aliasBtn.disabled = controlsDisabled || !enabled;
  if (document.activeElement !== aliasInput) {
    aliasInput.value = bt.alias || bt.name || '';
  }
  scanBtn.disabled = controlsDisabled || !enabled || scanRunning;
  scanBtn.textContent = scanRunning ? `扫描中… ${remaining}s` : '扫描附近设备';
  refreshBtn.disabled = btBusy || togglingBt;

  const deviceSig = JSON.stringify({
    present,
    enabled,
    hardBlocked,
    busy: controlsDisabled,
    scanning: scanRunning,
    devices: btDevices,
  });
  if (deviceSig !== btDeviceSig) {
    btDeviceSig = deviceSig;
    hideAudioTooltip();
    if (!present) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 3;
      td.className = 'table-empty';
      td.textContent = '未检测到蓝牙适配器';
      tr.appendChild(td);
      body.replaceChildren(tr);
    } else if (!btDevices.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 3;
      td.className = 'table-empty';
      td.textContent = scanRunning
        ? '正在扫描附近设备，请稍候…'
        : (enabled ? '还没有发现设备，点击“扫描附近设备”开始搜索。' : '蓝牙已关闭，开启后可扫描附近设备。');
      tr.appendChild(td);
      body.replaceChildren(tr);
    } else {
      const rows = btDevices.map((dev) => {
        const tr = document.createElement('tr');
        const tdName = document.createElement('td');
        tdName.dataset.label = '设备';
        const nameDiv = document.createElement('div');
        nameDiv.className = 'device-name';
        nameDiv.textContent = dev.name || dev.mac;
        const macDiv = document.createElement('div');
        macDiv.className = 'device-mac';
        macDiv.textContent = dev.mac;
        const hasAudio = !!(dev.connected && dev.bluealsa);
        if (hasAudio) {
          const hint = document.createElement('span');
          hint.className = 'audio-tip-hint';
          hint.textContent = '音频详情';
          macDiv.appendChild(hint);
          tdName.classList.add('audio-tip-trigger');
          tdName.tabIndex = 0;
          tdName.setAttribute('role', 'button');
          tdName.setAttribute('aria-label', `${dev.name || dev.mac} 音频详情`);
          tdName.addEventListener('mouseenter', () => showAudioTooltip(tdName, dev));
          tdName.addEventListener('mouseleave', () => {
            if (btTooltipTarget === tdName) hideAudioTooltip();
          });
          tdName.addEventListener('focus', () => showAudioTooltip(tdName, dev));
          tdName.addEventListener('blur', () => {
            if (btTooltipTarget === tdName) hideAudioTooltip();
          });
          tdName.addEventListener('click', (e) => {
            e.stopPropagation();
            showAudioTooltip(tdName, dev);
          });
        }
        tdName.appendChild(nameDiv);
        tdName.appendChild(macDiv);

        const tdStatus = document.createElement('td');
        tdStatus.dataset.label = '状态';
        const tags = [];
        if (dev.connected) tags.push(['已连接', 'ok']);
        if (dev.paired) tags.push(['已配对', '']);
        if (dev.bonded) tags.push(['已绑定', '']);
        if (dev.trusted) tags.push(['已信任', '']);
        if (!tags.length) tags.push(['未配对', '']);
        tags.forEach(([text, cls]) => {
          const span = document.createElement('span');
          span.className = 'tag' + (cls ? ' ' + cls : '');
          span.textContent = text;
          tdStatus.appendChild(span);
        });

        const tdActions = document.createElement('td');
        tdActions.dataset.label = '操作';
        const wrap = document.createElement('div');
        wrap.className = 'device-actions';
        const addBtn = (action, label, cls) => {
          const b = document.createElement('button');
          b.type = 'button';
          b.className = 'btn small' + (cls ? ' ' + cls : '');
          b.textContent = label;
          b.disabled = controlsDisabled || !enabled || btBusy;
          b.addEventListener('click', () => btDeviceAction(action, dev.mac, dev.name || dev.mac));
          wrap.appendChild(b);
        };
        if (dev.connected) addBtn('disconnect', '断开', 'danger');
        else if (dev.paired) addBtn('connect', '连接', 'primary');
        else addBtn('pair', '配对', 'primary');
        if (dev.paired) addBtn('remove', '移除', 'ghost');
        tdActions.appendChild(wrap);

        tr.appendChild(tdName);
        tr.appendChild(tdStatus);
        tr.appendChild(tdActions);
        return tr;
      });
      body.replaceChildren(...rows);
    }
  }
  renderBtAudioPanel(controlsDisabled || !enabled);
}

async function refreshBtDevices(showError = false) {
  if (!currentData || !currentData.bluetooth || !currentData.bluetooth.present) {
    btDevices = [];
    btScan = { running: false, remaining: 0, error: '' };
    renderBluetoothPanel();
    return;
  }
  try {
    const res = await apiFetch('/api/bluetooth/devices');
    const data = res.data || {};
    btDevices = Array.isArray(data.devices) ? data.devices : [];
    const wasRunning = btScanWasRunning;
    btScan = data.scan || { running: false, remaining: 0, error: '' };
    if (wasRunning && !btScan.running) {
      if (currentData.bluetooth) currentData.bluetooth.discovering = false;
      if (btScan.error) btMsg(`扫描结束：${btScan.error}`, 'error');
      else btMsg(`扫描完成，当前列表 ${btDevices.length} 个设备。`, 'ok');
    }
    btScanWasRunning = !!btScan.running;
    if (btScan.running) ensureBtPolling();
    renderBluetoothPanel();
  } catch (e) {
    if (showError) btMsg(e.message, 'error');
  }
}

function ensureBtPolling() {
  if (btPollTimer) return;
  btPollTimer = setInterval(async () => {
    if (!currentData || !currentData.bluetooth || !currentData.bluetooth.present) {
      clearInterval(btPollTimer);
      btPollTimer = null;
      return;
    }
    await refreshBtDevices(false);
    if (!btScan.running) {
      clearInterval(btPollTimer);
      btPollTimer = null;
    }
  }, 1000);
}

async function startBtScan() {
  if (btBusy) return;
  if (!currentData || !currentData.bluetooth || !currentData.bluetooth.enabled) {
    btMsg('请先开启蓝牙', 'error');
    return;
  }
  btBusy = true;
  renderBluetoothPanel();
  btMsg('正在启动蓝牙扫描…', 'warn');
  try {
    const res = await postJson('/api/bluetooth/scan', { seconds: 12 });
    btScan = res.scan || { running: true, remaining: 12, error: '' };
    btScanWasRunning = !!btScan.running;
    btMsg(res.message || '扫描已开始', 'ok');
    if (btScan.running) ensureBtPolling();
    await refreshBtDevices(false);
  } catch (e) {
    btMsg(e.message, 'error');
  } finally {
    btBusy = false;
    renderBluetoothPanel();
  }
}

async function btDeviceAction(action, mac, name) {
  if (btBusy) return;
  if (action === 'remove' && !await uiConfirm({
    title: '移除配对设备',
    badge: '移除设备',
    danger: true,
    lead: `将移除配对设备 ${name}（${mac}）。`,
    confirmText: '确认移除',
  })) return;
  btBusy = true;
  renderBluetoothPanel();
  const labels = { pair: '正在配对', connect: '正在连接', disconnect: '正在断开', remove: '正在移除' };
  let text = `${labels[action] || '正在操作'} ${name} (${mac})…`;
  if (action === 'pair') text += ' 请在手机或蓝牙设备上确认配对请求。';
  btMsg(text, 'warn');
  try {
    const res = await postJson('/api/bluetooth/device', { action, mac });
    btMsg(res.message || '操作完成', 'ok');
    await refresh();
  } catch (e) {
    btMsg(e.message, 'error');
    await refresh();
  } finally {
    btBusy = false;
    renderBluetoothPanel();
  }
}

async function setBtAlias() {
  if (btBusy) return;
  const input = $('bt-alias-input');
  const alias = input.value.trim();
  if (!alias) {
    btMsg('请输入适配器名称', 'error');
    return;
  }
  btBusy = true;
  renderBluetoothPanel();
  try {
    const res = await postJson('/api/bluetooth/alias', { alias });
    btMsg(res.message || '适配器名称已修改', 'ok');
    input.blur();
    await refresh();
  } catch (e) {
    btMsg(e.message, 'error');
  } finally {
    btBusy = false;
    renderBluetoothPanel();
  }
}

async function btSetCodec(mac, codec, name) {
  if (btBusy) return;
  if (!codec) {
    btMsg('没有可用的编解码器', 'error');
    return;
  }
  btBusy = true;
  renderBluetoothPanel();
  btMsg(`正在将 ${name} (${mac}) 的编解码器设置为 ${codec}…`, 'warn');
  try {
    const res = await postJson('/api/bluetooth/codec', { mac, codec });
    clearBtAudioDraft(mac, 'codec');
    btMsg(res.message || '编解码器已设置', 'ok');
    await refresh();
  } catch (e) {
    clearBtAudioDraft(mac, 'codec');
    btMsg(e.message, 'error');
    await refresh();
  } finally {
    btBusy = false;
    renderBluetoothPanel();
  }
}

async function btSetVolume(mac, percent, name) {
  if (btBusy) return;
  const pct = Math.max(0, Math.min(100, Math.round(Number(percent) || 0)));
  const raw = Math.max(0, Math.min(127, Math.round(pct * 127 / 100)));
  btBusy = true;
  renderBluetoothPanel();
  btMsg(`正在将 ${name} (${mac}) 的音量设置为 ${pct}%（${raw}/127）…`, 'warn');
  try {
    const res = await postJson('/api/bluetooth/volume', { mac, volume: raw });
    clearBtAudioDraft(mac, 'volumePercent');
    btMsg(res.message || `音量已设置为 ${pct}%`, 'ok');
    await refresh();
  } catch (e) {
    clearBtAudioDraft(mac, 'volumePercent');
    btMsg(e.message, 'error');
    await refresh();
  } finally {
    btBusy = false;
    renderBluetoothPanel();
  }
}

async function refresh(showError = false) {
    try {
      const res = await apiFetch('/api/status');
      const data = res.data || {};
      currentData = data;
      csrf = data.csrf || csrf;
      renderBtSwitch(data.bluetooth || {});
      if (data.bluetooth && data.bluetooth.present) {
        await refreshBtDevices(false);
      } else {
        btDevices = [];
        btScan = { running: false, remaining: 0, error: '' };
        renderBluetoothPanel();
      }
    } catch (e) {
      if (showError) btMsg(e.message, 'error');
    }
  }

async function toggleBt(enabled) {
  if (togglingBt) return;
  togglingBt = true;
  btSwitchMsg(enabled ? '正在开启蓝牙…' : '正在关闭蓝牙…', 'warn');
  if (currentData) renderBtSwitch(currentData.bluetooth || {});
  try {
    const res = await postJson('/api/bluetooth', { enabled });
    if (currentData && res.bluetooth) currentData.bluetooth = res.bluetooth;
    btSwitchMsg(res.message || (enabled ? '蓝牙已开启' : '蓝牙已关闭'), 'ok');
  } catch (e) {
    btSwitchMsg(e.message, 'error');
  } finally {
    togglingBt = false;
    await refresh();
    if (currentData) renderBtSwitch(currentData.bluetooth || {});
  }
}

$('bt-toggle').addEventListener('change', (e) => toggleBt(e.target.checked));
  $('bt-refresh-btn').addEventListener('click', async () => {
    btMsg('正在刷新蓝牙设备列表…', 'warn');
    await refreshBtDevices(true);
  });
  $('bt-scan-btn').addEventListener('click', startBtScan);
  $('bt-alias-btn').addEventListener('click', setBtAlias);
  $('bt-alias-input').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); setBtAlias(); }
  });

  $('back-panel').addEventListener('click', (ev) => {
    ev.preventDefault();
    if (window.opener && !window.opener.closed) {
      window.close();
      return;
    }
    window.close();
    setTimeout(() => {
      if (!window.closed) window.location.href = '/';
    }, 200);
  });

  window.addEventListener('scroll', hideAudioTooltip, true);
  window.addEventListener('resize', hideAudioTooltip);
  document.addEventListener('click', (e) => {
    if (e.target && e.target.closest && e.target.closest('.audio-tip-trigger')) return;
    hideAudioTooltip();
  });

  window.addEventListener('beforeunload', () => {
    if (btPollTimer) clearInterval(btPollTimer);
  });

  refresh(true);
  setInterval(() => {
    if (!document.hidden && !btBusy && !togglingBt && !btScan.running) refresh(false);
  }, 5000);
})();
