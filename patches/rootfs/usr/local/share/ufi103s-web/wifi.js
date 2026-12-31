'use strict';
(function () {
  const CSRF = window.UFI_CSRF || '';
  let config = null;
  let wifiState = {};
  let busy = false;
  let togglingWifi = false;
  let editingStaId = '';
  let pollTimer = null;
  let initialized = false;

  const $ = (id) => document.getElementById(id);

  function showMsg(id, text, kind = 'ok') {
    const el = $(id);
    if (!el) return;
    if (!text) { el.hidden = true; return; }
    el.textContent = text;
    el.className = 'msg' + (kind === 'error' ? ' error' : kind === 'warn' ? ' warn' : '');
    el.hidden = false;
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
        'X-CSRF-Token': CSRF,
      },
      body: JSON.stringify(body),
    });
  }

  function updateButtons() {
    ['sta-save-btn', 'ap-save-btn', 'mode-save-btn', 'wifi-scan-btn'].forEach((id) => {
      const el = $(id);
      if (el) el.disabled = busy;
    });
    const toggle = $('wifi-toggle');
    if (toggle) toggle.disabled = togglingWifi || !wifiState.can_toggle;
  }

  function renderWifiSwitch(wifi) {
    wifiState = wifi || {};
    const wifiToggle = $('wifi-toggle');
    const wifiRow = $('wifi-row');
    const wifiPresent = !!wifi.present;
    const wifiEnabled = !!wifi.enabled;
    const wifiHardBlocked = !!wifi.hard_blocked;
    const wifiOnly = wifiEnabled && !!wifi.only_wifi;
    const wifiViaManagement = wifiEnabled && !!wifi.management_via_wifi;
    const wifiLocked = !wifiPresent || wifiHardBlocked || wifiOnly || wifiViaManagement;
    wifiToggle.checked = wifiEnabled;
    wifiToggle.disabled = wifiLocked || togglingWifi;
    wifiRow.classList.toggle('locked', wifiLocked);
    let wifiText;
    if (!wifiPresent) {
      wifiText = '未检测到 WiFi 设备';
    } else if (wifiHardBlocked) {
      wifiText = 'WiFi 被硬件开关阻止';
    } else {
      wifiText = wifiEnabled ? '已开启' : '已关闭';
      if (wifi.interface) wifiText += ` · 接口 ${wifi.interface}`;
      if (wifi.mode) wifiText += ` · ${wifi.mode}`;
      if (wifi.ssid) wifiText += ` · ${wifi.ssid}`;
      if (Array.isArray(wifi.addresses) && wifi.addresses.length) {
        wifiText += ` · ${wifi.addresses.join('、')}`;
      }
      if (wifiViaManagement) {
        wifiText += ' · 当前通过 WiFi 访问，已锁定（USB 在线也不允许关闭）';
      } else if (wifiOnly) {
        wifiText += ' · 仅 WiFi 联网，已锁定';
      } else if (wifiEnabled && Array.isArray(wifi.fallback_interfaces) && wifi.fallback_interfaces.length) {
        wifiText += ` · 同时在线：${wifi.fallback_interfaces.join('、')}`;
      }
    }
    $('wifi-status').textContent = wifiText;
  }

  function updateApFormState() {
    const encryption = $('ap-encryption').value;
    const pwd = $('ap-password');
    if (encryption === 'open') {
      pwd.value = '';
      pwd.disabled = true;
      pwd.placeholder = '开放网络无需密码';
    } else {
      pwd.disabled = false;
      if (!pwd.value) {
        pwd.placeholder = (config && config.ap && config.ap.password_set)
          ? '已保存，留空保持不变'
          : 'WPA2 密码 8–63 位';
      }
    }
  }

  function resetStaForm() {
    editingStaId = '';
    $('sta-edit-id').value = '';
    $('sta-ssid').value = '';
    $('sta-password').value = '';
    $('sta-password').placeholder = '留空为开放网络';
    $('sta-save-btn').textContent = '保存并替换当前 STA';
    $('sta-reset-btn').hidden = true;
    $('sta-password-hint').textContent = '密码留空表示开放网络；填写时需 8–63 位。';
  }

  function renderStaList() {
    const body = $('wifi-list-body');
    body.textContent = '';
    const networks = (config && config.sta && config.sta.networks) || [];
    if (!networks.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.className = 'table-empty';
      td.textContent = '暂无已保存 WiFi';
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    networks.forEach((net) => {
      const tr = document.createElement('tr');

      const tdSsid = document.createElement('td');
      tdSsid.dataset.label = 'WiFi 名称';
      const name = document.createElement('div');
      name.className = 'device-name';
      name.textContent = net.ssid;
      tdSsid.appendChild(name);
      tr.appendChild(tdSsid);

      const tdPwd = document.createElement('td');
      tdPwd.dataset.label = '密码';
      const pwdText = document.createElement('span');
      pwdText.textContent = net.has_password ? '已保存' : '开放';
      tdPwd.appendChild(pwdText);
      tr.appendChild(tdPwd);

      const tdState = document.createElement('td');
      tdState.dataset.label = '状态';
      const tag = document.createElement('span');
      tag.className = 'tag' + (net.active ? ' ok' : '');
      tag.textContent = net.active ? '当前使用' : '未启用';
      tdState.appendChild(tag);
      tr.appendChild(tdState);

      const tdAct = document.createElement('td');
      tdAct.dataset.label = '操作';
      const actions = document.createElement('div');
      actions.className = 'device-actions';

      if (!net.active) {
        const useBtn = document.createElement('button');
        useBtn.type = 'button';
        useBtn.className = 'btn ghost';
        useBtn.textContent = '设为当前';
        useBtn.addEventListener('click', () => activateSta(net));
        actions.appendChild(useBtn);
      }
      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'btn ghost';
      editBtn.textContent = '编辑';
      editBtn.addEventListener('click', () => editSta(net));
      actions.appendChild(editBtn);

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn danger';
      delBtn.textContent = '删除';
      delBtn.addEventListener('click', () => deleteSta(net));
      actions.appendChild(delBtn);

      tdAct.appendChild(actions);
      tr.appendChild(tdAct);
      body.appendChild(tr);
    });
  }

  function renderConfig() {
    if (!config) return;
    document.querySelectorAll('input[name="wifi-mode"]').forEach((el) => {
      el.checked = el.value === config.mode;
    });
    renderStaList();

    const ap = config.ap || {};
    $('ap-ssid').value = ap.ssid || '';
    $('ap-channel').value = String(ap.channel || 6);
    $('ap-encryption').value = ap.encryption === 'open' ? 'open' : 'wpa2';
    $('ap-hidden').checked = !!ap.hidden;
    $('ap-password').value = '';
    updateApFormState();
  }

  async function loadAll() {
    try {
      const res = await apiFetch('/api/wifi/config');
      const data = res.data || {};
      renderWifiSwitch(data.wifi || {});
      config = data.config || null;
      renderConfig();
      if (!initialized) {
        resetStaForm();
        initialized = true;
      }
      if (data.warning) showMsg('connect-msg', data.warning, 'warn');
    } catch (e) {
      showMsg('connect-msg', e.message, 'error');
    }
  }

  async function refreshStatus() {
    try {
      const res = await apiFetch('/api/wifi/config');
      const data = res.data || {};
      if (data.wifi) renderWifiSwitch(data.wifi);
    } catch (e) {}
  }

  async function toggleWifi(enabled) {
    if (togglingWifi) return;
    if (!enabled && !await uiConfirm({
      title: '关闭 WiFi',
      badge: '无线连接将断开',
      danger: true,
      lead: '关闭后无线连接会断开，需要时可通过 USB 网络重新开启。',
      confirmText: '确认关闭',
    })) {
      renderWifiSwitch(wifiState);
      return;
    }
    togglingWifi = true;
    showMsg('connect-msg', enabled ? '正在开启 WiFi…' : '正在关闭 WiFi…', 'warn');
    renderWifiSwitch(wifiState);
    try {
      const res = await postJson('/api/wifi', { enabled });
      if (res.wifi) renderWifiSwitch(res.wifi);
      showMsg('connect-msg', res.message || (enabled ? 'WiFi 已开启' : 'WiFi 已关闭'), 'ok');
    } catch (e) {
      showMsg('connect-msg', e.message, 'error');
    } finally {
      togglingWifi = false;
      await refreshStatus();
    }
  }

  async function manageAction(body, msgId) {
    if (busy) return null;
    busy = true;
    updateButtons();
    try {
      const res = await postJson('/api/wifi/manage', body);
      if (res.data && res.data.config) config = res.data.config;
      if (res.message && msgId) showMsg(msgId, res.message, 'ok');
      return res;
    } catch (e) {
      if (msgId) showMsg(msgId, e.message, 'error');
      return null;
    } finally {
      busy = false;
      updateButtons();
    }
  }

  async function saveSta() {
    if (busy) return;
    const ssid = $('sta-ssid').value.trim();
    const password = $('sta-password').value;
    if (!ssid) {
      showMsg('wifi-sta-msg', '请填写 WiFi 名称（SSID）', 'error');
      $('sta-ssid').focus();
      return;
    }
    const body = { action: 'save_sta', ssid, password };
    if (editingStaId) {
      body.id = editingStaId;
      body.keep_password = password === '';
    }
    const res = await manageAction(body, 'wifi-sta-msg');
    if (res) {
      resetStaForm();
      renderConfig();
      showMsg('wifi-sta-msg', res.message || 'WiFi 已保存，重启后生效', 'ok');
    }
  }

  function editSta(net) {
    if (busy) return;
    editingStaId = net.id;
    $('sta-edit-id').value = net.id;
    $('sta-ssid').value = net.ssid;
    $('sta-password').value = '';
    $('sta-password').placeholder = net.has_password ? '留空保持原密码' : '留空为开放网络';
    $('sta-save-btn').textContent = '保存修改';
    $('sta-reset-btn').hidden = false;
    $('sta-password-hint').textContent = net.has_password
      ? '留空则保持已保存的原密码；输入新密码（8–63 位）可替换。'
      : '当前为开放网络；输入 8–63 位密码可改为加密网络。';
    showMsg('wifi-sta-msg', '');
    $('sta-ssid').focus();
  }

  async function activateSta(net) {
    if (busy) return;
    showMsg('wifi-sta-msg', `正在将 ${net.ssid} 设为当前 STA…`, 'warn');
    const res = await manageAction({ action: 'activate_sta', id: net.id }, 'wifi-sta-msg');
    if (res) renderConfig();
  }

  async function deleteSta(net) {
    if (busy) return;
    if (!await uiConfirm({
      title: '删除已保存 WiFi',
      badge: '删除网络',
      danger: true,
      lead: `将删除已保存的网络 “${net.ssid}”。`,
      note: '重启后生效。',
      confirmText: '确认删除',
    })) return;
    const res = await manageAction({ action: 'delete_sta', id: net.id }, 'wifi-sta-msg');
    if (res) {
      if (editingStaId === net.id) resetStaForm();
      renderConfig();
    }
  }

  async function scanWifi() {
    if (busy) return;
    busy = true;
    updateButtons();
    const status = $('wifi-scan-status');
    const box = $('wifi-scan-results');
    status.textContent = '正在扫描附近 WiFi…';
    box.hidden = true;
    box.textContent = '';
    showMsg('wifi-sta-msg', '');
    try {
      const res = await postJson('/api/wifi/manage', { action: 'scan' });
      const networks = res.networks || [];
      status.textContent = networks.length ? `发现 ${networks.length} 个网络，点击可填入名称` : '未发现附近 WiFi';
      if (networks.length) {
        box.hidden = false;
        networks.forEach((net) => {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'wifi-scan-item';
          const ch = net.channel ? ` · 信道 ${net.channel}` : '';
          btn.textContent = `${net.ssid} · ${net.signal} dBm · ${net.security}${ch}`;
          btn.addEventListener('click', () => {
            if (busy) return;
            $('sta-ssid').value = net.ssid;
            const pwd = $('sta-password');
            if (net.security === '开放') {
              pwd.value = '';
            }
            pwd.focus();
          });
          box.appendChild(btn);
        });
      }
    } catch (e) {
      status.textContent = '';
      showMsg('wifi-sta-msg', e.message, 'error');
    } finally {
      busy = false;
      updateButtons();
    }
  }

  async function saveAp() {
    if (busy) return;
    const ssid = $('ap-ssid').value.trim();
    const channel = Number($('ap-channel').value);
    const encryption = $('ap-encryption').value;
    const password = $('ap-password').value;
    const hidden = $('ap-hidden').checked;
    if (!ssid) {
      showMsg('ap-msg', '请填写 AP 名字（SSID）', 'error');
      $('ap-ssid').focus();
      return;
    }
    const res = await manageAction(
      { action: 'save_ap', ssid, channel, encryption, password, hidden },
      'ap-msg'
    );
    if (res) {
      $('ap-password').value = '';
      renderConfig();
      showMsg('ap-msg', res.message || 'AP 设置已保存，重启后生效', 'ok');
    }
  }

  async function saveMode() {
    if (busy) return;
    const sel = document.querySelector('input[name="wifi-mode"]:checked');
    if (!sel) {
      showMsg('mode-msg', '请选择工作模式', 'error');
      return;
    }
    const mode = sel.value;
    if (config && mode !== config.mode) {
      const label = mode === 'ap' ? 'AP 热点' : 'STA 客户端';
      if (!await uiConfirm({
        title: '切换 WiFi 工作模式',
        badge: '重启后生效',
        lead: `将保存为 ${label} 模式。重启后生效，当前 WiFi 连接可能断开。`,
        confirmText: '确认保存',
      })) {
        renderConfig();
        return;
      }
    }
    const res = await manageAction({ action: 'set_mode', mode }, 'mode-msg');
    if (res) renderConfig();
  }

  const channelSelect = $('ap-channel');
  channelSelect.textContent = '';
  for (let ch = 1; ch <= 13; ch++) {
    const opt = document.createElement('option');
    opt.value = String(ch);
    opt.textContent = `信道 ${ch}`;
    channelSelect.appendChild(opt);
  }

  $('wifi-toggle').addEventListener('change', (e) => toggleWifi(e.target.checked));
  $('sta-save-btn').addEventListener('click', saveSta);
  $('sta-reset-btn').addEventListener('click', () => {
    resetStaForm();
    showMsg('wifi-sta-msg', '');
  });
  $('sta-password').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); saveSta(); }
  });
  $('sta-ssid').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); $('sta-password').focus(); }
  });
  $('wifi-scan-btn').addEventListener('click', scanWifi);
  $('ap-save-btn').addEventListener('click', saveAp);
  $('ap-encryption').addEventListener('change', updateApFormState);
  $('mode-save-btn').addEventListener('click', saveMode);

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

  loadAll();
  pollTimer = setInterval(() => { if (!document.hidden && !busy && !togglingWifi) refreshStatus(); }, 5000);
  window.addEventListener('beforeunload', () => { if (pollTimer) clearInterval(pollTimer); });
})();
