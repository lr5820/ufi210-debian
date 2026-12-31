'use strict';
(function () {
  const CSRF = window.UFI_CSRF || '';
  const MAX_SHARES = 32;
  let smbData = { shares: [], cifs: {}, service: {} };
  let shares = [];
  let busy = false;
  let editingId = '';
  let renderedSig = '';
  let pollTimer = null;

  const $ = (id) => document.getElementById(id);

  function showMsg(text, kind = 'ok') {
    const el = $('smb-msg');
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

  function nextShareId() {
    const used = new Set(shares.map((s) => s.id));
    if (!used.has('main')) return 'main';
    let n = 1;
    while (used.has(`nas${n}`)) n++;
    return `nas${n}`;
  }

  function previewMountpoint() {
    const raw = $('smb-mountpoint').value.trim();
    if (raw) return raw;
    if (editingId) return `/mnt/nas/${editingId}`;
    return `/mnt/nas/${nextShareId()}`;
  }

  function updatePreview() {
    const preview = $('smb-preview');
    if (!preview) return;
    const host = $('smb-host').value.trim();
    const share = $('smb-share').value.trim();
    if (!host || !share) {
      preview.textContent = '连接预览：请填写服务器地址和共享名';
      return;
    }
    preview.textContent = `连接预览：//${host}/${share} → ${previewMountpoint()}`;
  }

  function resetForm(clearMsg = true) {
    editingId = '';
    $('smb-id').value = '';
    $('smb-enabled').checked = true;
    $('smb-host').value = '';
    $('smb-share').value = '';
    $('smb-username').value = 'root';
    $('smb-password').value = '';
    $('smb-password').placeholder = '可留空（来宾或无需密码）';
    $('smb-clear-password').checked = false;
    $('smb-clear-wrap').hidden = true;
    $('smb-mountpoint').value = '';
    $('smb-vers').value = '3.1.1';
    $('smb-ro').checked = false;
    $('smb-form-title').textContent = '添加共享';
    $('smb-form-mode').textContent = '填写 NAS 地址和共享名后保存；每个共享使用独立挂载点，可同时挂载多个';
    $('smb-save-btn').textContent = '保存并应用';
    $('smb-reset-btn').textContent = '重置表单';
    updatePreview();
    if (clearMsg) showMsg('');
  }

  function loadForm(share) {
    if (busy || !share) return;
    editingId = share.id || '';
    $('smb-id').value = share.id || '';
    $('smb-enabled').checked = !!share.enabled;
    $('smb-host').value = share.host || '';
    $('smb-share').value = share.share || '';
    $('smb-username').value = share.username || 'root';
    $('smb-password').value = '';
    $('smb-password').placeholder = share.has_password ? '留空保持当前密码' : '可留空（当前未保存密码）';
    $('smb-clear-password').checked = false;
    $('smb-clear-wrap').hidden = !share.has_password;
    $('smb-mountpoint').value = share.mountpoint || '';
    $('smb-vers').value = share.vers || '3.1.1';
    $('smb-ro').checked = !!share.ro;
    $('smb-form-title').textContent = `编辑共享（${share.id}）`;
    $('smb-form-mode').textContent = `正在编辑 ${share.source || `${share.host}/${share.share}`}`;
    $('smb-save-btn').textContent = '保存修改';
    $('smb-reset-btn').textContent = '取消编辑';
    updatePreview();
    showMsg(`正在编辑 ${share.source || `${share.host}/${share.share}`}，修改后点击“保存修改”。`, 'warn');
    const card = $('smb-form-card');
    if (card && card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function statusMeta(share) {
    if (share.mounted) {
      return share.enabled ? ['已挂载', 'ok'] : ['已禁用 · 等待卸载', 'warn'];
    }
    switch (share.state) {
      case 'disabled': return ['已禁用', ''];
      case 'unsupported': return ['等待 CIFS 支持', 'warn'];
      case 'waiting_network': return ['等待 NAS 网络', 'warn'];
      case 'mount_failed': return ['挂载失败', 'err'];
      case 'conflict': return ['挂载点冲突', 'err'];
      default: return ['未挂载', ''];
    }
  }

  function renderSupport() {
    const el = $('smb-support');
    if (!el) return;
    const cifs = smbData.cifs || {};
    const service = smbData.service || {};
    let text;
    if (cifs.supported) {
      const mode = cifs.loaded ? '内核已加载 cifs' : '内核 cifs 模块可用';
      text = `CIFS 挂载支持：可用（${mode}；挂载工具 ${cifs.helper || 'mount.cifs'}）`;
    } else {
      text = `CIFS 挂载支持：当前不可用（${cifs.reason || '当前系统不支持 CIFS'}）。配置仍可保存，守护服务不会尝试挂载；待后续重编内核启用 CIFS 并安装 cifs-utils 后生效。`;
    }
    const svcState = service.state || 'unknown';
    let svcText;
    if (service.active) svcText = '运行中';
    else if (svcState === 'inactive') svcText = '未运行';
    else if (svcState === 'failed') svcText = '启动失败';
    else if (svcState === 'unknown') svcText = '状态未知';
    else svcText = svcState;
    text += ` · 守护服务 ufi103s-nasmount：${svcText}`;
    el.textContent = text;
    el.className = 'smb-support' + ((cifs.supported && service.active) ? ' ok' : '');
  }

  function renderTable() {
    const body = $('smb-shares-body');
    if (!body) return;
    const count = $('smb-count');
    if (count) count.textContent = `已配置 ${shares.length} / ${MAX_SHARES} 个共享`;
    const addBtn = $('smb-add-btn');
    if (addBtn) addBtn.disabled = busy || shares.length >= MAX_SHARES;
    const saveBtn = $('smb-save-btn');
    const resetBtn = $('smb-reset-btn');
    const refreshBtn = $('smb-refresh-btn');
    if (saveBtn) saveBtn.disabled = busy;
    if (resetBtn) resetBtn.disabled = busy;
    if (refreshBtn) refreshBtn.disabled = busy;

    const sig = JSON.stringify({
      busy,
      shares,
      cifs: smbData.cifs || {},
      service: smbData.service || {},
    });
    if (sig === renderedSig) return;
    renderedSig = sig;

    if (!shares.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 5;
      td.className = 'table-empty';
      td.textContent = '尚未添加 SMB 共享。请在下方填写 NAS 地址和共享名后保存；保存后可继续点击“添加共享”挂载更多共享。';
      tr.appendChild(td);
      body.replaceChildren(tr);
      return;
    }
    const rows = shares.map((share) => {
      const tr = document.createElement('tr');

      const tdShare = document.createElement('td');
      tdShare.dataset.label = '共享';
      const src = document.createElement('div');
      src.className = 'device-name smb-source';
      src.textContent = share.source || `//${share.host || ''}/${share.share || ''}`;
      const user = document.createElement('div');
      user.className = 'small muted';
      user.textContent = `ID ${share.id || '-'} · 用户 ${share.username || 'root'} · ${share.has_password ? '密码已保存' : '无密码'}`;
      tdShare.appendChild(src);
      tdShare.appendChild(user);

      const tdMp = document.createElement('td');
      tdMp.dataset.label = '挂载点';
      const mp = document.createElement('div');
      mp.className = 'smb-source';
      mp.textContent = share.mountpoint || '-';
      tdMp.appendChild(mp);

      const tdOpt = document.createElement('td');
      tdOpt.dataset.label = '选项';
      const tags = [];
      tags.push([`SMB ${share.vers || '3.1.1'}`, '']);
      tags.push([share.ro ? '只读' : '读写', share.ro ? 'warn' : '']);
      if (!share.enabled) tags.push(['已禁用', '']);
      tags.forEach(([text, cls]) => {
        const span = document.createElement('span');
        span.className = 'tag' + (cls ? ' ' + cls : '');
        span.textContent = text;
        tdOpt.appendChild(span);
      });

      const tdStatus = document.createElement('td');
      tdStatus.dataset.label = '状态';
      const [statusText, statusCls] = statusMeta(share);
      const statusTag = document.createElement('span');
      statusTag.className = 'tag' + (statusCls ? ' ' + statusCls : '');
      statusTag.textContent = statusText;
      tdStatus.appendChild(statusTag);
      if (share.error && !share.mounted) {
        const err = document.createElement('div');
        err.className = 'smb-error';
        err.textContent = share.error;
        tdStatus.appendChild(err);
      }

      const tdActions = document.createElement('td');
      tdActions.dataset.label = '操作';
      const wrap = document.createElement('div');
      wrap.className = 'device-actions';
      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'btn small';
      editBtn.textContent = '编辑';
      editBtn.disabled = busy;
      editBtn.addEventListener('click', () => loadForm(share));
      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn small danger ghost';
      delBtn.textContent = '删除';
      delBtn.disabled = busy;
      delBtn.addEventListener('click', () => deleteShare(share));
      wrap.appendChild(editBtn);
      wrap.appendChild(delBtn);
      tdActions.appendChild(wrap);

      tr.appendChild(tdShare);
      tr.appendChild(tdMp);
      tr.appendChild(tdOpt);
      tr.appendChild(tdStatus);
      tr.appendChild(tdActions);
      return tr;
    });
    body.replaceChildren(...rows);
  }

  function applyData(data) {
    if (!data || typeof data !== 'object') return;
    smbData = data;
    shares = Array.isArray(data.shares) ? data.shares : [];
    renderSupport();
    renderTable();
  }

  async function refresh(showOk = false) {
    if (busy) return;
    try {
      const res = await apiFetch('/api/smb');
      applyData(res.data || {});
      if (showOk) showMsg('SMB 状态已刷新。', 'ok');
    } catch (e) {
      if (showOk) showMsg(e.message, 'error');
    }
  }

  async function saveShare() {
    if (busy) return;
    const host = $('smb-host').value.trim();
    const shareName = $('smb-share').value.trim();
    if (!host) {
      showMsg('请填写服务器地址（NAS 的 IP 或主机名）', 'error');
      $('smb-host').focus();
      return;
    }
    if (!shareName) {
      showMsg('请填写共享名', 'error');
      $('smb-share').focus();
      return;
    }
    const share = {
      enabled: $('smb-enabled').checked,
      host,
      share: shareName,
      username: $('smb-username').value.trim() || 'root',
      mountpoint: $('smb-mountpoint').value.trim(),
      vers: $('smb-vers').value,
      ro: $('smb-ro').checked,
    };
    if (editingId) {
      share.id = editingId;
      const pw = $('smb-password').value;
      if (pw) share.password = pw;
      if ($('smb-clear-password').checked) share.clear_password = true;
    } else {
      share.password = $('smb-password').value;
    }
    busy = true;
    renderTable();
    showMsg('正在保存 SMB 共享配置…', 'warn');
    try {
      const res = await postJson('/api/smb', { action: 'save', share });
      applyData(res.data || {});
      resetForm(false);
      showMsg(res.message || 'SMB 共享已保存', 'ok');
    } catch (e) {
      showMsg(e.message, 'error');
    } finally {
      busy = false;
      renderTable();
    }
  }

  async function deleteShare(share) {
    if (busy || !share) return;
    const label = share.source || `//${share.host}/${share.share}`;
    const opts = {
      title: '删除 SMB 共享',
      badge: '删除共享',
      danger: true,
      lead: `将删除 SMB 共享 ${label}（挂载点 ${share.mountpoint}）。`,
      confirmText: '确认删除',
    };
    if (share.mounted) opts.note = '该共享当前已挂载，守护服务会自动卸载此目录。';
    if (!await uiConfirm(opts)) return;
    busy = true;
    renderTable();
    showMsg(`正在删除 ${label}…`, 'warn');
    try {
      const res = await postJson('/api/smb', { action: 'delete', id: share.id });
      applyData(res.data || {});
      if (editingId === share.id) resetForm(false);
      showMsg(res.message || 'SMB 共享已删除', 'ok');
    } catch (e) {
      showMsg(e.message, 'error');
    } finally {
      busy = false;
      renderTable();
    }
  }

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

  $('smb-add-btn').addEventListener('click', () => {
    if (shares.length >= MAX_SHARES) {
      showMsg(`最多只能添加 ${MAX_SHARES} 个 SMB 共享`, 'error');
      return;
    }
    resetForm(true);
    const card = $('smb-form-card');
    if (card && card.scrollIntoView) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    $('smb-host').focus();
  });
  ['smb-host', 'smb-share', 'smb-mountpoint'].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener('input', updatePreview);
  });
  $('smb-save-btn').addEventListener('click', saveShare);
  $('smb-reset-btn').addEventListener('click', () => resetForm(true));
  $('smb-refresh-btn').addEventListener('click', () => refresh(true));

  resetForm(false);
  refresh(false);
  pollTimer = setInterval(() => { if (!busy && !document.hidden) refresh(false); }, 5000);
  window.addEventListener('beforeunload', () => { if (pollTimer) clearInterval(pollTimer); });
})();
