const state = {
  ssh: { status: 'disconnected', tunnels: [] },
  config: { profiles: [], tunnels: [] },
  detectedKeys: [],
  sftpPath: '/home',
  term: null,
  fitAddon: null,
  termWs: null,
  statusWs: null,
  pendingConnectProfileId: null,
  authStatus: { initialized: false, unlocked: false, authenticated: false, adminUsername: null },
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function toast(message, isError = false) {
  const el = document.createElement('div');
  el.className = `toast${isError ? ' error' : ''}`;
  el.textContent = message;
  $('#toast-region').appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  let val = bytes;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return `${val.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function promptLockCode(description = 'Ingresa tu código de seguridad para confirmar esta acción.') {
  return new Promise((resolve) => {
    const dialog = $('#lock-code-dialog');
    const form = $('#lock-code-form');
    const input = $('#lc-input');
    const cancelBtn = $('#lc-cancel');
    $('#lc-desc').textContent = description;
    input.value = '';

    const cleanup = () => {
      form.removeEventListener('submit', onSubmit);
      cancelBtn.removeEventListener('click', onCancel);
      dialog.removeEventListener('cancel', onCancel);
    };
    const onSubmit = (e) => {
      e.preventDefault();
      const val = input.value;
      cleanup();
      dialog.close();
      resolve(val);
    };
    const onCancel = () => {
      cleanup();
      dialog.close();
      resolve(null);
    };

    form.addEventListener('submit', onSubmit);
    cancelBtn.addEventListener('click', onCancel);
    dialog.addEventListener('cancel', onCancel);
    dialog.showModal();
  });
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 403 && data.codeRequired && !options._retriedLockCode) {
    const code = await promptLockCode();
    if (!code) throw new Error('Acción cancelada.');
    return api(url, {
      ...options,
      _retriedLockCode: true,
      headers: { ...(options.headers || {}), 'x-lock-code': code },
    });
  }
  if (!res.ok) throw new Error(data.error || `Error HTTP ${res.status}`);
  return data;
}

// --- Validación accesible tras interacción ---
function initFormValidation() {
  const linkError = (el, shown) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute('aria-describedby') || '').split(/\s+/).filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
    else el.removeAttribute('aria-describedby');
  };

  const syncAria = (el) => {
    if (!el.matches?.('input, select')) return;
    const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
    const invalid = supportsUserInvalid ? el.matches(':user-invalid') : el.classList.contains('user-invalid-fallback');
    el.setAttribute('aria-invalid', invalid ? 'true' : 'false');
    linkError(el, invalid);
  };

  document.querySelectorAll('input, select').forEach((el) => syncAria(el));
  document.addEventListener('blur', (e) => {
    if (!CSS.supports('selector(:user-invalid)') && e.target.checkValidity) {
      const ok = e.target.validity.valid;
      e.target.classList.toggle('user-invalid-fallback', !ok);
      e.target.classList.toggle('user-valid-fallback', ok);
    }
    syncAria(e.target);
  }, true);
  document.addEventListener('input', (e) => {
    if (!CSS.supports('selector(:user-invalid)') && e.target.classList.contains('user-invalid-fallback')) {
      const ok = e.target.validity.valid;
      e.target.classList.toggle('user-invalid-fallback', !ok);
      e.target.classList.toggle('user-valid-fallback', ok);
    }
    syncAria(e.target);
  });
}

// --- Diálogos nativos con fallback de closedby="any" ---
function initDialogs() {
  for (const dialog of $$('dialog')) {
    dialog.addEventListener('close', () => {
      dialog.returnValue = '';
    });
  }
  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const outside = (e, dialog) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    for (const dialog of $$('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dialog.addEventListener('pointerdown', (e) => { pressedOutside = outside(e, dialog); });
      dialog.addEventListener('pointerup', (e) => { if (pressedOutside && outside(e, dialog)) dialog.close(); });
    }
  }
}

// --- Pestañas ---
$$('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    $$('.tab').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const target = btn.dataset.tab;
    $$('.panel').forEach((p) => { p.hidden = p.id !== `tab-${target}`; });
    if (target === 'terminal' && state.fitAddon) {
      setTimeout(() => state.fitAddon.fit(), 50);
    }
    if (target === 'sftp' && state.ssh.status === 'connected') {
      loadSftpDir(state.sftpPath);
    }
  });
});

// --- Renderizado de estado y perfiles ---
function renderStatus() {
  const badge = $('#conn-badge');
  const text = $('#conn-badge-text');
  const discBtn = $('#btn-disconnect');
  const refreshBtn = $('#btn-refresh-telemetry');

  badge.className = 'badge';
  if (state.ssh.status === 'connected') {
    badge.classList.add('badge-online');
    const routeLabel = state.ssh.activeRoute === 'lan' ? 'LAN' : 'Remoto/VPN';
    text.textContent = `Conectado (${routeLabel}: ${state.ssh.connectedHost})`;
    discBtn.hidden = false;
    refreshBtn.disabled = false;
  } else if (state.ssh.status === 'connecting') {
    badge.classList.add('badge-warn');
    text.textContent = 'Conectando...';
    discBtn.hidden = true;
    refreshBtn.disabled = true;
  } else if (state.ssh.status === 'error') {
    badge.classList.add('badge-error');
    text.textContent = `Error: ${state.ssh.lastError || 'Desconocido'}`;
    discBtn.hidden = true;
    refreshBtn.disabled = true;
  } else {
    text.textContent = 'Desconectado';
    discBtn.hidden = true;
    refreshBtn.disabled = true;
  }
}

function renderProfiles() {
  const list = $('#profiles-list');
  list.innerHTML = '';

  if (!state.config.profiles.length) {
    list.innerHTML = '<p class="hint">Aún no tienes perfiles. Haz clic en <strong>+ Nuevo Perfil</strong> para agregar tu servidor Debian.</p>';
    return;
  }

  for (const p of state.config.profiles) {
    const isActive = state.ssh.status === 'connected' && state.ssh.activeProfileId === p.id;
    const item = document.createElement('div');
    item.className = 'profile-item';

    const meta = document.createElement('div');
    meta.className = 'profile-meta';
    const h3 = document.createElement('h3');
    h3.textContent = p.name;
    const sub = document.createElement('p');
    sub.textContent = `${p.username}@${p.lanHost || 'sin-LAN'} | Remoto: ${p.remoteHost || 'sin-remoto'} :${p.port} (${p.preferredRoute})`;
    meta.append(h3, sub);

    const actions = document.createElement('div');
    actions.className = 'actions-row';

    const btnConn = document.createElement('button');
    btnConn.type = 'button';
    btnConn.className = `btn ${isActive ? 'btn-ghost' : 'btn-primary'}`;
    btnConn.textContent = isActive ? 'Conectado' : 'Conectar';
    btnConn.disabled = isActive;
    btnConn.addEventListener('click', () => startConnect(p));

    const btnEdit = document.createElement('button');
    btnEdit.type = 'button';
    btnEdit.className = 'btn btn-ghost';
    btnEdit.textContent = 'Editar';
    btnEdit.addEventListener('click', () => openProfileDialog(p));

    const btnDel = document.createElement('button');
    btnDel.type = 'button';
    btnDel.className = 'btn btn-ghost';
    btnDel.textContent = 'Eliminar';
    btnDel.addEventListener('click', async () => {
      const data = await api(`/api/profiles/${p.id}`, { method: 'DELETE' });
      state.config = data.config;
      renderProfiles();
      renderTunnels();
      toast('Perfil eliminado.');
    });

    actions.append(btnConn, btnEdit, btnDel);
    item.append(meta, actions);
    list.appendChild(item);
  }
}

function renderTunnels() {
  const tbody = $('#tunnels-tbody');
  tbody.innerHTML = '';

  const activeMap = new Map((state.ssh.tunnels || []).map((t) => [t.id, t]));
  const tunnels = state.config.tunnels || [];

  if (!tunnels.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="hint">No hay túneles configurados. Crea uno con <strong>+ Nuevo Túnel</strong>.</td></tr>';
    return;
  }

  for (const t of tunnels) {
    const live = activeMap.get(t.id);
    const isActive = live?.status === 'active';
    const tr = document.createElement('tr');

    const typeLabel = t.type === 'local' ? 'Local (-L)' : t.type === 'remote' ? 'Remoto (-R)' : 'SOCKS5 (-D)';
    const originText = `${t.localHost}:${t.localPort}`;
    const destText = t.type === 'socks' ? 'Dinámico (Internet/LAN Debian)' : `${t.remoteHost}:${t.remotePort}`;
    const statusText = isActive ? `Activo (${live.activeConns} con.)` : 'Detenido';
    const trafficText = live ? `↓ ${formatBytes(live.bytesIn)} / ↑ ${formatBytes(live.bytesOut)}` : '—';

    tr.innerHTML = `
      <td><strong></strong></td>
      <td></td>
      <td><code></code></td>
      <td><code></code></td>
      <td></td>
      <td></td>
      <td class="actions-row"></td>
    `;
    const cells = tr.querySelectorAll('td');
    cells[0].querySelector('strong').textContent = t.name;
    cells[1].textContent = typeLabel;
    cells[2].querySelector('code').textContent = originText;
    cells[3].querySelector('code').textContent = destText;
    cells[4].textContent = statusText;
    cells[5].textContent = trafficText;

    const btnToggle = document.createElement('button');
    btnToggle.type = 'button';
    btnToggle.className = `btn ${isActive ? 'btn-danger' : 'btn-primary'}`;
    btnToggle.textContent = isActive ? 'Detener' : 'Iniciar';
    btnToggle.disabled = state.ssh.status !== 'connected';
    btnToggle.addEventListener('click', async () => {
      try {
        await api(`/api/tunnels/${t.id}/${isActive ? 'stop' : 'start'}`, { method: 'POST' });
        toast(isActive ? 'Túnel detenido.' : 'Túnel iniciado.');
      } catch (err) {
        toast(err.message, true);
      }
    });

    const btnDel = document.createElement('button');
    btnDel.type = 'button';
    btnDel.className = 'btn btn-ghost';
    btnDel.textContent = 'Eliminar';
    btnDel.addEventListener('click', async () => {
      const data = await api(`/api/tunnels/${t.id}`, { method: 'DELETE' });
      state.config = data.config;
      renderTunnels();
      toast('Túnel eliminado.');
    });

    cells[6].append(btnToggle, btnDel);
    tbody.appendChild(tr);
  }
}

async function loadTelemetry() {
  const box = $('#telemetry-box');
  if (state.ssh.status !== 'connected') {
    box.className = 'telemetry-empty';
    box.textContent = 'Conéctate a un perfil para ver CPU/RAM, disco, interfaces de red, IP de Tailscale y puertos escuchando en Debian.';
    return;
  }
  try {
    const { telemetry } = await api('/api/telemetry');
    box.className = '';
    box.innerHTML = `
      <div class="telemetry-grid">
        <div class="stat-box"><div class="stat-label">Hostname</div><div class="stat-val" id="tl-host"></div></div>
        <div class="stat-box"><div class="stat-label">Sistema</div><div class="stat-val" id="tl-os"></div></div>
        <div class="stat-box"><div class="stat-label">Uptime</div><div class="stat-val" id="tl-up"></div></div>
        <div class="stat-box"><div class="stat-label">Memoria</div><div class="stat-val" id="tl-mem"></div></div>
        <div class="stat-box"><div class="stat-label">Disco /</div><div class="stat-val" id="tl-disk"></div></div>
        <div class="stat-box"><div class="stat-label">Tailscale IP</div><div class="stat-val" id="tl-ts"></div></div>
      </div>
      <div style="margin-top:0.85rem">
        <div class="stat-label">Interfaces de Red</div>
        <pre class="code-box" id="tl-ifaces" style="margin-top:0.3rem"></pre>
      </div>
      <div style="margin-top:0.85rem">
        <div class="stat-label">Puertos TCP Escuchando en Debian</div>
        <pre class="code-box" id="tl-ports" style="margin-top:0.3rem"></pre>
      </div>
    `;
    $('#tl-host').textContent = telemetry.hostname || '—';
    $('#tl-os').textContent = telemetry.os || 'Debian';
    $('#tl-up').textContent = telemetry.uptime || '—';
    $('#tl-mem').textContent = telemetry.memory || '—';
    $('#tl-disk').textContent = telemetry.disk || '—';
    $('#tl-ts').textContent = telemetry.tailscaleIp || 'No instalado';
    $('#tl-ifaces').textContent = telemetry.interfaces.join('\n') || '—';
    $('#tl-ports').textContent = telemetry.listeningPorts.join('\n') || '—';
  } catch (err) {
    box.textContent = `No se pudo leer telemetría: ${err.message}`;
  }
}

// --- Conexión ---
function openCredentialDialog(profile, mode) {
  state.pendingConnectProfileId = profile.id;
  state.pendingCredentialMode = mode; // 'password' | 'passphrase'
  $('#pwd-input').value = '';
  $('#pwd-dialog-title').textContent = mode === 'passphrase' ? 'Passphrase de Llave SSH' : 'Autenticación SSH';
  $('#pwd-prompt-desc').textContent = mode === 'passphrase'
    ? `Tu llave privada está encriptada. Ingresa la passphrase para ${profile.name} (no se guarda en disco):`
    : `Contraseña SSH para ${profile.username}@${profile.name}:`;
  $('#password-dialog').showModal();
}

async function startConnect(profile) {
  if (profile.authType === 'password') {
    openCredentialDialog(profile, 'password');
    return;
  }
  if (profile.hasPassphrase) {
    openCredentialDialog(profile, 'passphrase');
    return;
  }
  await executeConnect(profile.id, {}, profile);
}

async function executeConnect(profileId, creds, profile = null) {
  try {
    toast('Conectando a Debian...');
    await api('/api/connect', {
      method: 'POST',
      body: JSON.stringify({ profileId, ...creds }),
    });
    toast('Conexión SSH establecida.');
    loadTelemetry();
  } catch (err) {
    if (
      profile &&
      profile.authType === 'key' &&
      !creds.passphrase &&
      /passphrase|encrypted/i.test(err.message)
    ) {
      openCredentialDialog(profile, 'passphrase');
      return;
    }
    toast(err.message, true);
  }
}

$('#password-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const secret = $('#pwd-input').value;
  $('#password-dialog').close();
  if (state.pendingConnectProfileId) {
    const creds = state.pendingCredentialMode === 'passphrase'
      ? { passphrase: secret }
      : { password: secret };
    await executeConnect(state.pendingConnectProfileId, creds);
  }
});
$('#pwd-cancel').addEventListener('click', () => $('#password-dialog').close());

$('#btn-disconnect').addEventListener('click', async () => {
  await api('/api/disconnect', { method: 'POST' });
  toast('Desconectado.');
});
$('#btn-refresh-telemetry').addEventListener('click', loadTelemetry);

// --- Diálogo de Perfil ---
function openProfileDialog(profile = null) {
  $('#pf-id').value = profile?.id || '';
  $('#pf-name').value = profile?.name || '';
  $('#pf-lan').value = profile?.lanHost || '';
  $('#pf-remote').value = profile?.remoteHost || '';
  $('#pf-user').value = profile?.username || 'debian';
  $('#pf-port').value = profile?.port || 22;
  $('#pf-route').value = profile?.preferredRoute || 'auto';
  $('#pf-auth').value = profile?.authType || 'key';
  $('#pf-key').value = profile?.privateKeyPath || state.detectedKeys[0] || '';
  $('#pf-key-encrypted').checked = Boolean(profile?.hasPassphrase);
  $('#pf-keys-hint').textContent = state.detectedKeys.length
    ? `Detectadas en Windows: ${state.detectedKeys.join(', ')}`
    : 'No se detectaron llaves en ~/.ssh todavía.';
  $('#pf-key-wrap').hidden = $('#pf-auth').value === 'password';
  $('#profile-dialog').showModal();
}

$('#pf-auth').addEventListener('change', () => {
  $('#pf-key-wrap').hidden = $('#pf-auth').value === 'password';
});
$('#btn-new-profile').addEventListener('click', () => openProfileDialog());
$('#pf-cancel').addEventListener('click', () => $('#profile-dialog').close());

$('#profile-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.target.checkValidity()) {
    e.target.reportValidity();
    return;
  }
  const payload = {
    id: $('#pf-id').value || undefined,
    name: $('#pf-name').value.trim(),
    lanHost: $('#pf-lan').value.trim(),
    remoteHost: $('#pf-remote').value.trim(),
    username: $('#pf-user').value.trim(),
    port: Number($('#pf-port').value),
    preferredRoute: $('#pf-route').value,
    authType: $('#pf-auth').value,
    privateKeyPath: $('#pf-key').value.trim(),
    hasPassphrase: $('#pf-key-encrypted').checked,
  };
  const data = await api('/api/profiles', { method: 'POST', body: JSON.stringify(payload) });
  state.config = data.config;
  renderProfiles();
  $('#profile-dialog').close();
  toast('Perfil guardado.');
});

// --- Diálogo de Túnel ---
$('#btn-new-tunnel').addEventListener('click', () => {
  $('#tn-name').value = '';
  $('#tn-type').value = 'local';
  $('#tn-remote-fields').hidden = false;
  $('#tunnel-dialog').showModal();
});
$('#tn-cancel').addEventListener('click', () => $('#tunnel-dialog').close());
$('#tn-type').addEventListener('change', () => {
  $('#tn-remote-fields').hidden = $('#tn-type').value === 'socks';
});

$('#tunnel-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.target.checkValidity()) {
    e.target.reportValidity();
    return;
  }
  const payload = {
    profileId: state.ssh.activeProfileId || state.config.profiles[0]?.id || '',
    name: $('#tn-name').value.trim(),
    type: $('#tn-type').value,
    localHost: $('#tn-lhost').value.trim() || '127.0.0.1',
    localPort: Number($('#tn-lport').value),
    remoteHost: $('#tn-rhost').value.trim() || '127.0.0.1',
    remotePort: Number($('#tn-rport').value),
  };
  const data = await api('/api/tunnels', { method: 'POST', body: JSON.stringify(payload) });
  state.config = data.config;
  renderTunnels();
  $('#tunnel-dialog').close();
  toast('Túnel guardado.');
});

// --- Terminal Web ---
function openTerminal() {
  if (state.ssh.status !== 'connected') {
    toast('Conéctate primero a un servidor Debian.', true);
    return;
  }
  closeTerminal();
  const container = $('#terminal-container');
  container.innerHTML = '';

  const term = new window.Terminal({
    cursorBlink: true,
    fontSize: 14,
    theme: { background: '#0b0f14', foreground: '#e6edf3' },
  });
  const fitAddon = new window.FitAddon.FitAddon();
  term.loadAddon(fitAddon);
  term.open(container);
  fitAddon.fit();

  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/ws/terminal?cols=${term.cols}&rows=${term.rows}`);

  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === 'data') term.write(msg.data);
    if (msg.type === 'error') toast(msg.message, true);
    if (msg.type === 'exit') {
      term.write('\r\n[Sesión cerrada]\r\n');
      $('#btn-term-close').hidden = true;
    }
  };

  term.onData((data) => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'input', data }));
    }
  });

  const onResize = () => {
    fitAddon.fit();
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    }
  };
  window.addEventListener('resize', onResize);

  state.term = term;
  state.fitAddon = fitAddon;
  state.termWs = ws;
  $('#btn-term-close').hidden = false;
}

function closeTerminal() {
  if (state.termWs) {
    try { state.termWs.close(); } catch {}
    state.termWs = null;
  }
  if (state.term) {
    state.term.dispose();
    state.term = null;
  }
  $('#btn-term-close').hidden = true;
}

$('#btn-term-connect').addEventListener('click', openTerminal);
$('#btn-term-close').addEventListener('click', closeTerminal);

// --- SFTP ---
async function loadSftpDir(dirPath) {
  if (state.ssh.status !== 'connected') return;
  try {
    const data = await api(`/api/sftp/list?path=${encodeURIComponent(dirPath)}`);
    state.sftpPath = data.path;
    $('#sftp-path-input').value = data.path;
    const tbody = $('#sftp-tbody');
    tbody.innerHTML = '';

    for (const item of data.items) {
      const tr = document.createElement('tr');
      const fullPath = `${data.path.replace(/\/+$/, '')}/${item.filename}`;
      tr.innerHTML = '<td></td><td></td><td></td>';
      const cells = tr.querySelectorAll('td');

      if (item.isDir) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-ghost';
        btn.textContent = `📁 ${item.filename}`;
        btn.addEventListener('click', () => loadSftpDir(fullPath));
        cells[0].appendChild(btn);
        cells[1].textContent = 'Carpeta';
        cells[2].textContent = '—';
      } else {
        cells[0].textContent = `📄 ${item.filename}`;
        cells[1].textContent = formatBytes(item.size);
        const dl = document.createElement('a');
        dl.className = 'btn btn-ghost';
        dl.href = `/api/sftp/download?path=${encodeURIComponent(fullPath)}`;
        dl.textContent = 'Descargar';
        cells[2].appendChild(dl);
      }
      tbody.appendChild(tr);
    }
  } catch (err) {
    toast(err.message, true);
  }
}

$('#sftp-path-form').addEventListener('submit', (e) => {
  e.preventDefault();
  loadSftpDir($('#sftp-path-input').value.trim() || '/');
});

$('#btn-sftp-up').addEventListener('click', () => {
  const parts = state.sftpPath.split('/').filter(Boolean);
  parts.pop();
  loadSftpDir('/' + parts.join('/'));
});

$('#sftp-upload-input').addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  if (state.ssh.status !== 'connected') {
    toast('Conéctate primero por SSH.', true);
    return;
  }
  const reader = new FileReader();
  reader.onload = async () => {
    const base64 = String(reader.result).split(',')[1];
    const remotePath = `${state.sftpPath.replace(/\/+$/, '')}/${file.name}`;
    try {
      await api('/api/sftp/upload', {
        method: 'POST',
        body: JSON.stringify({ remotePath, base64 }),
      });
      toast(`Archivo subido: ${file.name}`);
      loadSftpDir(state.sftpPath);
    } catch (err) {
      toast(err.message, true);
    }
  };
  reader.readAsDataURL(file);
  e.target.value = '';
});

// --- Scripts Debian / Windows ---
async function generateScripts() {
  const data = await api('/api/scripts', {
    method: 'POST',
    body: JSON.stringify({
      sshPort: Number($('#sc-port').value) || 22,
      username: $('#sc-user').value.trim(),
      host: $('#sc-host').value.trim(),
      headscaleUrl: $('#sc-headscale').value.trim(),
      installTailscale: $('#sc-tailscale').checked,
      installFail2Ban: $('#sc-fail2ban').checked,
    }),
  });
  $('#out-debian-script').textContent = data.debianScript;
  $('#out-win-cmd').textContent = data.windowsKeyCmd;
}

$('#script-form').addEventListener('submit', (e) => {
  e.preventDefault();
  generateScripts();
});

$$('.copy-btn').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const text = document.getElementById(btn.dataset.copy).textContent;
    await navigator.clipboard.writeText(text);
    toast('Copiado al portapapeles.');
  });
});

// --- Bóveda / Datos Encriptados ---
function renderSecrets() {
  const list = $('#secrets-list');
  if (!list) return;
  list.innerHTML = '';
  const secrets = state.config.secrets || [];
  if (!secrets.length) {
    list.innerHTML = '<p class="hint">No hay datos guardados aún. Haz clic en <strong>+ Nuevo Dato</strong> para guardar claves, tokens o notas cifradas.</p>';
    return;
  }

  for (const s of secrets) {
    const item = document.createElement('div');
    item.className = 'profile-item';

    const meta = document.createElement('div');
    meta.className = 'profile-meta';
    const h3 = document.createElement('h3');
    h3.textContent = `${s.title} (${s.category})`;
    const valLine = document.createElement('p');
    let revealed = false;
    valLine.textContent = `••••••••••••${s.notes ? ` — ${s.notes}` : ''}`;
    meta.append(h3, valLine);

    const actions = document.createElement('div');
    actions.className = 'actions-row';

    const btnShow = document.createElement('button');
    btnShow.type = 'button';
    btnShow.className = 'btn btn-ghost';
    btnShow.textContent = 'Ver';
    btnShow.addEventListener('click', () => {
      revealed = !revealed;
      btnShow.textContent = revealed ? 'Ocultar' : 'Ver';
      valLine.textContent = `${revealed ? s.value : '••••••••••••'}${s.notes ? ` — ${s.notes}` : ''}`;
    });

    const btnCopy = document.createElement('button');
    btnCopy.type = 'button';
    btnCopy.className = 'btn btn-ghost';
    btnCopy.textContent = 'Copiar';
    btnCopy.addEventListener('click', async () => {
      await navigator.clipboard.writeText(s.value);
      toast('Dato copiado al portapapeles.');
    });

    const btnEdit = document.createElement('button');
    btnEdit.type = 'button';
    btnEdit.className = 'btn btn-ghost';
    btnEdit.textContent = 'Editar';
    btnEdit.addEventListener('click', () => openSecretDialog(s));

    const btnDel = document.createElement('button');
    btnDel.type = 'button';
    btnDel.className = 'btn btn-ghost';
    btnDel.textContent = 'Eliminar';
    btnDel.addEventListener('click', async () => {
      const data = await api(`/api/secrets/${s.id}`, { method: 'DELETE' });
      state.config = data.config;
      renderSecrets();
      toast('Dato eliminado de la bóveda.');
    });

    actions.append(btnShow, btnCopy, btnEdit, btnDel);
    item.append(meta, actions);
    list.appendChild(item);
  }
}

function openSecretDialog(secret = null) {
  $('#sec-id').value = secret?.id || '';
  $('#sec-title').value = secret?.title || '';
  $('#sec-cat').value = secret?.category || 'General';
  $('#sec-value').value = secret?.value || '';
  $('#sec-notes').value = secret?.notes || '';
  $('#secret-dialog').showModal();
}

$('#btn-new-secret').addEventListener('click', () => openSecretDialog());
$('#sec-cancel').addEventListener('click', () => $('#secret-dialog').close());

$('#secret-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.target.checkValidity()) {
    e.target.reportValidity();
    return;
  }
  const payload = {
    id: $('#sec-id').value || undefined,
    title: $('#sec-title').value.trim(),
    category: $('#sec-cat').value.trim() || 'General',
    value: $('#sec-value').value,
    notes: $('#sec-notes').value.trim(),
  };
  const data = await api('/api/secrets', { method: 'POST', body: JSON.stringify(payload) });
  state.config = data.config;
  renderSecrets();
  $('#secret-dialog').close();
  toast('Dato encriptado y guardado.');
});

// --- WebSocket de estado en vivo ---
function connectStatusWs() {
  if (state.statusWs) {
    try { state.statusWs.close(); } catch {}
  }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/ws/status`);
  state.statusWs = ws;
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === 'state') {
      const prevStatus = state.ssh.status;
      state.ssh = msg.state;
      renderStatus();
      renderProfiles();
      renderTunnels();
      if (prevStatus !== 'connected' && state.ssh.status === 'connected') {
        loadTelemetry();
      } else if (state.ssh.status !== 'connected') {
        loadTelemetry();
      }
    }
  };
  ws.onclose = () => {
    if (state.authStatus.authenticated) {
      setTimeout(connectStatusWs, 2000);
    }
  };
}

// --- Autenticación y Bóveda ---
function renderAuthGate() {
  const { initialized, authenticated, adminUsername } = state.authStatus;
  $('#auth-gate').hidden = authenticated;
  $('#app-shell').hidden = !authenticated;
  $('#conn-badge').hidden = !authenticated;
  $('#btn-lock-vault').hidden = !authenticated;
  $('#btn-set-lockcode').hidden = !authenticated;

  if (!authenticated) {
    if (!initialized) {
      $('#auth-title').textContent = 'Crear Bóveda Encriptada';
      $('#auth-desc').textContent = 'Crea tu usuario administrador, contraseña maestra (AES-256-GCM) y código de bloqueo/seguridad.';
      $('#auth-user').value = '';
      $('#auth-user').readOnly = false;
      $('#auth-confirm-wrap').hidden = false;
      $('#auth-lockcode-wrap').hidden = false;
      $('#auth-lockcode').required = true;
      $('#auth-pass').setAttribute('autocomplete', 'new-password');
      $('#auth-submit').textContent = 'Crear Bóveda y Entrar';
    } else {
      $('#auth-title').textContent = 'Desbloquear Bóveda Portalx';
      $('#auth-desc').textContent = 'Ingresa tu usuario administrador y contraseña maestra para descifrar tus configuraciones.';
      $('#auth-user').value = adminUsername || '';
      $('#auth-user').readOnly = false;
      $('#auth-confirm-wrap').hidden = true;
      $('#auth-lockcode-wrap').hidden = true;
      $('#auth-lockcode').required = false;
      $('#auth-pass').setAttribute('autocomplete', 'current-password');
      $('#auth-submit').textContent = 'Desbloquear';
    }
    $('#auth-pass').value = '';
    $('#auth-pass-confirm').value = '';
    $('#auth-lockcode').value = '';
  }
}

async function enterApp() {
  const data = await api('/api/state');
  state.ssh = data.ssh;
  state.config = data.config;
  state.detectedKeys = data.detectedKeys;
  renderStatus();
  renderProfiles();
  renderTunnels();
  renderSecrets();
  generateScripts();
  connectStatusWs();
  if (!state.authStatus.hasLockCode) {
    $('#slc-current').value = '';
    $('#slc-new').value = '';
    $('#slc-current-wrap').hidden = true;
    $('#slc-current').required = false;
    $('#set-lockcode-dialog').showModal();
  }
}

$('#auth-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.target.checkValidity()) {
    e.target.reportValidity();
    return;
  }
  const username = $('#auth-user').value.trim();
  const password = $('#auth-pass').value;
  const lockCode = $('#auth-lockcode').value.trim();
  const isSetup = !state.authStatus.initialized;

  if (isSetup && password !== $('#auth-pass-confirm').value) {
    toast('Las contraseñas maestras no coinciden.', true);
    return;
  }

  try {
    const endpoint = isSetup ? '/api/auth/setup' : '/api/auth/login';
    state.authStatus = await api(endpoint, {
      method: 'POST',
      body: JSON.stringify(isSetup ? { username, password, lockCode } : { username, password }),
    });
    renderAuthGate();
    await enterApp();
    toast(isSetup ? 'Bóveda encriptada creada.' : 'Bóveda desbloqueada.');
  } catch (err) {
    toast(err.message, true);
  }
});

$('#btn-set-lockcode').addEventListener('click', () => {
  $('#slc-current').value = '';
  $('#slc-new').value = '';
  $('#slc-current-wrap').hidden = !state.authStatus.hasLockCode;
  $('#slc-current').required = Boolean(state.authStatus.hasLockCode);
  $('#set-lockcode-dialog').showModal();
});
$('#slc-cancel').addEventListener('click', () => $('#set-lockcode-dialog').close());

$('#set-lockcode-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!e.target.checkValidity()) {
    e.target.reportValidity();
    return;
  }
  try {
    state.authStatus = await api('/api/auth/set-lock-code', {
      method: 'POST',
      body: JSON.stringify({
        currentCode: $('#slc-current').value,
        newCode: $('#slc-new').value,
      }),
    });
    $('#set-lockcode-dialog').close();
    toast('Código de seguridad actualizado.');
  } catch (err) {
    toast(err.message, true);
  }
});

$('#btn-lock-vault').addEventListener('click', async () => {
  try {
    const nextAuth = await api('/api/auth/lock', { method: 'POST' });
    closeTerminal();
    if (state.statusWs) {
      try { state.statusWs.close(); } catch {}
      state.statusWs = null;
    }
    state.authStatus = nextAuth;
    state.ssh = { status: 'disconnected', tunnels: [] };
    renderStatus();
    renderAuthGate();
    toast('Bóveda bloqueada.');
  } catch (err) {
    if (err.message !== 'Acción cancelada.') toast(err.message, true);
  }
});

// --- Arranque ---
(async function init() {
  initFormValidation();
  initDialogs();
  state.authStatus = await api('/api/auth/status');
  renderAuthGate();
  if (state.authStatus.authenticated) {
    await enterApp();
  }
})();
