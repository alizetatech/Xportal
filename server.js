const http = require('http');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { WebSocketServer } = require('ws');
const vault = require('./lib/vault');
const { loadConfig, saveConfig, detectDefaultSshKeys } = require('./lib/config');
const sshManager = require('./lib/ssh-manager');
const { generateDebianSetupScript, generateWindowsKeyCommand } = require('./lib/debian-scripts');

const PORT = Number(process.env.PORT) || 3456;
const HOST = '127.0.0.1';

const app = express();
app.use(express.json({ limit: '25mb' }));

// Sesiones activas en memoria (cookies HttpOnly)
const activeSessions = new Set();

function parseCookies(req) {
  const header = req.headers?.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

function isValidSession(req) {
  if (!vault.isUnlocked()) return false;
  const cookies = parseCookies(req);
  const token = cookies.portalx_session;
  return Boolean(token && activeSessions.has(token));
}

function issueSessionCookie(res) {
  const token = crypto.randomBytes(32).toString('hex');
  activeSessions.add(token);
  res.setHeader('Set-Cookie', `portalx_session=${token}; HttpOnly; SameSite=Strict; Path=/`);
}

function clearSessionCookie(req, res) {
  const cookies = parseCookies(req);
  if (cookies.portalx_session) {
    activeSessions.delete(cookies.portalx_session);
  }
  res.setHeader('Set-Cookie', 'portalx_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
}

function requireAuth(req, res, next) {
  if (!isValidSession(req)) {
    return res.status(401).json({ error: 'Bóveda bloqueada o sesión expirada.' });
  }
  next();
}

// Limitador de intentos fallidos contra fuerza bruta (login y PIN)
const authFailures = new Map();
const MAX_AUTH_ATTEMPTS = 5;
const AUTH_LOCKOUT_MS = 60 * 1000;

function getLockoutSeconds(bucket) {
  const entry = authFailures.get(bucket);
  if (!entry || !entry.lockedUntil) return 0;
  const remaining = Math.ceil((entry.lockedUntil - Date.now()) / 1000);
  if (remaining <= 0) {
    authFailures.delete(bucket);
    return 0;
  }
  return remaining;
}

function recordAuthFailure(bucket) {
  const entry = authFailures.get(bucket) || { count: 0, lockedUntil: 0 };
  entry.count += 1;
  if (entry.count >= MAX_AUTH_ATTEMPTS) {
    entry.lockedUntil = Date.now() + AUTH_LOCKOUT_MS;
    entry.count = 0;
  }
  authFailures.set(bucket, entry);
}

function clearAuthFailures(bucket) {
  authFailures.delete(bucket);
}

function isAllowedOrigin(origin) {
  return origin === `http://127.0.0.1:${PORT}` || origin === `http://localhost:${PORT}`;
}

function requireLockCode(req, res, next) {
  if (!vault.hasLockCode()) return next();
  const waitSec = getLockoutSeconds('lockcode');
  if (waitSec > 0) {
    return res.status(429).json({ error: `Demasiados intentos fallidos. Espera ${waitSec}s.` });
  }
  const code = String(req.headers['x-lock-code'] || req.body?.lockCode || '');
  if (!vault.verifyLockCode(code)) {
    if (code) recordAuthFailure('lockcode');
    return res.status(403).json({ error: 'Código de seguridad incorrecto o requerido.', codeRequired: true });
  }
  clearAuthFailures('lockcode');
  next();
}

// Archivos estáticos del portal y xterm.js local
app.use(express.static(path.join(__dirname, 'public')));
app.use('/vendor/xterm', express.static(path.join(__dirname, 'node_modules', '@xterm', 'xterm')));
app.use('/vendor/xterm-fit', express.static(path.join(__dirname, 'node_modules', '@xterm', 'addon-fit')));

// Autenticación y bóveda encriptada
app.get('/api/auth/status', (req, res) => {
  res.json({
    ...vault.getStatus(),
    authenticated: isValidSession(req),
  });
});

app.post('/api/auth/setup', (req, res) => {
  try {
    const { username, password, lockCode } = req.body || {};
    const status = vault.setup(username, password, lockCode);
    issueSessionCookie(res);
    res.json({ ...status, authenticated: true });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/login', (req, res) => {
  const waitSec = getLockoutSeconds('login');
  if (waitSec > 0) {
    return res.status(429).json({ error: `Demasiados intentos fallidos. Espera ${waitSec}s.` });
  }
  try {
    const { username, password } = req.body || {};
    const status = vault.unlock(username, password);
    clearAuthFailures('login');
    issueSessionCookie(res);
    res.json({ ...status, authenticated: true });
  } catch (err) {
    recordAuthFailure('login');
    res.status(401).json({ error: err.message });
  }
});

app.post('/api/auth/set-lock-code', requireAuth, (req, res) => {
  try {
    const { currentCode, newCode } = req.body || {};
    if (vault.hasLockCode() && !vault.verifyLockCode(currentCode)) {
      return res.status(403).json({ error: 'Código actual incorrecto.' });
    }
    const status = vault.setLockCode(newCode);
    res.json({ ...status, authenticated: true });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/auth/lock', requireAuth, requireLockCode, async (req, res) => {
  await sshManager.disconnect();
  activeSessions.clear();
  vault.lock();
  clearSessionCookie(req, res);
  res.json({ ...vault.getStatus(), authenticated: false });
});

// Proteger todas las demás rutas /api/*
app.use('/api', requireAuth);

// Estado general
app.get('/api/state', (req, res) => {
  res.json({
    ssh: sshManager.getState(),
    config: loadConfig(),
    detectedKeys: detectDefaultSshKeys(),
  });
});

// Perfiles de servidor
app.post('/api/profiles', requireLockCode, (req, res) => {
  const config = loadConfig();
  const body = req.body || {};
  const id = body.id || crypto.randomUUID();
  const idx = config.profiles.findIndex((p) => p.id === id);
  const existing = idx >= 0 ? config.profiles[idx] : null;

  const profile = {
    id,
    name: body.name || 'Servidor Debian',
    lanHost: body.lanHost || '',
    remoteHost: body.remoteHost || '',
    port: Number(body.port) || 22,
    username: body.username || 'root',
    authType: body.authType === 'password' ? 'password' : 'key',
    privateKeyPath: body.privateKeyPath || '',
    hasPassphrase: Boolean(body.hasPassphrase),
    hostFingerprint: existing?.hostFingerprint || '',
    preferredRoute: ['auto', 'lan', 'remote'].includes(body.preferredRoute) ? body.preferredRoute : 'auto',
  };

  if (idx >= 0) config.profiles[idx] = profile;
  else config.profiles.push(profile);

  const saved = saveConfig(config);
  res.json({ profile, config: saved });
});

app.delete('/api/profiles/:id', requireLockCode, (req, res) => {
  const config = loadConfig();
  const { id } = req.params;
  config.profiles = config.profiles.filter((p) => p.id !== id);
  config.tunnels = config.tunnels.filter((t) => t.profileId !== id);
  const saved = saveConfig(config);
  res.json({ config: saved });
});

// Datos y notas encriptadas en la bóveda
app.post('/api/secrets', requireLockCode, (req, res) => {
  const config = loadConfig();
  const body = req.body || {};
  const id = body.id || crypto.randomUUID();

  const secret = {
    id,
    title: String(body.title || 'Dato').slice(0, 100),
    category: String(body.category || 'General').slice(0, 50),
    value: String(body.value || ''),
    notes: String(body.notes || ''),
    updatedAt: new Date().toISOString(),
  };

  const idx = config.secrets.findIndex((s) => s.id === id);
  if (idx >= 0) config.secrets[idx] = secret;
  else config.secrets.push(secret);

  const saved = saveConfig(config);
  res.json({ secret, config: saved });
});

app.delete('/api/secrets/:id', requireLockCode, (req, res) => {
  const config = loadConfig();
  config.secrets = config.secrets.filter((s) => s.id !== req.params.id);
  const saved = saveConfig(config);
  res.json({ config: saved });
});

// Conexión SSH
app.post('/api/connect', async (req, res) => {
  try {
    const { profileId, password, passphrase } = req.body || {};
    const config = loadConfig();
    const profile = config.profiles.find((p) => p.id === profileId);
    if (!profile) {
      return res.status(404).json({ error: 'Perfil no encontrado.' });
    }
    let pinnedFingerprint = null;
    const state = await sshManager.connect(profile, {
      password,
      passphrase,
      onHostFingerprint: (fp) => { pinnedFingerprint = fp; },
    });
    if (pinnedFingerprint && !profile.hostFingerprint) {
      profile.hostFingerprint = pinnedFingerprint;
      saveConfig(config);
    }
    res.json({ state });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/disconnect', async (req, res) => {
  await sshManager.disconnect();
  res.json({ state: sshManager.getState() });
});

// Telemetría Debian
app.get('/api/telemetry', async (req, res) => {
  try {
    const telemetry = await sshManager.getTelemetry();
    res.json({ telemetry });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Túneles
app.post('/api/tunnels', requireLockCode, (req, res) => {
  const config = loadConfig();
  const body = req.body || {};
  const id = body.id || crypto.randomUUID();
  const tunnel = {
    id,
    profileId: body.profileId || '',
    name: body.name || 'Túnel',
    type: ['local', 'remote', 'socks'].includes(body.type) ? body.type : 'local',
    localHost: body.localHost || '127.0.0.1',
    localPort: Number(body.localPort) || 8080,
    remoteHost: body.remoteHost || '127.0.0.1',
    remotePort: Number(body.remotePort) || 80,
  };

  const idx = config.tunnels.findIndex((t) => t.id === id);
  if (idx >= 0) config.tunnels[idx] = tunnel;
  else config.tunnels.push(tunnel);

  const saved = saveConfig(config);
  res.json({ tunnel, config: saved });
});

app.delete('/api/tunnels/:id', requireLockCode, (req, res) => {
  const { id } = req.params;
  sshManager.stopTunnel(id);
  const config = loadConfig();
  config.tunnels = config.tunnels.filter((t) => t.id !== id);
  const saved = saveConfig(config);
  res.json({ config: saved });
});

app.post('/api/tunnels/:id/start', async (req, res) => {
  try {
    const config = loadConfig();
    const tunnel = config.tunnels.find((t) => t.id === req.params.id);
    if (!tunnel) return res.status(404).json({ error: 'Túnel no encontrado.' });
    const state = await sshManager.startTunnel(tunnel);
    res.json({ state });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/tunnels/:id/stop', (req, res) => {
  sshManager.stopTunnel(req.params.id);
  res.json({ state: sshManager.getState() });
});

// SFTP
app.get('/api/sftp/list', async (req, res) => {
  try {
    const dir = String(req.query.path || '/');
    const result = await sshManager.listDir(dir);
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get('/api/sftp/download', async (req, res) => {
  try {
    const remotePath = String(req.query.path || '');
    if (!remotePath) return res.status(400).json({ error: 'Ruta requerida.' });
    const stream = await sshManager.openReadStream(remotePath);
    const filename = path.posix.basename(remotePath) || 'archivo';
    stream.once('error', (err) => {
      if (!res.headersSent) res.status(400).json({ error: err.message });
      else res.destroy();
    });
    res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(filename)}"`);
    stream.pipe(res);
  } catch (err) {
    if (!res.headersSent) res.status(400).json({ error: err.message });
  }
});

app.post('/api/sftp/upload', async (req, res) => {
  try {
    const { remotePath, base64 } = req.body || {};
    if (!remotePath || !base64) return res.status(400).json({ error: 'remotePath y base64 requeridos.' });
    const buf = Buffer.from(base64, 'base64');
    await sshManager.writeFileBuffer(remotePath, buf);
    res.json({ ok: true });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// Generador de scripts Debian y Windows
app.post('/api/scripts', (req, res) => {
  const { sshPort, installTailscale, installFail2Ban, headscaleUrl, username, host } = req.body || {};
  res.json({
    debianScript: generateDebianSetupScript({ sshPort, installTailscale, installFail2Ban, headscaleUrl }),
    windowsKeyCmd: generateWindowsKeyCommand({ username, host, port: sshPort }),
  });
});

const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });

const statusClients = new Set();
sshManager.on('state', (state) => {
  const msg = JSON.stringify({ type: 'state', state });
  for (const ws of statusClients) {
    if (ws.readyState === ws.OPEN) ws.send(msg);
  }
});

server.on('upgrade', (req, socket, head) => {
  if (!isAllowedOrigin(req.headers.origin)) {
    socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
    socket.destroy();
    return;
  }
  if (!isValidSession(req)) {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    socket.destroy();
    return;
  }
  const url = new URL(req.url, `http://${HOST}:${PORT}`);
  if (url.pathname === '/ws/status' || url.pathname === '/ws/terminal') {
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req, url);
    });
  } else {
    socket.destroy();
  }
});

wss.on('connection', async (ws, req, url) => {
  if (url.pathname === '/ws/status') {
    statusClients.add(ws);
    ws.send(JSON.stringify({ type: 'state', state: sshManager.getState() }));
    ws.on('close', () => statusClients.delete(ws));
    return;
  }

  if (url.pathname === '/ws/terminal') {
    let stream = null;
    try {
      const cols = Number(url.searchParams.get('cols')) || 100;
      const rows = Number(url.searchParams.get('rows')) || 30;
      stream = await sshManager.createShell(cols, rows);
    } catch (err) {
      ws.send(JSON.stringify({ type: 'error', message: err.message }));
      ws.close();
      return;
    }

    stream.on('data', (chunk) => {
      if (ws.readyState === ws.OPEN) {
        ws.send(JSON.stringify({ type: 'data', data: chunk.toString('utf8') }));
      }
    });

    stream.on('close', () => {
      if (ws.readyState === ws.OPEN) {
        ws.send(JSON.stringify({ type: 'exit' }));
        ws.close();
      }
    });

    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8'));
        if (msg.type === 'input' && typeof msg.data === 'string') {
          stream.write(msg.data);
        } else if (msg.type === 'resize') {
          stream.setWindow(Number(msg.rows) || 30, Number(msg.cols) || 100, 0, 0);
        }
      } catch {
        // ignore malformed frames
      }
    });

    ws.on('close', () => {
      try { stream.close(); } catch {}
    });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Portalx escuchando en http://${HOST}:${PORT}`);
});
