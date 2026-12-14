const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const vault = require('./vault');

function detectDefaultSshKeys() {
  const sshDir = path.join(os.homedir(), '.ssh');
  const candidates = ['id_ed25519', 'id_ecdsa', 'id_rsa'];
  const found = [];
  for (const name of candidates) {
    const full = path.join(sshDir, name);
    if (fs.existsSync(full)) {
      found.push(full);
    }
  }
  return found;
}

function loadConfig() {
  const data = vault.getData();
  return {
    profiles: Array.isArray(data.profiles) ? data.profiles : [],
    tunnels: Array.isArray(data.tunnels) ? data.tunnels : [],
    secrets: Array.isArray(data.secrets) ? data.secrets : [],
  };
}

function saveConfig(config) {
  const current = vault.getData();
  const safeConfig = {
    profiles: (config.profiles || current.profiles || []).map((p) => ({
      id: p.id || crypto.randomUUID(),
      name: String(p.name || 'Servidor Debian').slice(0, 80),
      lanHost: String(p.lanHost || '').trim(),
      remoteHost: String(p.remoteHost || '').trim(),
      port: Number(p.port) || 22,
      username: String(p.username || 'root').trim(),
      authType: p.authType === 'password' ? 'password' : 'key',
      privateKeyPath: String(p.privateKeyPath || '').trim(),
      hasPassphrase: Boolean(p.hasPassphrase),
      hostFingerprint: String(p.hostFingerprint || '').trim(),
      preferredRoute: ['auto', 'lan', 'remote'].includes(p.preferredRoute) ? p.preferredRoute : 'auto',
    })),
    tunnels: (config.tunnels || current.tunnels || []).map((t) => ({
      id: t.id || crypto.randomUUID(),
      profileId: String(t.profileId || ''),
      name: String(t.name || 'Túnel').slice(0, 80),
      type: ['local', 'remote', 'socks'].includes(t.type) ? t.type : 'local',
      localHost: String(t.localHost || '127.0.0.1').trim(),
      localPort: Number(t.localPort) || 8080,
      remoteHost: String(t.remoteHost || '127.0.0.1').trim(),
      remotePort: Number(t.remotePort) || 80,
    })),
    secrets: (config.secrets || current.secrets || []).map((s) => ({
      id: s.id || crypto.randomUUID(),
      title: String(s.title || 'Dato').slice(0, 100),
      category: String(s.category || 'General').slice(0, 50),
      value: String(s.value || ''),
      notes: String(s.notes || ''),
      updatedAt: s.updatedAt || new Date().toISOString(),
    })),
  };
  return vault.saveData(safeConfig);
}

module.exports = {
  loadConfig,
  saveConfig,
  detectDefaultSshKeys,
};
