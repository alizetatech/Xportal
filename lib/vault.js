const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const VAULT_PATH = path.join(DATA_DIR, 'portalx.vault.enc');
const LEGACY_CONFIG_PATH = path.join(DATA_DIR, 'portalx-config.json');

const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

class EncryptedVault {
  constructor() {
    this.encKey = null;
    this.data = null;
    this.adminUsername = null;
  }

  ensureDataDir() {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
  }

  exists() {
    return fs.existsSync(VAULT_PATH);
  }

  isUnlocked() {
    return Boolean(this.encKey && this.data);
  }

  _readFileEnvelope() {
    const raw = fs.readFileSync(VAULT_PATH, 'utf8');
    return JSON.parse(raw);
  }

  getStatus() {
    if (!this.exists()) {
      return { initialized: false, unlocked: false, adminUsername: null };
    }
    try {
      const env = this._readFileEnvelope();
      return {
        initialized: true,
        unlocked: this.isUnlocked(),
        adminUsername: env.adminUsername || null,
        hasLockCode: Boolean(env.lockCodeHash && env.lockCodeSalt),
      };
    } catch {
      return { initialized: false, unlocked: false, adminUsername: null, hasLockCode: false };
    }
  }

  _encryptPayload(encKey, payload) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', encKey, iv);
    const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      iv: iv.toString('base64'),
      authTag: authTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  }

  _decryptPayload(encKey, encrypted) {
    const iv = Buffer.from(encrypted.iv, 'base64');
    const authTag = Buffer.from(encrypted.authTag, 'base64');
    const ciphertext = Buffer.from(encrypted.ciphertext, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-gcm', encKey, iv);
    decipher.setAuthTag(authTag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return JSON.parse(plaintext.toString('utf8'));
  }

  _writeEnvelope(envelope) {
    this.ensureDataDir();
    fs.writeFileSync(VAULT_PATH, JSON.stringify(envelope, null, 2), { encoding: 'utf8', mode: 0o600 });
  }

  setup(adminUsername, masterPassword, lockCode = '') {
    if (this.exists()) {
      throw new Error('La bóveda ya está inicializada.');
    }
    const user = String(adminUsername || '').trim();
    const pwd = String(masterPassword || '');
    const code = String(lockCode || '').trim();
    if (user.length < 2) throw new Error('El usuario administrador debe tener al menos 2 caracteres.');
    if (pwd.length < 8) throw new Error('La contraseña maestra debe tener al menos 8 caracteres.');
    if (code.length < 4) throw new Error('El código de seguridad/bloqueo debe tener al menos 4 caracteres.');

    // Migrar configuración previa en texto plano si existía
    let migrated = { profiles: [], tunnels: [] };
    if (fs.existsSync(LEGACY_CONFIG_PATH)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(LEGACY_CONFIG_PATH, 'utf8'));
        migrated.profiles = Array.isArray(parsed.profiles) ? parsed.profiles : [];
        migrated.tunnels = Array.isArray(parsed.tunnels) ? parsed.tunnels : [];
      } catch {
        // ignore
      }
    }

    const authSalt = crypto.randomBytes(32);
    const encSalt = crypto.randomBytes(32);
    const lockCodeSalt = crypto.randomBytes(32);
    const authHash = crypto.scryptSync(pwd, authSalt, 64, SCRYPT_PARAMS);
    const encKey = crypto.scryptSync(pwd, encSalt, 32, SCRYPT_PARAMS);
    const lockCodeHash = crypto.scryptSync(code, lockCodeSalt, 64, SCRYPT_PARAMS);

    const payload = {
      profiles: migrated.profiles,
      tunnels: migrated.tunnels,
      secrets: [],
    };

    const encrypted = this._encryptPayload(encKey, payload);
    this._writeEnvelope({
      version: 1,
      algorithm: 'aes-256-gcm',
      kdf: 'scrypt',
      adminUsername: user,
      authSalt: authSalt.toString('base64'),
      authHash: authHash.toString('base64'),
      encSalt: encSalt.toString('base64'),
      lockCodeSalt: lockCodeSalt.toString('base64'),
      lockCodeHash: lockCodeHash.toString('base64'),
      encrypted,
    });

    // Eliminar archivo antiguo sin cifrar tras migrarlo
    if (fs.existsSync(LEGACY_CONFIG_PATH)) {
      try { fs.unlinkSync(LEGACY_CONFIG_PATH); } catch {}
    }

    this.encKey = encKey;
    this.data = payload;
    this.adminUsername = user;
    return this.getStatus();
  }

  unlock(username, masterPassword) {
    if (!this.exists()) {
      throw new Error('No existe ninguna bóveda creada.');
    }
    const env = this._readFileEnvelope();
    const user = String(username || '').trim();
    const pwd = String(masterPassword || '');

    const expectedUser = Buffer.from(env.adminUsername || '', 'utf8');
    const providedUser = Buffer.from(user, 'utf8');
    const userMatches =
      expectedUser.length === providedUser.length &&
      crypto.timingSafeEqual(expectedUser, providedUser);

    const authSalt = Buffer.from(env.authSalt, 'base64');
    const expectedHash = Buffer.from(env.authHash, 'base64');
    const candidateHash = crypto.scryptSync(pwd, authSalt, 64, SCRYPT_PARAMS);
    const hashMatches = crypto.timingSafeEqual(expectedHash, candidateHash);

    if (!userMatches || !hashMatches) {
      throw new Error('Usuario o contraseña maestra incorrectos.');
    }

    const encSalt = Buffer.from(env.encSalt, 'base64');
    const encKey = crypto.scryptSync(pwd, encSalt, 32, SCRYPT_PARAMS);
    const payload = this._decryptPayload(encKey, env.encrypted);

    this.encKey = encKey;
    this.data = {
      profiles: Array.isArray(payload.profiles) ? payload.profiles : [],
      tunnels: Array.isArray(payload.tunnels) ? payload.tunnels : [],
      secrets: Array.isArray(payload.secrets) ? payload.secrets : [],
    };
    this.adminUsername = env.adminUsername;
    return this.getStatus();
  }

  hasLockCode() {
    if (!this.exists()) return false;
    try {
      const env = this._readFileEnvelope();
      return Boolean(env.lockCodeHash && env.lockCodeSalt);
    } catch {
      return false;
    }
  }

  setLockCode(newCode) {
    if (!this.isUnlocked()) throw new Error('La bóveda está bloqueada.');
    const code = String(newCode || '').trim();
    if (code.length < 4) throw new Error('El código de seguridad debe tener al menos 4 caracteres.');
    const env = this._readFileEnvelope();
    const lockCodeSalt = crypto.randomBytes(32);
    const lockCodeHash = crypto.scryptSync(code, lockCodeSalt, 64, SCRYPT_PARAMS);
    env.lockCodeSalt = lockCodeSalt.toString('base64');
    env.lockCodeHash = lockCodeHash.toString('base64');
    this._writeEnvelope(env);
    return this.getStatus();
  }

  verifyLockCode(code) {
    if (!this.exists()) return false;
    const env = this._readFileEnvelope();
    if (!env.lockCodeSalt || !env.lockCodeHash) return true;
    const provided = String(code || '').trim();
    if (!provided) return false;
    const salt = Buffer.from(env.lockCodeSalt, 'base64');
    const expected = Buffer.from(env.lockCodeHash, 'base64');
    const candidate = crypto.scryptSync(provided, salt, 64, SCRYPT_PARAMS);
    return crypto.timingSafeEqual(expected, candidate);
  }

  lock() {
    if (this.encKey) {
      this.encKey.fill(0);
    }
    this.encKey = null;
    this.data = null;
    this.adminUsername = null;
  }

  getData() {
    if (!this.isUnlocked()) {
      throw new Error('La bóveda está bloqueada.');
    }
    return structuredClone(this.data);
  }

  saveData(nextData) {
    if (!this.isUnlocked()) {
      throw new Error('La bóveda está bloqueada.');
    }
    const env = this._readFileEnvelope();
    const normalized = {
      profiles: Array.isArray(nextData.profiles) ? nextData.profiles : this.data.profiles,
      tunnels: Array.isArray(nextData.tunnels) ? nextData.tunnels : this.data.tunnels,
      secrets: Array.isArray(nextData.secrets) ? nextData.secrets : this.data.secrets,
    };
    env.encrypted = this._encryptPayload(this.encKey, normalized);
    this._writeEnvelope(env);
    this.data = normalized;
    return structuredClone(this.data);
  }
}

module.exports = new EncryptedVault();
