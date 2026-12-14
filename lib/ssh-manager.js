const fs = require('fs');
const net = require('net');
const EventEmitter = require('events');
const { Client } = require('ssh2');

function tcpProbe(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    if (!host) return resolve(false);
    const socket = new net.Socket();
    let settled = false;
    const finish = (ok) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, host);
  });
}

class SshManager extends EventEmitter {
  constructor() {
    super();
    this.client = null;
    this.status = 'disconnected'; // disconnected | connecting | connected | error
    this.activeProfile = null;
    this.activeRoute = null; // 'lan' | 'remote'
    this.connectedHost = null;
    this.lastError = null;
    this.tunnels = new Map(); // tunnelId -> { config, server, status, activeConns, totalConns, bytesIn, bytesOut, error, cleanup }
    this.remoteForwardHandlers = new Map(); // remotePort -> tunnelId
  }

  getState() {
    return {
      status: this.status,
      activeProfileId: this.activeProfile?.id || null,
      activeProfileName: this.activeProfile?.name || null,
      activeRoute: this.activeRoute,
      connectedHost: this.connectedHost,
      lastError: this.lastError,
      tunnels: Array.from(this.tunnels.values()).map((t) => ({
        id: t.config.id,
        name: t.config.name,
        type: t.config.type,
        localHost: t.config.localHost,
        localPort: t.config.localPort,
        remoteHost: t.config.remoteHost,
        remotePort: t.config.remotePort,
        status: t.status,
        activeConns: t.activeConns,
        totalConns: t.totalConns,
        bytesIn: t.bytesIn,
        bytesOut: t.bytesOut,
        error: t.error,
      })),
    };
  }

  async resolveTargetHost(profile) {
    const port = Number(profile.port) || 22;
    const mode = profile.preferredRoute || 'auto';

    if (mode === 'lan') {
      if (!profile.lanHost) throw new Error('No hay IP LAN configurada en este perfil.');
      return { host: profile.lanHost, route: 'lan' };
    }
    if (mode === 'remote') {
      if (!profile.remoteHost) throw new Error('No hay host remoto/VPN configurado en este perfil.');
      return { host: profile.remoteHost, route: 'remote' };
    }

    // Modo auto: probar LAN primero (rápido) y si no responde usar remoto/Tailscale
    if (profile.lanHost) {
      const lanReachable = await tcpProbe(profile.lanHost, port, 2200);
      if (lanReachable) {
        return { host: profile.lanHost, route: 'lan' };
      }
    }
    if (profile.remoteHost) {
      return { host: profile.remoteHost, route: 'remote' };
    }
    if (profile.lanHost) {
      return { host: profile.lanHost, route: 'lan' };
    }
    throw new Error('El perfil no tiene ninguna dirección IP o host configurado.');
  }

  async connect(profile, credentials = {}) {
    await this.disconnect();

    this.status = 'connecting';
    this.activeProfile = profile;
    this.lastError = null;
    this.emit('state', this.getState());

    let resolved;
    try {
      resolved = await this.resolveTargetHost(profile);
    } catch (err) {
      this.status = 'error';
      this.lastError = err.message;
      this.emit('state', this.getState());
      throw err;
    }

    const { host, route } = resolved;
    const port = Number(profile.port) || 22;

    const sshConfig = {
      host,
      port,
      username: profile.username,
      readyTimeout: 12000,
      keepaliveInterval: 15000,
      keepaliveCountMax: 3,
      hostHash: 'sha256',
      hostVerifier: (hashedKey) => {
        if (profile.hostFingerprint) {
          return hashedKey === profile.hostFingerprint;
        }
        if (typeof credentials.onHostFingerprint === 'function') {
          credentials.onHostFingerprint(hashedKey);
        }
        return true;
      },
    };

    if (profile.authType === 'key') {
      const keyPath = profile.privateKeyPath;
      if (!keyPath || !fs.existsSync(keyPath)) {
        const msg = `No se encontró la llave privada SSH en: ${keyPath || '(vacío)'}`;
        this.status = 'error';
        this.lastError = msg;
        this.emit('state', this.getState());
        throw new Error(msg);
      }
      sshConfig.privateKey = fs.readFileSync(keyPath);
      if (credentials.passphrase) {
        sshConfig.passphrase = credentials.passphrase;
      }
    } else {
      if (!credentials.password) {
        const msg = 'Se requiere contraseña para este perfil.';
        this.status = 'error';
        this.lastError = msg;
        this.emit('state', this.getState());
        throw new Error(msg);
      }
      sshConfig.password = credentials.password;
    }

    return new Promise((resolve, reject) => {
      const client = new Client();
      let settled = false;

      client.on('ready', () => {
        settled = true;
        this.client = client;
        this.status = 'connected';
        this.activeRoute = route;
        this.connectedHost = host;
        this.lastError = null;
        this.emit('state', this.getState());
        resolve(this.getState());
      });

      client.on('tcp connection', (info, accept, rejectTcp) => {
        const tunnelId = this.remoteForwardHandlers.get(info.destPort);
        const tunnel = tunnelId ? this.tunnels.get(tunnelId) : null;
        if (!tunnel) {
          return rejectTcp();
        }
        const upstream = accept();
        const localSocket = net.connect(tunnel.config.localPort, tunnel.config.localHost || '127.0.0.1');
        tunnel.activeConns += 1;
        tunnel.totalConns += 1;
        this.emit('state', this.getState());

        upstream.on('data', (chunk) => { tunnel.bytesIn += chunk.length; });
        localSocket.on('data', (chunk) => { tunnel.bytesOut += chunk.length; });

        upstream.pipe(localSocket);
        localSocket.pipe(upstream);

        let closed = false;
        const onClose = () => {
          if (closed) return;
          closed = true;
          tunnel.activeConns = Math.max(0, tunnel.activeConns - 1);
          upstream.destroy();
          localSocket.destroy();
          this.emit('state', this.getState());
        };

        upstream.on('close', onClose);
        localSocket.on('close', onClose);
        upstream.on('error', onClose);
        localSocket.on('error', onClose);
      });

      client.on('error', (err) => {
        this.lastError = err.message;
        if (!settled) {
          settled = true;
          this.status = 'error';
          this.emit('state', this.getState());
          reject(err);
        } else {
          this.emit('state', this.getState());
        }
      });

      client.on('close', () => {
        if (this.client === client) {
          this.stopAllTunnels();
          this.client = null;
          if (this.status === 'connected') {
            this.status = 'disconnected';
          }
          this.activeRoute = null;
          this.connectedHost = null;
          this.emit('state', this.getState());
        }
      });

      client.connect(sshConfig);
    });
  }

  async disconnect() {
    this.stopAllTunnels();
    if (this.client) {
      try {
        this.client.end();
      } catch {
        // ignore
      }
      this.client = null;
    }
    this.status = 'disconnected';
    this.activeProfile = null;
    this.activeRoute = null;
    this.connectedHost = null;
    this.lastError = null;
    this.emit('state', this.getState());
  }

  stopAllTunnels() {
    for (const id of Array.from(this.tunnels.keys())) {
      this.stopTunnel(id);
    }
    this.remoteForwardHandlers.clear();
  }

  stopTunnel(tunnelId) {
    const entry = this.tunnels.get(tunnelId);
    if (!entry) return;
    try {
      entry.cleanup();
    } catch {
      // ignore
    }
    this.tunnels.delete(tunnelId);
    this.emit('state', this.getState());
  }

  async startTunnel(tunnelConfig) {
    if (!this.client || this.status !== 'connected') {
      throw new Error('Debes estar conectado por SSH antes de iniciar un túnel.');
    }
    if (this.tunnels.has(tunnelConfig.id)) {
      return this.getState();
    }

    if (tunnelConfig.type === 'local') {
      return this._startLocalTunnel(tunnelConfig);
    }
    if (tunnelConfig.type === 'remote') {
      return this._startRemoteTunnel(tunnelConfig);
    }
    if (tunnelConfig.type === 'socks') {
      return this._startSocksTunnel(tunnelConfig);
    }
    throw new Error(`Tipo de túnel no soportado: ${tunnelConfig.type}`);
  }

  _startLocalTunnel(cfg) {
    return new Promise((resolve, reject) => {
      const entry = {
        config: cfg,
        status: 'starting',
        activeConns: 0,
        totalConns: 0,
        bytesIn: 0,
        bytesOut: 0,
        error: null,
        cleanup: () => {},
      };

      const server = net.createServer((socket) => {
        if (!this.client || this.status !== 'connected') {
          socket.destroy();
          return;
        }
        entry.activeConns += 1;
        entry.totalConns += 1;
        this.emit('state', this.getState());

        const srcIp = socket.remoteAddress || '127.0.0.1';
        const srcPort = socket.remotePort || 0;

        this.client.forwardOut(
          srcIp,
          srcPort,
          cfg.remoteHost || '127.0.0.1',
          Number(cfg.remotePort),
          (err, stream) => {
            if (err) {
              entry.activeConns = Math.max(0, entry.activeConns - 1);
              entry.error = err.message;
              socket.destroy();
              this.emit('state', this.getState());
              return;
            }

            socket.on('data', (chunk) => { entry.bytesOut += chunk.length; });
            stream.on('data', (chunk) => { entry.bytesIn += chunk.length; });

            socket.pipe(stream);
            stream.pipe(socket);

            let closed = false;
            const onClose = () => {
              if (closed) return;
              closed = true;
              entry.activeConns = Math.max(0, entry.activeConns - 1);
              socket.destroy();
              stream.destroy();
              this.emit('state', this.getState());
            };
            socket.on('close', onClose);
            stream.on('close', onClose);
            socket.on('error', onClose);
            stream.on('error', onClose);
          }
        );
      });

      entry.cleanup = () => {
        server.close();
      };

      server.once('error', (err) => {
        this.tunnels.delete(cfg.id);
        this.emit('state', this.getState());
        reject(err);
      });

      server.listen(Number(cfg.localPort), cfg.localHost || '127.0.0.1', () => {
        entry.status = 'active';
        this.tunnels.set(cfg.id, entry);
        this.emit('state', this.getState());
        resolve(this.getState());
      });
    });
  }

  _startRemoteTunnel(cfg) {
    return new Promise((resolve, reject) => {
      const bindAddr = cfg.remoteHost || '127.0.0.1';
      const bindPort = Number(cfg.remotePort);

      this.client.forwardIn(bindAddr, bindPort, (err) => {
        if (err) return reject(err);

        const entry = {
          config: cfg,
          status: 'active',
          activeConns: 0,
          totalConns: 0,
          bytesIn: 0,
          bytesOut: 0,
          error: null,
          cleanup: () => {
            this.remoteForwardHandlers.delete(bindPort);
            if (this.client && this.status === 'connected') {
              this.client.unforwardIn(bindAddr, bindPort, () => {});
            }
          },
        };

        this.remoteForwardHandlers.set(bindPort, cfg.id);
        this.tunnels.set(cfg.id, entry);
        this.emit('state', this.getState());
        resolve(this.getState());
      });
    });
  }

  _startSocksTunnel(cfg) {
    return new Promise((resolve, reject) => {
      const entry = {
        config: cfg,
        status: 'starting',
        activeConns: 0,
        totalConns: 0,
        bytesIn: 0,
        bytesOut: 0,
        error: null,
        cleanup: () => {},
      };

      const server = net.createServer((socket) => {
        if (!this.client || this.status !== 'connected') {
          socket.destroy();
          return;
        }

        let stage = 'greeting';
        socket.once('error', () => {});

        const onData = (buf) => {
          if (stage === 'greeting') {
            if (buf.length < 2 || buf[0] !== 0x05) {
              socket.destroy();
              return;
            }
            stage = 'request';
            // Seleccionar método 0x00 (sin autenticación)
            socket.write(Buffer.from([0x05, 0x00]));
            return;
          }

          if (stage === 'request') {
            socket.removeListener('data', onData);
            if (buf.length < 7 || buf[0] !== 0x05 || buf[1] !== 0x01) {
              socket.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
              return;
            }

            const atyp = buf[3];
            let destHost = '';
            let destPort = 0;

            if (atyp === 0x01 && buf.length >= 10) {
              destHost = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
              destPort = buf.readUInt16BE(8);
            } else if (atyp === 0x03) {
              const len = buf[4];
              if (buf.length < 5 + len + 2) {
                socket.destroy();
                return;
              }
              destHost = buf.slice(5, 5 + len).toString('utf8');
              destPort = buf.readUInt16BE(5 + len);
            } else if (atyp === 0x04 && buf.length >= 22) {
              const parts = [];
              for (let i = 0; i < 16; i += 2) {
                parts.push(buf.readUInt16BE(4 + i).toString(16));
              }
              destHost = parts.join(':');
              destPort = buf.readUInt16BE(20);
            } else {
              socket.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
              return;
            }

            entry.activeConns += 1;
            entry.totalConns += 1;
            this.emit('state', this.getState());

            this.client.forwardOut(
              socket.remoteAddress || '127.0.0.1',
              socket.remotePort || 0,
              destHost,
              destPort,
              (err, stream) => {
                if (err) {
                  entry.activeConns = Math.max(0, entry.activeConns - 1);
                  socket.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                  this.emit('state', this.getState());
                  return;
                }

                socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                socket.on('data', (chunk) => { entry.bytesOut += chunk.length; });
                stream.on('data', (chunk) => { entry.bytesIn += chunk.length; });

                socket.pipe(stream);
                stream.pipe(socket);

                let closed = false;
                const onClose = () => {
                  if (closed) return;
                  closed = true;
                  entry.activeConns = Math.max(0, entry.activeConns - 1);
                  socket.destroy();
                  stream.destroy();
                  this.emit('state', this.getState());
                };
                socket.on('close', onClose);
                stream.on('close', onClose);
                socket.on('error', onClose);
                stream.on('error', onClose);
              }
            );
          }
        };

        socket.on('data', onData);
      });

      entry.cleanup = () => server.close();
      server.once('error', (err) => {
        this.tunnels.delete(cfg.id);
        this.emit('state', this.getState());
        reject(err);
      });

      server.listen(Number(cfg.localPort), cfg.localHost || '127.0.0.1', () => {
        entry.status = 'active';
        this.tunnels.set(cfg.id, entry);
        this.emit('state', this.getState());
        resolve(this.getState());
      });
    });
  }

  exec(command) {
    return new Promise((resolve, reject) => {
      if (!this.client || this.status !== 'connected') {
        return reject(new Error('No hay conexión SSH activa.'));
      }
      this.client.exec(command, (err, stream) => {
        if (err) return reject(err);
        let stdout = '';
        let stderr = '';
        stream.on('data', (data) => { stdout += data.toString('utf8'); });
        stream.stderr.on('data', (data) => { stderr += data.toString('utf8'); });
        stream.on('close', (code) => resolve({ code, stdout, stderr }));
      });
    });
  }

  async getTelemetry() {
    const cmd = [
      'echo "HOST=$(hostname)"',
      'echo "OS=$(grep -m1 PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d \'"\')"',
      'echo "UPTIME=$(uptime -p 2>/dev/null || uptime)"',
      'echo "MEM=$(free -m | awk \'/Mem:/ {printf "%s/%s MB (%.0f%%)", $3, $2, $3*100/$2}\')"',
      'echo "DISK=$(df -h / | awk \'NR==2 {printf "%s/%s (%s)", $3, $2, $5}\')"',
      'echo "---IFACES---"',
      'ip -br addr 2>/dev/null || hostname -I',
      'echo "---PORTS---"',
      'ss -tln 2>/dev/null | awk \'NR>1 {print $4}\' | head -n 20',
      'echo "---TAILSCALE---"',
      'tailscale ip -4 2>/dev/null || echo "not-installed"',
    ].join('; ');

    const { stdout } = await this.exec(cmd);
    const lines = stdout.split(/\r?\n/);
    const info = {
      hostname: '',
      os: '',
      uptime: '',
      memory: '',
      disk: '',
      interfaces: [],
      listeningPorts: [],
      tailscaleIp: null,
    };

    let section = 'kv';
    for (const line of lines) {
      if (line === '---IFACES---') { section = 'ifaces'; continue; }
      if (line === '---PORTS---') { section = 'ports'; continue; }
      if (line === '---TAILSCALE---') { section = 'tailscale'; continue; }
      if (!line.trim()) continue;

      if (section === 'kv') {
        const idx = line.indexOf('=');
        if (idx > 0) {
          const k = line.slice(0, idx);
          const v = line.slice(idx + 1).trim();
          if (k === 'HOST') info.hostname = v;
          if (k === 'OS') info.os = v;
          if (k === 'UPTIME') info.uptime = v;
          if (k === 'MEM') info.memory = v;
          if (k === 'DISK') info.disk = v;
        }
      } else if (section === 'ifaces') {
        info.interfaces.push(line.trim());
      } else if (section === 'ports') {
        info.listeningPorts.push(line.trim());
      } else if (section === 'tailscale') {
        if (line.trim() !== 'not-installed') {
          info.tailscaleIp = line.trim();
        }
      }
    }
    return info;
  }

  createShell(cols = 100, rows = 30) {
    return new Promise((resolve, reject) => {
      if (!this.client || this.status !== 'connected') {
        return reject(new Error('No hay conexión SSH activa.'));
      }
      this.client.shell({ term: 'xterm-256color', cols, rows }, (err, stream) => {
        if (err) return reject(err);
        resolve(stream);
      });
    });
  }

  getSftp() {
    return new Promise((resolve, reject) => {
      if (!this.client || this.status !== 'connected') {
        return reject(new Error('No hay conexión SSH activa.'));
      }
      this.client.sftp((err, sftp) => {
        if (err) return reject(err);
        resolve(sftp);
      });
    });
  }

  async listDir(remotePath = '/') {
    const sftp = await this.getSftp();
    return new Promise((resolve, reject) => {
      const target = remotePath || '/';
      sftp.readdir(target, (err, list) => {
        sftp.end();
        if (err) return reject(err);
        const items = list
          .map((item) => ({
            filename: item.filename,
            isDir: (item.attrs.mode & 0o40000) === 0o40000,
            size: item.attrs.size,
            mtime: item.attrs.mtime * 1000,
          }))
          .sort((a, b) => (a.isDir === b.isDir ? a.filename.localeCompare(b.filename) : a.isDir ? -1 : 1));
        resolve({ path: target, items });
      });
    });
  }

  async openReadStream(remotePath) {
    const sftp = await this.getSftp();
    const stream = sftp.createReadStream(remotePath);
    const cleanup = () => { try { sftp.end(); } catch {} };
    stream.once('close', cleanup);
    stream.once('error', cleanup);
    return stream;
  }

  async writeFileBuffer(remotePath, buffer) {
    const sftp = await this.getSftp();
    return new Promise((resolve, reject) => {
      const stream = sftp.createWriteStream(remotePath);
      stream.on('error', (err) => { sftp.end(); reject(err); });
      stream.on('close', () => { sftp.end(); resolve(); });
      stream.end(buffer);
    });
  }
}

module.exports = new SshManager();
