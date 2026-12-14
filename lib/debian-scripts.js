function generateDebianSetupScript({ sshPort = 22, installTailscale = true, installFail2Ban = true, headscaleUrl = '' } = {}) {
  const safePort = Math.max(1, Math.min(65535, Number(sshPort) || 22));
  const cleanHeadscale = String(headscaleUrl || '').trim().replace(/[^a-zA-Z0-9.:/_-]/g, '');
  const tailscaleUpCmd = cleanHeadscale
    ? `sudo tailscale up --login-server=${cleanHeadscale}`
    : 'sudo tailscale up';

  const lines = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    'echo "=== Portalx: Configuración segura de Debian ==="',
    'sudo apt-get update -y',
    'sudo apt-get install -y openssh-server ufw curl',
    '',
    '# Habilitar y arrancar OpenSSH',
    'sudo systemctl enable --now ssh',
    '',
    '# Configurar firewall UFW',
    `sudo ufw allow ${safePort}/tcp comment 'Portalx SSH'`,
  ];

  if (installTailscale) {
    lines.push(
      '',
      cleanHeadscale
        ? `# Instalar cliente Tailscale para conectar a tu Headscale (${cleanHeadscale})`
        : '# Instalar Tailscale (VPN mesh para LAN + Internet sin abrir puertos en el router)',
      'if ! command -v tailscale >/dev/null 2>&1; then',
      '  curl -fsSL https://tailscale.com/install.sh | sh',
      'fi',
      'sudo ufw allow in on tailscale0',
      `echo ">>> Ejecuta: ${tailscaleUpCmd}   para vincular este Debian."`
    );
  }

  if (installFail2Ban) {
    lines.push(
      '',
      '# Instalar Fail2Ban contra ataques de fuerza bruta',
      'sudo apt-get install -y fail2ban',
      'sudo systemctl enable --now fail2ban'
    );
  }

  lines.push(
    '',
    'sudo ufw --force enable',
    'sudo ufw status verbose',
    'echo "=== Listo! IP local(es): $(hostname -I) ==="'
  );

  return lines.join('\n');
}

function generateWindowsKeyCommand({ username = 'usuario', host = 'IP_DEBIAN', port = 22 } = {}) {
  const safeUser = String(username || 'usuario').replace(/[^a-zA-Z0-9._-]/g, '');
  const safeHost = String(host || 'IP_DEBIAN').replace(/[^a-zA-Z0-9._:-]/g, '');
  const safePort = Math.max(1, Math.min(65535, Number(port) || 22));

  return [
    '# 1. Si aún no tienes llave SSH en Windows, créala:',
    'if (!(Test-Path "$env:USERPROFILE\\.ssh\\id_ed25519")) { ssh-keygen -t ed25519 -N \'""\' -f "$env:USERPROFILE\\.ssh\\id_ed25519" }',
    '',
    '# 2. Copia tu llave pública al servidor Debian:',
    `Get-Content "$env:USERPROFILE\\.ssh\\id_ed25519.pub" | ssh -p ${safePort} ${safeUser}@${safeHost} "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"`,
  ].join('\n');
}

module.exports = {
  generateDebianSetupScript,
  generateWindowsKeyCommand,
};
