# Portalx

Portal web local para conectar de forma segura tu PC **Windows** con servidores **Linux Debian** tanto en red local (**LAN**) como por Internet (**Headscale / Tailscale / IP remota**), protegido con una bóveda encriptada **AES-256-GCM**.

---

## Características principales

- **Bóveda Encriptada (`AES-256-GCM` + `scrypt`)**
  - Primer arranque inteligente: si no existe `data/portalx.vault.enc`, solicita registrar **Usuario Administrador**, **Contraseña Maestra** (mínimo 8 caracteres) y **PIN / Código de Bloqueo** (mínimo 4 caracteres).
  - En los siguientes inicios solo solicita **Usuario** y **Contraseña Maestra** para desbloquear la sesión (cookie `HttpOnly; SameSite=Strict`).
  - **Código de Seguridad / Bloqueo:** se exige automáticamente al pulsar **🔒 Bloquear** y al **guardar, modificar o eliminar** perfiles, túneles o datos en la bóveda.
  - Pestaña **Bóveda / Datos** para guardar credenciales, tokens, llaves de Headscale o notas cifradas.

- **Conexión SSH Inteligente (LAN + Internet)**
  - Cada perfil admite **IP Red Local (LAN)** y **Host Remoto / Headscale / VPN**.
  - En modo **Auto**, prueba primero la IP LAN (timeout rápido de 2.2 s) y cambia automáticamente al host remoto si estás fuera de tu red.
  - Detección automática de llaves SSH en `C:\Users\<Usuario>\.ssh\` y soporte para llaves privadas encriptadas con **passphrase** (solicitada en memoria solo por sesión).

- **Túneles de Red (Port Forwarding)**
  - **Local (`-L`):** expone en Windows (`127.0.0.1:puertoLocal`) servicios que corren en Debian (bases de datos, paneles web, Docker, etc.).
  - **Remoto (`-R`):** expone un puerto local de Windows hacia Debian.
  - **Proxy SOCKS5 (`-D`):** proxy dinámico local en Windows para enrutar tráfico a través de Debian.
  - Conteo en vivo de conexiones activas y tráfico (`↓` / `↑`).

- **Terminal Web Interactiva**
  - Consola `bash` (`xterm-256color`) integrada en el navegador mediante `@xterm/xterm` y `@xterm/addon-fit` sobre WebSocket (`/ws/terminal`).

- **Explorador de Archivos (SFTP)**
  - Navegación de directorios en Debian, subida y descarga directa de archivos sobre la misma conexión SSH.

- **Telemetría y Generador de Scripts Debian / Headscale**
  - Consulta hostname, sistema operativo, uptime, RAM, disco `/`, interfaces de red, IP de Tailscale y puertos TCP escuchando (`ss -tln`).
  - Genera scripts para preparar Debian (`openssh-server`, `ufw`, `fail2ban`, `tailscale` con soporte para `--login-server` de **Headscale**) y comandos PowerShell para copiar tu llave pública SSH desde Windows.

---

## Requisitos

- **Node.js** (v18+ recomendado) y `npm` en Windows.
- Servidor **Linux Debian** con acceso SSH (opcionalmente unido a **Tailscale** o a tu propio servidor **Headscale** para acceso por Internet sin abrir puertos en el router).

---

## Instalación y uso

1. Clona o descarga el repositorio e instala las dependencias:
   ```powershell
   npm install
   ```
2. Inicia el servidor local:
   ```powershell
   npm start
   ```
3. Abre en tu navegador:
   ```text
   http://127.0.0.1:3456
   ```
   *(Puedes cambiar el puerto con la variable de entorno `PORT`, por ejemplo `$env:PORT=4000; npm start`.)*

4. En el primer acceso:
   - Crea tu **Usuario Administrador**, **Contraseña Maestra** y **PIN de Seguridad**.
   - Crea un perfil en **Conexión y Estado → + Nuevo Perfil** con tu IP LAN, tu IP de Headscale/Tailscale, usuario SSH y llave privada.

---

## Estructura del proyecto

```text
Portalx/
├── server.js               # Servidor HTTP/WebSocket (127.0.0.1:3456) y API REST protegida
├── lib/
│   ├── vault.js            # Bóveda AES-256-GCM + scrypt y verificación de PIN/código
│   ├── config.js           # Persistencia cifrada de perfiles, túneles y datos
│   ├── ssh-manager.js      # Motor ssh2: rutas Auto/LAN/Remoto, túneles, SOCKS5, SFTP y PTY
│   └── debian-scripts.js   # Generador de scripts Debian (UFW, Fail2Ban, Tailscale/Headscale)
├── public/
│   ├── index.html          # Interfaz web y diálogos nativos
│   ├── styles.css          # Estilos con soporte nativo claro/oscuro
│   └── app.js              # Lógica del dashboard, terminal xterm.js, SFTP y bóveda
├── data/                   # Datos locales (ignorado en Git; aquí se guarda portalx.vault.enc)
├── package.json
├── .gitignore
└── LICENSE                 # Licencia MIT
```

---

## Seguridad

- El servidor escucha únicamente en `127.0.0.1` (solo accesible desde tu propio PC Windows).
- Todas las rutas `/api/*` (salvo `/api/auth/*`) y las conexiones WebSocket (`/ws/status`, `/ws/terminal`) requieren sesión autenticada y bóveda desbloqueada.
- Las contraseñas SSH y passphrases de llaves privadas **no se almacenan en disco**; se mantienen únicamente en memoria durante la conexión.
- La llave de cifrado de la bóveda se deriva en memoria con `scrypt` y se limpia al bloquear (`🔒 Bloquear`).

---

## Licencia

Distribuido bajo la licencia **MIT**. Consulta [LICENSE](LICENSE) para más detalles.
