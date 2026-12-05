# MODx VPS Manager

A self-hosted Flask file manager with login, uploads, basic file operations and ZIP backups.

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open `http://YOUR_SERVER_IP:5000`.

## Configuration

Set environment variables before starting:

- `MODX_USERNAME` / `MODX_PASSWORD`: login credentials (defaults are both `MODxVPS`, as requested).
- `FILE_ROOT`: directory exposed in the manager and included in backups. Defaults to this project directory.
- `SECRET_KEY`: persistent random Flask session key.
- `HOST` / `PORT`: bind address and port.
- `MAX_UPLOAD_MB`: maximum upload size (default 512).
- `COOKIE_SECURE=1`: enable secure cookies when served over HTTPS.

Example:

```bash
export MODX_USERNAME='MODxVPS'
export MODX_PASSWORD='change-this-long-password'
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export FILE_ROOT='/srv'
export COOKIE_SECURE=1
python app.py
```

## Important security notes

- Do not expose this app directly to the public internet with the default password. Change it and put the app behind HTTPS (for example, Nginx + a TLS certificate).
- The manager is restricted to `FILE_ROOT`. It does not grant arbitrary access outside that directory.
- ZIP backup includes regular files under `FILE_ROOT`, skips symlinks and common dependency/cache folders, and does not follow symlinked directories.
- Avoid setting `FILE_ROOT=/` on a public server: this can expose credentials, SSH keys, system configuration and other sensitive data. Prefer a dedicated data/application directory or a carefully selected backup root.
- Run under a dedicated Linux user with only the filesystem permissions it needs. Do not run as root unless you understand the consequences.

This is a lightweight single-admin utility, not a hardened multi-user hosting control panel.
