# MODx VPS Manager — Vite + Node

Premium self-hosted VPS file manager. The frontend is built with Vite; filesystem access and ZIP backups are handled by the Node.js server.

## Requirements
- Node.js 18+
- npm

## Install and run
```bash
npm install
npm run build
npm start
``
Open `http://YOUR_SERVER_IP:5000`.

## Important: deployment
This application must run as a **Node.js process on the VPS whose files you want to manage**. A Vite build or static Vercel deployment only serves the browser UI; it does not run `server.js` and cannot access your VPS filesystem. If you serve the UI from another domain, configure that domain's reverse proxy so `/api/*`, `/auth/*`, and `/backup` are forwarded to the Node server on the VPS. The simplest setup is to build and run this project directly on the VPS with `npm run build && npm start`, then point your domain/reverse proxy to port `5000`.

## Development
Run the API server in one terminal: `npm run server`
Run Vite in another: `npm run dev`
Open the Vite URL printed in the terminal (normally port 5173).

## Login defaults
- Username: `MODxVPS`
- Password: `MODxVPS`

## Environment
- `MODX_USERNAME`, `MODX_PASSWORD`: login credentials.
- `FILE_ROOT`: directory exposed and backed up (defaults to project working directory).
- `SESSION_SECRET`: persistent secret for session token hashing.
- `PORT`, `HOST`: server bind settings (defaults 5000 and 0.0.0.0).
- `MAX_UPLOAD_MB`: upload limit per file (default 512).
- `COOKIE_SECURE=1`: Secure cookie when served over HTTPS.
- `TRUST_PROXY`: Express trust proxy setting behind a reverse proxy.

Example:
```bash
export MODX_USERNAME='MODxVPS'
export MODX_PASSWORD='use-a-long-unique-password'
export SESSION_SECRET="$(openssl rand -hex 48)"
export FILE_ROOT='/srv/my-data'
export COOKIE_SECURE=1
npm start
``

## Features
- Login-protected file browser
- Create folders and files
- Multiple file uploads
- Download, rename, delete
- Small text-file preview and editing
- ZIP backup streamed from the selected workspace
- Responsive Vercel-inspired dark interface

## Security
Do not expose the default password publicly. Change it, use HTTPS, and run Node under a dedicated low-privilege system account. Set `FILE_ROOT` to a deliberate data directory; do not point it at `/` or your entire home directory on a public VPS. Backups include the selected workspace, excluding common dependency/cache folders and symlinks. This is a lightweight single-admin tool, not a hardened hosting control panel.
