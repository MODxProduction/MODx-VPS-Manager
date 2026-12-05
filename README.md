# MODx Manager — Frontend-only edition

A Vite-powered browser file workspace. It does not require Python, Node.js runtime hosting, an API server, or a VPS backend. The site can be deployed as static files.

## Deploy
- Framework: Vite
- Install command: npm install
- Build command: npm run build
- Output directory: dist
- No Start Command is required.

## Features
- Local workspace password / lock screen (default: MODxVPS)
- Import individual files or entire folders
- Create files and folders
- Browse folders, search, sort, list/grid view
- Rename, copy, delete, download files
- Text file editor
- Image preview
- Recent files view
- ZIP backup of the entire browser workspace
- Restore a ZIP backup
- Responsive dark interface

## Important limitations
This is a **browser-only file manager**, not a real VPS filesystem manager. Browser security prevents a static website from silently browsing or modifying server files. Files are stored in IndexedDB on the visitor's device and remain associated with that browser/site origin. Clearing browser site data can remove them. Export ZIP backups regularly.

The local password screen is a convenience lock only. It is not server-side authentication and must not be used to protect sensitive files on a public shared device. Do not upload secrets or private credentials to this browser workspace.

For real VPS directory access, multi-user accounts, server-side authentication, scheduled backups, or remote server control, a backend or a hosting provider API is required.

## Development
- npm install
- npm run dev
- npm run build
