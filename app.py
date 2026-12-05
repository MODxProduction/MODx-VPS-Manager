import os, tempfile, zipfile, secrets, shutil, mimetypes
from pathlib import Path
from functools import wraps
from flask import Flask, request, session, redirect, url_for, render_template, jsonify, send_file, abort
from werkzeug.utils import secure_filename

APP_DIR = Path(__file__).resolve().parent
ROOT_DIR = Path(os.environ.get("FILE_ROOT", str(APP_DIR))).expanduser().resolve()
USERNAME = os.environ.get("MODX_USERNAME", "MODxVPS")
PASSWORD = os.environ.get("MODX_PASSWORD", "MODxVPS")
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_MB", "512")) * 1024 * 1024,
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1")

def inside_root(raw):
    candidate = (ROOT_DIR / raw).resolve()
    try: candidate.relative_to(ROOT_DIR)
    except ValueError: abort(403, "Path outside allowed root")
    # Never follow symlinks for file operations.
    cur = ROOT_DIR
    for part in Path(raw).parts:
        if part in ("", ".", ".."): continue
        cur = cur / part
        if cur.is_symlink(): abort(403, "Symlinks are not accessible")
    return candidate

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("authenticated"):
            if request.path.startswith("/api/"): return jsonify(error="Authentication required"), 401
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    return response

@app.get("/login")
def login():
    if session.get("authenticated"): return redirect(url_for("home"))
    return render_template("login.html", error=None)

@app.post("/login")
def login_post():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    if secrets.compare_digest(username, USERNAME) and secrets.compare_digest(password, PASSWORD):
        session.clear(); session["authenticated"] = True; session["csrf"] = secrets.token_urlsafe(32)
        return redirect(url_for("home"))
    return render_template("login.html", error="Invalid username or password"), 401

@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.get("/")
@login_required
def home():
    return render_template("index.html", csrf=session["csrf"], root=str(ROOT_DIR))

def check_csrf():
    if not secrets.compare_digest(request.headers.get("X-CSRF-Token", ""), session.get("csrf", "")):
        abort(403, "Invalid CSRF token")

@app.get("/api/list")
@login_required
def api_list():
    rel = request.args.get("path", "")
    folder = inside_root(rel)
    if not folder.exists() or not folder.is_dir(): abort(404)
    items=[]
    try: entries=sorted(folder.iterdir(), key=lambda p:(not p.is_dir(), p.name.lower()))
    except PermissionError: abort(403, "Permission denied")
    for p in entries:
        try:
            if p.is_symlink(): continue
            st=p.stat()
            items.append({"name":p.name,"path":p.relative_to(ROOT_DIR).as_posix(),"type":"folder" if p.is_dir() else "file",
                          "size":st.st_size,"modified":int(st.st_mtime),"extension":p.suffix.lower()})
        except (OSError, PermissionError): continue
    return jsonify(path=folder.relative_to(ROOT_DIR).as_posix(), parent=folder.parent.relative_to(ROOT_DIR).as_posix() if folder != ROOT_DIR else None, items=items)

@app.post("/api/mkdir")
@login_required
def api_mkdir():
    check_csrf(); data=request.get_json(force=True); name=secure_filename(data.get("name",""))
    if not name: abort(400,"Invalid folder name")
    target=inside_root(str(Path(data.get("path","")) / name)); target.mkdir(exist_ok=False)
    return jsonify(ok=True)

@app.post("/api/create")
@login_required
def api_create():
    check_csrf(); data=request.get_json(force=True); name=secure_filename(data.get("name",""))
    if not name: abort(400,"Invalid file name")
    target=inside_root(str(Path(data.get("path","")) / name))
    target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("x",encoding="utf-8") as f: f.write(data.get("content",""))
    return jsonify(ok=True)

@app.post("/api/upload")
@login_required
def api_upload():
    check_csrf()
    dest=inside_root(request.form.get("path",""))
    if not dest.is_dir(): abort(404)
    files=request.files.getlist("files")
    if not files: abort(400,"Choose at least one file")
    saved=[]
    for f in files:
        name=secure_filename(f.filename or "")
        if not name: continue
        target=inside_root(str(Path(request.form.get("path","")) / name))
        if target.exists(): abort(409, f"{name} already exists")
        f.save(target); saved.append(name)
    return jsonify(ok=True,saved=saved)

@app.get("/api/download")
@login_required
def api_download():
    p=inside_root(request.args.get("path",""))
    if not p.is_file(): abort(404)
    return send_file(p,as_attachment=True,download_name=p.name)

@app.get("/api/preview")
@login_required
def api_preview():
    p=inside_root(request.args.get("path",""))
    if not p.is_file(): abort(404)
    if p.stat().st_size > 1024*1024: abort(413,"Preview limited to 1 MB")
    try: content=p.read_text(encoding="utf-8")
    except UnicodeDecodeError: abort(415,"Binary files cannot be edited")
    return jsonify(name=p.name,content=content)

@app.post("/api/save")
@login_required
def api_save():
    check_csrf(); data=request.get_json(force=True); p=inside_root(data.get("path",""))
    if not p.is_file(): abort(404)
    if p.stat().st_size > 1024*1024: abort(413)
    p.write_text(data.get("content",""),encoding="utf-8")
    return jsonify(ok=True)

@app.post("/api/rename")
@login_required
def api_rename():
    check_csrf(); data=request.get_json(force=True); old=inside_root(data.get("path",""))
    name=secure_filename(data.get("name",""))
    if not name or not old.exists(): abort(400,"Invalid source or name")
    new=inside_root(str(old.parent.relative_to(ROOT_DIR) / name))
    if new.exists(): abort(409,"A file with that name already exists")
    old.rename(new); return jsonify(ok=True)

@app.post("/api/delete")
@login_required
def api_delete():
    check_csrf(); p=inside_root(request.get_json(force=True).get("path",""))
    if p == ROOT_DIR: abort(403)
    if not p.exists(): abort(404)
    if p.is_dir(): shutil.rmtree(p)
    else: p.unlink()
    return jsonify(ok=True)

@app.get("/backup")
@login_required
def backup():
    # Backup only the configured FILE_ROOT; skip virtual/system trees and avoid following symlinks.
    memory=tempfile.SpooledTemporaryFile(max_size=64*1024*1024, mode="w+b"); count=0
    skip={".git","__pycache__","node_modules",".venv","venv"}
    with zipfile.ZipFile(memory,"w",zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        for base, dirs, files in os.walk(ROOT_DIR, followlinks=False):
            basep=Path(base)
            dirs[:]=[d for d in dirs if d not in skip and not (basep/d).is_symlink()]
            for filename in files:
                p=basep/filename
                try:
                    if p.is_symlink() or not p.is_file(): continue
                    rel=p.relative_to(ROOT_DIR)
                    z.write(p,rel.as_posix()); count+=1
                except (OSError, PermissionError, ValueError): continue
    memory.seek(0)
    return send_file(memory,as_attachment=True,download_name="MODx-VPS-Backup.zip",mimetype="application/zip")

@app.errorhandler(413)
def too_large(_): return jsonify(error="Upload or preview is too large"),413
@app.errorhandler(403)
def forbidden(e): return jsonify(error=getattr(e,"description","Forbidden")),403
@app.errorhandler(404)
def missing(_): return jsonify(error="Not found"),404

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST","0.0.0.0"),port=int(os.environ.get("PORT","5000")),debug=False)
