"""Academic secure file-sharing demonstrator. Run with `flask --app app run`."""
from __future__ import annotations
from dotenv import load_dotenv

load_dotenv()
import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from flask import (Flask, abort, flash, g, make_response, redirect, render_template,
                   request, send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix

ROOT = Path(__file__).resolve().parent
app = Flask(__name__)
trusted_hosts = {
    host.strip()
    for host in os.environ.get("TRUSTED_HOSTS", "localhost,127.0.0.1").split(",")
    if host.strip()
}
render_hostname = os.environ.get("RENDER_EXTERNAL_HOSTNAME")
if render_hostname:
    trusted_hosts.add(render_hostname)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY", ""),
    MAX_CONTENT_LENGTH=int(os.environ.get("MAX_CONTENT_LENGTH_MB", "25")) * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    TRUSTED_HOSTS=sorted(trusted_hosts),
)
if os.environ.get("ENABLE_PROXY_FIX", "0") == "1":
    # Enable only when exactly one trusted reverse proxy (Caddy) fronts Waitress.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
DB_PATH = Path(os.environ.get("DATABASE_PATH", str(ROOT / "instance" / "secure_share.sqlite3")))
STORE = Path(os.environ.get("STORAGE_PATH", str(ROOT / "instance" / "encrypted_files")))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def master_key() -> bytes:
    raw = os.environ.get("FILE_MASTER_KEY_B64", "")
    if not raw:
        raise RuntimeError("FILE_MASTER_KEY_B64 is not set. Copy .env.example and configure keys.")
    try:
        key = base64.urlsafe_b64decode(raw.encode())
    except Exception as exc:
        raise RuntimeError("FILE_MASTER_KEY_B64 must be valid URL-safe base64.") from exc
    if len(key) != 32:
        raise RuntimeError("FILE_MASTER_KEY_B64 must decode to exactly 32 bytes.")
    return key


def connect() -> sqlite3.Connection:
    if "db" not in g:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    db = connect()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS files (
      id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
      original_name TEXT NOT NULL, mime_type TEXT NOT NULL, size_bytes INTEGER NOT NULL,
      blob_path TEXT NOT NULL, wrapped_key BLOB NOT NULL, wrap_nonce BLOB NOT NULL,
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS shares (
      id TEXT PRIMARY KEY, file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
      owner_id INTEGER NOT NULL REFERENCES users(id), recipient_email TEXT NOT NULL,
      token_hash BLOB NOT NULL UNIQUE, expires_at TEXT NOT NULL,
      max_downloads INTEGER NOT NULL CHECK(max_downloads BETWEEN 1 AND 20),
      download_count INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit (
      id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor_email TEXT,
      event TEXT NOT NULL, file_id TEXT, detail TEXT NOT NULL DEFAULT '');
    CREATE INDEX IF NOT EXISTS shares_file_idx ON shares(file_id);
    CREATE INDEX IF NOT EXISTS audit_at_idx ON audit(at DESC);
    """)


def audit(event: str, detail: str = "", file_id: str | None = None,
          actor: str | None = None) -> None:
    connect().execute("INSERT INTO audit(at,actor_email,event,file_id,detail) VALUES(?,?,?,?,?)",
                      (iso(utcnow()), actor or current_email(), event, file_id, detail[:240]))


def current_email() -> str | None:
    user = getattr(g, "user", None)
    return user["email"] if user is not None else None


@app.before_request
def load_user_and_csrf():
    init_db()
    g.user = None
    if session.get("uid"):
        g.user = connect().execute("SELECT id,email FROM users WHERE id=?", (session["uid"],)).fetchone()
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    if request.method in {"POST", "PUT", "DELETE"}:
        supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(str(session.get("csrf", "")), str(supplied)):
            abort(400, "Invalid request token. Refresh and try again.")


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not g.user:
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapped


@app.context_processor
def inject_globals():
    return {"csrf_token": session.get("csrf", ""), "current_user": g.user}


@app.get("/")
def home():
    return redirect(url_for("dashboard" if g.user else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(email) > 254 or "@" not in email or len(password) < 12:
            flash("Enter a valid email and a password with at least 12 characters.", "error")
        else:
            try:
                connect().execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",
                                  (email, generate_password_hash(password, method="scrypt"), iso(utcnow())))
                audit("REGISTER", actor=email)
                flash("Account created. Sign in to continue.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("An account with that email already exists.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        row = connect().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if row and check_password_hash(row["password_hash"], request.form.get("password", "")):
            session.clear()
            session["uid"] = row["id"]
            session["csrf"] = secrets.token_urlsafe(32)
            g.user = row
            audit("LOGIN_SUCCESS", actor=email)
            return redirect(url_for("dashboard"))
        audit("LOGIN_FAILURE", actor=email[:254])
        flash("Email or password was not accepted.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    audit("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


@app.get("/dashboard")
@login_required
def dashboard():
    db = connect()
    files = db.execute("""SELECT f.*, (SELECT COUNT(*) FROM shares s WHERE s.file_id=f.id AND s.revoked=0) share_count
                          FROM files f WHERE owner_id=? ORDER BY created_at DESC""", (g.user["id"],)).fetchall()
    shares = db.execute("""SELECT s.*, f.original_name FROM shares s JOIN files f ON f.id=s.file_id
                            WHERE s.owner_id=? ORDER BY s.created_at DESC""", (g.user["id"],)).fetchall()
    events = db.execute("SELECT * FROM audit WHERE actor_email=? ORDER BY at DESC LIMIT 12",
                        (g.user["email"],)).fetchall()
    return render_template("dashboard.html", files=files, shares=shares, events=events)


def stored_file_path(file):
    """Resolve only the expected blob directly under configured file storage."""
    candidate = Path(file["blob_path"])
    if candidate.name != f"{file['id']}.blob":
        return None
    resolved = candidate.resolve()
    if resolved.parent != STORE.resolve():
        return None
    return resolved


def verify_ciphertext(file, blob: bytes) -> str:
    """Return a display status after real AES-GCM verification; never expose keys."""
    if len(blob) < 28:  # 12-byte nonce plus 16-byte GCM tag, minimum
        return "TAMPERED"
    try:
        key = AESGCM(master_key()).decrypt(
            file["wrap_nonce"], file["wrapped_key"], b"secure-share:file-key:v1"
        )
    except (InvalidTag, RuntimeError):
        return "KEY_UNAVAILABLE"
    try:
        AESGCM(key).decrypt(blob[:12], blob[12:], None)
    except InvalidTag:
        return "TAMPERED"
    return "VALID"


@app.get("/security")
@login_required
def security_demo():
    db = connect()
    owned_files = db.execute(
        "SELECT * FROM files WHERE owner_id=? ORDER BY created_at DESC",
        (g.user["id"],),
    ).fetchall()
    inspections = []
    for file in owned_files:
        path = stored_file_path(file)
        item = {
            "id": file["id"],
            "original_name": file["original_name"],
            "storage_name": path.name if path else "unavailable",
            "size_bytes": None,
            "sha256": None,
            "preview": None,
            "status": "MISSING",
            "last_tamper": None,
        }
        if path:
            try:
                blob = path.read_bytes()
                item["size_bytes"] = len(blob)
                item["sha256"] = hashlib.sha256(blob).hexdigest()
                item["preview"] = " ".join(f"{byte:02X}" for byte in blob[:24])
                item["status"] = verify_ciphertext(file, blob)
            except OSError:
                item["status"] = "MISSING"
        last_tamper = db.execute(
            "SELECT detail FROM audit WHERE file_id=? AND event='TAMPER_TEST' ORDER BY id DESC LIMIT 1",
            (file["id"],),
        ).fetchone()
        if last_tamper:
            item["last_tamper"] = last_tamper["detail"]
        inspections.append(item)
    return render_template("security.html", files=inspections)


@app.post("/security/tamper/<file_id>")
@login_required
def tamper_demo(file_id):
    db = connect()
    file = db.execute(
        "SELECT * FROM files WHERE id=? AND owner_id=?",
        (file_id, g.user["id"]),
    ).fetchone()
    if not file:
        abort(404)
    path = stored_file_path(file)
    if not path or not path.is_file():
        flash("The stored encrypted file is unavailable.", "error")
        return redirect(url_for("security_demo"))
    try:
        original_blob = path.read_bytes()
    except OSError:
        flash("The stored encrypted file could not be read.", "error")
        return redirect(url_for("security_demo"))
    if verify_ciphertext(file, original_blob) != "VALID":
        flash("Tamper simulation requires a valid stored file. Inspect its status before continuing.", "error")
        return redirect(url_for("security_demo"))

    # Modify only an in-memory copy so this repeatable demonstration never damages storage.
    modified_blob = bytearray(original_blob)
    modified_blob[12] ^= 0x01
    before_hash = hashlib.sha256(original_blob).hexdigest()
    after_hash = hashlib.sha256(modified_blob).hexdigest()
    key = AESGCM(master_key()).decrypt(
        file["wrap_nonce"], file["wrapped_key"], b"secure-share:file-key:v1"
    )
    try:
        AESGCM(key).decrypt(bytes(modified_blob[:12]), bytes(modified_blob[12:]), None)
    except InvalidTag:
        audit(
            "TAMPER_TEST",
            f"simulation=in-memory;before_sha256={before_hash};after_sha256={after_hash};result=InvalidTag;stored_blob=unchanged",
            file_id,
        )
        audit(
            "INTEGRITY_FAILURE",
            "AES-GCM authentication failed in tamper simulation; stored blob unchanged",
            file_id,
        )
        flash("Tampering detected: AES-GCM rejected the modified copy. The stored file was not changed.", "success")
    else:
        flash("Unexpected result: modified copy passed authentication.", "error")
    return redirect(url_for("security_demo"))

@app.post("/upload")
@login_required
def upload():
    incoming = request.files.get("file")
    if not incoming or not incoming.filename:
        flash("Choose a file to upload.", "error")
        return redirect(url_for("dashboard"))
    name = secure_filename(incoming.filename) or "download.bin"
    plain = incoming.read(app.config["MAX_CONTENT_LENGTH"] + 1)
    if not plain or len(plain) > app.config["MAX_CONTENT_LENGTH"]:
        flash("The file is empty or exceeds the configured upload limit.", "error")
        return redirect(url_for("dashboard"))
    try:
        key = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        encrypted = AESGCM(key).encrypt(nonce, plain, None)
        wrap_nonce = secrets.token_bytes(12)
        wrapped = AESGCM(master_key()).encrypt(wrap_nonce, key, b"secure-share:file-key:v1")
    except RuntimeError as exc:
        flash(str(exc), "error")
        return redirect(url_for("dashboard"))
    file_id = uuid.uuid4().hex
    STORE.mkdir(parents=True, exist_ok=True)
    path = STORE / f"{file_id}.blob"
    path.write_bytes(nonce + encrypted)
    try:
        connect().execute("""INSERT INTO files(id,owner_id,original_name,mime_type,size_bytes,blob_path,wrapped_key,wrap_nonce,created_at)
                            VALUES(?,?,?,?,?,?,?,?,?)""",
                          (file_id, g.user["id"], name, incoming.mimetype or "application/octet-stream",
                           len(plain), str(path), wrapped, wrap_nonce, iso(utcnow())))
    except Exception:
        path.unlink(missing_ok=True)
        raise
    audit("FILE_UPLOAD", f"{name} ({len(plain)} bytes)", file_id)
    flash("File encrypted and stored.", "success")
    return redirect(url_for("dashboard"))


@app.post("/share/<file_id>")
@login_required
def create_share(file_id):
    db = connect()
    file = db.execute("SELECT * FROM files WHERE id=? AND owner_id=?", (file_id, g.user["id"])).fetchone()
    if not file:
        abort(404)
    recipient = request.form.get("recipient_email", "").strip().lower()
    try:
        expiry_minutes = int(request.form.get("expiry_minutes", "60"))
        max_downloads = int(request.form.get("max_downloads", "1"))
    except ValueError:
        abort(400, "Expiry and download count must be numbers.")
    exists = db.execute("SELECT id FROM users WHERE email=?", (recipient,)).fetchone()
    if not exists:
        flash("The recipient must create an account before sharing.", "error")
        return redirect(url_for("dashboard"))
    if recipient == g.user["email"] or not 1 <= expiry_minutes <= 10080 or not 1 <= max_downloads <= 20:
        flash("Choose another recipient, expiry 1–10,080 minutes, and 1–20 downloads.", "error")
        return redirect(url_for("dashboard"))
    raw = secrets.token_urlsafe(32)
    share_id = uuid.uuid4().hex
    expires = iso(utcnow() + timedelta(minutes=expiry_minutes))
    db.execute("INSERT INTO shares(id,file_id,owner_id,recipient_email,token_hash,expires_at,max_downloads,created_at) VALUES(?,?,?,?,?,?,?,?)",
               (share_id, file_id, g.user["id"], recipient,
                hashlib.sha256(raw.encode()).digest(), expires, max_downloads, iso(utcnow())))
    audit("SHARE_CREATED", f"recipient={recipient}; expiry={expires}; limit={max_downloads}", file_id)
    path = url_for("download", token=raw)
    public_base = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
    link = f"{public_base}{path}" if public_base else url_for("download", token=raw, _external=True)
    return render_template("share_created.html", link=link, recipient=recipient, expires=expires)


@app.post("/share/<share_id>/revoke")
@login_required
def revoke_share(share_id):
    cur = connect().execute("UPDATE shares SET revoked=1 WHERE id=? AND owner_id=?",
                            (share_id, g.user["id"]))
    if cur.rowcount:
        audit("SHARE_REVOKED", "owner revoked access")
        flash("Share revoked.", "success")
    return redirect(url_for("dashboard"))


@app.route("/download/<token>", methods=["GET", "POST"])
@login_required
def download(token):
    if len(token) > 128:
        abort(404)
    token_hash = hashlib.sha256(token.encode()).digest()
    db = connect()
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute("""SELECT s.*,f.original_name,f.mime_type,f.size_bytes,f.blob_path,f.wrapped_key,f.wrap_nonce,f.id AS fid
                            FROM shares s JOIN files f ON f.id=s.file_id WHERE s.token_hash=?""", (token_hash,)).fetchone()
        if not row:
            audit("SHARE_TOKEN_INVALID", "unknown token")
            db.execute("COMMIT")
            abort(404)
        if row["recipient_email"] != g.user["email"]:
            audit("SHARE_ACCESS_DENIED", "recipient mismatch", row["fid"])
            db.execute("COMMIT")
            abort(403)
        if row["revoked"] or datetime.fromisoformat(row["expires_at"]) <= utcnow():
            audit("SHARE_EXPIRED_OR_REVOKED", "access refused", row["fid"])
            db.execute("COMMIT")
            abort(410)
        if row["download_count"] >= row["max_downloads"]:
            audit("SHARE_REPLAY_BLOCKED", "download limit reached", row["fid"])
            db.execute("COMMIT")
            abort(410)
        if request.method == "GET":
            db.execute("COMMIT")
            return render_template("confirm_download.html", file=row)
        try:
            encrypted = Path(row["blob_path"]).read_bytes()
            key = AESGCM(master_key()).decrypt(row["wrap_nonce"], row["wrapped_key"], b"secure-share:file-key:v1")
            plaintext = AESGCM(key).decrypt(encrypted[:12], encrypted[12:], None)
        except InvalidTag:
            audit("INTEGRITY_FAILURE", "AES-GCM authentication failed", row["fid"])
            db.execute("COMMIT")
            abort(422, "File integrity verification failed.")
        # Commit token consumption before returning any plaintext bytes.
        db.execute("UPDATE shares SET download_count=download_count+1 WHERE id=?", (row["id"],))
        audit("FILE_DOWNLOAD", f"count={row['download_count'] + 1}/{row['max_downloads']}", row["fid"])
        db.execute("COMMIT")
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    name = secure_filename(row["original_name"]) or "download.bin"
    response = make_response(plaintext)
    response.headers["Content-Type"] = row["mime_type"]
    response.headers["Content-Disposition"] = f'attachment; filename="{name}"'
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/audit")
@login_required
def audit_page():
    rows = connect().execute("""SELECT * FROM audit WHERE actor_email=? OR file_id IN
        (SELECT id FROM files WHERE owner_id=?) ORDER BY at DESC LIMIT 100""",
        (g.user["email"], g.user["id"])).fetchall()
    return render_template("audit.html", events=rows)


@app.errorhandler(413)
def too_large(_error):
    flash("The upload exceeds the configured size limit.", "error")
    return redirect(url_for("dashboard"))


@app.after_request
def security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


if __name__ == "__main__":
    if not app.config["SECRET_KEY"]:
        raise SystemExit("Set FLASK_SECRET_KEY before starting; see .env.example")
    app.run(
    host="0.0.0.0",
    port=5000,
    debug=False,
    ssl_context=("certs/server.crt", "certs/server.key")
)
