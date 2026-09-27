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
import json
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidTag, InvalidSignature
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
      created_at TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
      signing_public_key BLOB, signing_private_wrapped BLOB, signing_nonce BLOB);
    CREATE TABLE IF NOT EXISTS files (
      id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
      original_name TEXT NOT NULL, mime_type TEXT NOT NULL, size_bytes INTEGER NOT NULL,
      blob_path TEXT NOT NULL, wrapped_key BLOB NOT NULL, wrap_nonce BLOB NOT NULL,
      created_at TEXT NOT NULL, signature BLOB, signed_digest BLOB,
      signature_version INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS shares (
      id TEXT PRIMARY KEY, file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
      owner_id INTEGER NOT NULL REFERENCES users(id), recipient_email TEXT NOT NULL,
      token_hash BLOB NOT NULL UNIQUE, expires_at TEXT NOT NULL,
      max_downloads INTEGER NOT NULL CHECK(max_downloads BETWEEN 1 AND 20),
      download_count INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS audit (
      id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor_email TEXT,
      event TEXT NOT NULL, file_id TEXT, detail TEXT NOT NULL DEFAULT '',
      previous_hash TEXT, event_hash TEXT);
    CREATE INDEX IF NOT EXISTS shares_file_idx ON shares(file_id);
    CREATE INDEX IF NOT EXISTS audit_at_idx ON audit(at DESC);
    """)
    # Upgrade databases created by earlier versions. Legacy audit rows are
    # chained once in order; a later mismatch is reported rather than repaired.
    legacy_audit = "event_hash" not in {r["name"] for r in db.execute("PRAGMA table_info(audit)")}
    for table, columns in {
        "users": {"role": "TEXT NOT NULL DEFAULT 'user'", "signing_public_key": "BLOB",
                  "signing_private_wrapped": "BLOB", "signing_nonce": "BLOB"},
        "files": {"signature": "BLOB", "signed_digest": "BLOB", "signature_version": "INTEGER NOT NULL DEFAULT 0"},
        "audit": {"previous_hash": "TEXT", "event_hash": "TEXT"},
    }.items():
        present = {r["name"] for r in db.execute(f"PRAGMA table_info({table})")}
        for name, decl in columns.items():
            if name not in present:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    if legacy_audit:
        prev = "0" * 64
        for row in db.execute("SELECT * FROM audit ORDER BY id").fetchall():
            event_hash = _audit_hash(row["id"], row["at"], row["actor_email"], row["event"], row["file_id"], row["detail"], prev)
            db.execute("UPDATE audit SET previous_hash=?,event_hash=? WHERE id=?", (prev, event_hash, row["id"]))
            prev = event_hash


def audit(event: str, detail: str = "", file_id: str | None = None,
          actor: str | None = None) -> None:
    db = connect()
    own_transaction = not db.in_transaction
    if own_transaction:
        db.execute("BEGIN IMMEDIATE")
    try:
        prev_row = db.execute("SELECT event_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = prev_row["event_hash"] if prev_row and prev_row["event_hash"] else "0" * 64
        at, who, detail = iso(utcnow()), actor or current_email(), detail[:240]
        next_id = db.execute("SELECT COALESCE(MAX(id),0)+1 FROM audit").fetchone()[0]
        digest = _audit_hash(next_id, at, who, event, file_id, detail, prev)
        db.execute("INSERT INTO audit(id,at,actor_email,event,file_id,detail,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?,?)",
                   (next_id, at, who, event, file_id, detail, prev, digest))
        if own_transaction:
            db.execute("COMMIT")
    except Exception:
        if own_transaction and db.in_transaction:
            db.execute("ROLLBACK")
        raise


def _audit_hash(row_id, at, actor, event, file_id, detail, previous_hash):
    canonical = json.dumps({"id": row_id, "at": at, "actor_email": actor, "event": event,
        "file_id": file_id, "detail": detail, "previous_hash": previous_hash},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(canonical).hexdigest()


def verify_audit_chain(rows=None):
    rows = rows if rows is not None else connect().execute("SELECT * FROM audit ORDER BY id").fetchall()
    prev = "0" * 64
    for checked, row in enumerate(rows, start=1):
        expected = _audit_hash(row["id"], row["at"], row["actor_email"], row["event"], row["file_id"], row["detail"], prev)
        if row["previous_hash"] != prev or not hmac.compare_digest(row["event_hash"] or "", expected):
            return {"valid": False, "checked": checked, "broken_event_id": row["id"], "head": prev}
        prev = expected
    return {"valid": True, "checked": len(rows), "broken_event_id": None, "head": prev}


def current_email() -> str | None:
    user = getattr(g, "user", None)
    return user["email"] if user is not None else None


@app.before_request
def load_user_and_csrf():
    init_db()
    g.user = None
    if session.get("uid"):
        g.user = connect().execute("SELECT id,email,role FROM users WHERE id=?", (session["uid"],)).fetchone()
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


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            audit("UNAUTHORIZED_ACCESS", f"path={request.path}")
            abort(403)
        return fn(*args, **kwargs)
    return wrapped


def signature_payload(file_id: str, digest: bytes) -> bytes:
    return b"CipherShare:file-signature:v1" + bytes([0]) + file_id.encode("ascii") + bytes([0]) + digest


def signing_keypair(user_id: int):
    """Return account keypair, storing only a master-key-wrapped private key."""
    db = connect()
    row = db.execute("SELECT signing_public_key,signing_private_wrapped,signing_nonce FROM users WHERE id=?", (user_id,)).fetchone()
    if row and row["signing_public_key"]:
        raw = AESGCM(master_key()).decrypt(row["signing_nonce"], row["signing_private_wrapped"],
                                           b"secure-share:signing-key:v1:" + str(user_id).encode())
        return Ed25519PrivateKey.from_private_bytes(raw), bytes(row["signing_public_key"])
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute("SELECT signing_public_key,signing_private_wrapped,signing_nonce FROM users WHERE id=?", (user_id,)).fetchone()
        if row and row["signing_public_key"]:
            raw = AESGCM(master_key()).decrypt(row["signing_nonce"], row["signing_private_wrapped"],
                                               b"secure-share:signing-key:v1:" + str(user_id).encode())
            db.execute("COMMIT")
            return Ed25519PrivateKey.from_private_bytes(raw), bytes(row["signing_public_key"])
        private = Ed25519PrivateKey.generate()
        raw = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        nonce = secrets.token_bytes(12)
        wrapped = AESGCM(master_key()).encrypt(nonce, raw, b"secure-share:signing-key:v1:" + str(user_id).encode())
        db.execute("UPDATE users SET signing_public_key=?,signing_private_wrapped=?,signing_nonce=? WHERE id=?", (public, wrapped, nonce, user_id))
        db.execute("COMMIT")
        return private, public
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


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
            "tamper_before_preview": None,
            "tamper_after_preview": None,
            "tamper_before_byte": None,
            "tamper_after_byte": None,
            "status": "MISSING",
            "signature_status": "LEGACY / NO SIGNATURE" if file["signature_version"] == 0 else "UNAVAILABLE",
            "signing_key_id": None,
            "last_tamper": None,
        }
        blob = None
        if path:
            try:
                blob = path.read_bytes()
                item["size_bytes"] = len(blob)
                item["sha256"] = hashlib.sha256(blob).hexdigest()
                item["preview"] = " ".join(f"{byte:02X}" for byte in blob[:24])
                item["status"] = verify_ciphertext(file, blob)
                if item["status"] == "VALID" and file["signature"] and file["signed_digest"]:
                    try:
                        key = AESGCM(master_key()).decrypt(file["wrap_nonce"], file["wrapped_key"], b"secure-share:file-key:v1")
                        plain = AESGCM(key).decrypt(blob[:12], blob[12:], None)
                        digest = hashlib.sha256(plain).digest()
                        userkey = db.execute("SELECT signing_public_key FROM users WHERE id=?", (file["owner_id"],)).fetchone()[0]
                        Ed25519PublicKey.from_public_bytes(bytes(userkey)).verify(bytes(file["signature"]), signature_payload(file["id"], digest))
                        item["signature_status"] = "VERIFIED" if hmac.compare_digest(digest, bytes(file["signed_digest"])) else "FAILED"
                        item["signing_key_id"] = hashlib.sha256(bytes(userkey)).hexdigest()[:16]
                    except (InvalidTag, InvalidSignature, ValueError, TypeError):
                        item["signature_status"] = "FAILED"
            except OSError:
                item["status"] = "MISSING"
        last_tamper = db.execute(
            "SELECT detail FROM audit WHERE file_id=? AND event='TAMPER_TEST' ORDER BY id DESC LIMIT 1",
            (file["id"],),
        ).fetchone()
        if last_tamper:
            item["last_tamper"] = last_tamper["detail"]
            if blob is not None and item["status"] == "VALID" and len(blob) >= 28:
                modified = bytearray(blob)
                modified[12] ^= 0x01
                item["tamper_before_preview"] = " ".join(f"{byte:02X}" for byte in blob[:24])
                item["tamper_after_preview"] = " ".join(f"{byte:02X}" for byte in modified[:24])
                item["tamper_before_byte"] = f"{blob[12]:02X}"
                item["tamper_after_byte"] = f"{modified[12]:02X}"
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
        file_id = uuid.uuid4().hex
        signing_private, signing_public = signing_keypair(g.user["id"])
        signed_digest = hashlib.sha256(plain).digest()
        signature = signing_private.sign(signature_payload(file_id, signed_digest))
        key = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        encrypted = AESGCM(key).encrypt(nonce, plain, None)
        wrap_nonce = secrets.token_bytes(12)
        wrapped = AESGCM(master_key()).encrypt(wrap_nonce, key, b"secure-share:file-key:v1")
    except RuntimeError as exc:
        flash(str(exc), "error")
        return redirect(url_for("dashboard"))
    STORE.mkdir(parents=True, exist_ok=True)
    path = STORE / f"{file_id}.blob"
    path.write_bytes(nonce + encrypted)
    try:
        connect().execute("""INSERT INTO files(id,owner_id,original_name,mime_type,size_bytes,blob_path,wrapped_key,wrap_nonce,created_at,signature,signed_digest,signature_version)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,1)""",
                          (file_id, g.user["id"], name, incoming.mimetype or "application/octet-stream",
                           len(plain), str(path), wrapped, wrap_nonce, iso(utcnow()), signature, signed_digest))
    except Exception:
        path.unlink(missing_ok=True)
        raise
    audit("FILE_UPLOAD", f"{name} ({len(plain)} bytes)", file_id)
    audit("SIGNATURE_CREATED", "Ed25519 signature created for plaintext SHA-256", file_id)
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
        row = db.execute("""SELECT s.*,f.original_name,f.mime_type,f.size_bytes,f.blob_path,f.wrapped_key,f.wrap_nonce,
                            f.signature,f.signed_digest,f.signature_version,f.id AS fid,u.signing_public_key,
                            u.email AS owner_email
                            FROM shares s JOIN files f ON f.id=s.file_id JOIN users u ON u.id=f.owner_id
                            WHERE s.token_hash=?""", (token_hash,)).fetchone()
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
            audit("REPLAY_ATTEMPT", "reused share token after download quota was exhausted", row["fid"])
            audit("SHARE_REPLAY_BLOCKED", "download limit reached; no additional download granted", row["fid"])
            db.execute("COMMIT")
            abort(410)
        if request.method == "GET":
            try:
                preview_blob = Path(row["blob_path"]).read_bytes()
                preview_key = AESGCM(master_key()).decrypt(row["wrap_nonce"], row["wrapped_key"], b"secure-share:file-key:v1")
                preview_plain = AESGCM(preview_key).decrypt(preview_blob[:12], preview_blob[12:], None)
                if row["signature_version"] == 1:
                    preview_digest = hashlib.sha256(preview_plain).digest()
                    if (not row["signature"] or not row["signed_digest"] or not row["signing_public_key"]
                        or not hmac.compare_digest(preview_digest, bytes(row["signed_digest"]))):
                        raise InvalidSignature
                    Ed25519PublicKey.from_public_bytes(bytes(row["signing_public_key"])).verify(
                        bytes(row["signature"]), signature_payload(row["fid"], preview_digest))
                    signature_status = "VALID"
                else:
                    signature_status = "LEGACY_UNSIGNED"
            except InvalidTag:
                audit("INTEGRITY_FAILURE", "AES-GCM verification failed during download preflight", row["fid"])
                db.execute("COMMIT")
                abort(422, "File integrity verification failed.")
            except (InvalidSignature, ValueError, OSError):
                audit("SIGNATURE_FAILURE", "download preflight verification failed", row["fid"])
                db.execute("COMMIT")
                abort(422, "File integrity or authenticity verification failed.")
            db.execute("COMMIT")
            key_id = hashlib.sha256(bytes(row["signing_public_key"])).hexdigest()[:16] if row["signing_public_key"] else None
            return render_template("confirm_download.html", file=row, signature_status=signature_status, signing_key_id=key_id)
        try:
            encrypted = Path(row["blob_path"]).read_bytes()
            key = AESGCM(master_key()).decrypt(row["wrap_nonce"], row["wrapped_key"], b"secure-share:file-key:v1")
            plaintext = AESGCM(key).decrypt(encrypted[:12], encrypted[12:], None)
        except InvalidTag:
            audit("INTEGRITY_FAILURE", "AES-GCM authentication failed", row["fid"])
            db.execute("COMMIT")
            abort(422, "File integrity verification failed.")
        if row["signature_version"] == 1:
            try:
                if not row["signature"] or not row["signed_digest"] or not row["signing_public_key"]:
                    raise InvalidSignature
                actual_digest = hashlib.sha256(plaintext).digest()
                if not hmac.compare_digest(actual_digest, bytes(row["signed_digest"])):
                    raise InvalidSignature
                Ed25519PublicKey.from_public_bytes(bytes(row["signing_public_key"])).verify(
                    bytes(row["signature"]), signature_payload(row["fid"], actual_digest))
            except (InvalidSignature, ValueError):
                audit("SIGNATURE_FAILURE", "file signature or signed digest did not verify", row["fid"])
                db.execute("COMMIT")
                abort(422, "File authenticity verification failed.")
            audit("SIGNATURE_VERIFIED", "Ed25519 signature verified before download", row["fid"])
        else:
            audit("LEGACY_UNSIGNED_DOWNLOAD", "AES-GCM verified; upload predates signature feature", row["fid"])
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
    chain = verify_audit_chain()
    return render_template("audit.html", events=rows, chain=chain)


@app.get("/access-control")
@login_required
def access_control():
    admins = connect().execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
    return render_template("access_control.html", admin_count=admins,
                           bootstrap_enabled=bool(os.environ.get("ADMIN_SETUP_TOKEN")),
                           is_admin=g.user["role"] == "admin")


@app.post("/access-control/claim-admin")
@login_required
def claim_admin():
    configured = os.environ.get("ADMIN_SETUP_TOKEN", "")
    supplied = request.form.get("setup_token", "")
    db = connect()
    db.execute("BEGIN IMMEDIATE")
    try:
        existing = db.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
        if not configured or existing or not hmac.compare_digest(configured, supplied):
            db.execute("COMMIT")
            audit("ADMIN_CLAIM_DENIED", "bootstrap token invalid, disabled, or already claimed")
            flash("Admin bootstrap was rejected. Check the one-time setup token and whether an admin already exists.", "error")
            return redirect(url_for("access_control"))
        db.execute("UPDATE users SET role='admin' WHERE id=?", (g.user["id"],))
        db.execute("COMMIT")
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise
    g.user = db.execute("SELECT id,email,role FROM users WHERE id=?", (g.user["id"],)).fetchone()
    audit("ADMIN_ROLE_GRANTED", "single-use bootstrap claim")
    flash("Admin role granted. Remove ADMIN_SETUP_TOKEN from deployment settings now.", "success")
    return redirect(url_for("access_control"))


@app.get("/admin/audit")
@admin_required
def admin_audit():
    rows = connect().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 500").fetchall()
    return render_template("audit.html", events=rows, chain=verify_audit_chain(), admin_view=True)


@app.post("/audit/simulate-tamper")
@login_required
def simulate_audit_tamper():
    db = connect()
    rows = db.execute("SELECT * FROM audit ORDER BY id").fetchall()
    simulated = [dict(row) for row in rows]
    if simulated:
        simulated[0]["detail"] = (simulated[0]["detail"] or "") + " [simulated edit]"
        result = verify_audit_chain(simulated)
        outcome = "tamper_detected" if not result["valid"] else "unexpected_valid"
        flash(f"In-memory audit edit check: {outcome}; database rows were not changed.", "success" if outcome == "tamper_detected" else "error")
        audit("AUDIT_TAMPER_SIMULATION", f"in-memory-only;result={outcome}")
    else:
        flash("There are no audit events to simulate against.", "error")
    return redirect(url_for("audit_page"))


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
