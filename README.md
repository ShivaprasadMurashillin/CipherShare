# CipherShare

Secure, authenticated file sharing for a controlled academic environment.

CipherShare is a Flask application that encrypts files before storage and
provides recipient-bound, time-limited sharing. It was developed as a
Cryptography and Network Security course project to demonstrate protection of
data in transit, protection of data at rest, access control, replay resistance,
integrity verification, and security auditing.

This repository contains the runnable application and its deployment
configuration. Runtime secrets, user data, encrypted uploads, certificates,
database files, and generated presentation/build artifacts are intentionally
excluded from version control.

## Why CipherShare

Conventional file-sharing links are often easy to forward, remain valid for too
long, and provide limited evidence of who accessed a file. CipherShare binds a
share to an intended account and enforces expiry, download limits, and
revocation. Files are encrypted before they reach persistent storage, while
authenticated transport protects the client-to-server connection.

## Capabilities and security controls

- Password hashing with scrypt.
- CSRF protection and security response headers.
- Per-file AES-256-GCM encryption before the file is written to storage.
- A wrapped per-file key protected by `FILE_MASTER_KEY_B64`.
- SHA-256 storage of share tokens; the raw token is shown only once.
- Recipient-bound shares with expiry, download limits, and revocation.
- Transactional download/replay protection.
- Per-account Ed25519 signing keys. Private signing keys are AES-GCM wrapped;
  the public key is retained for verification.
- Security demo page for AES-GCM, SHA-256, and Ed25519 verification.
- Non-destructive one-bit tamper simulation. It changes only an in-memory copy,
  so the trusted uploaded file is not damaged.
- Per-account audit events with a tamper-evident hash chain.
- Optional one-time admin bootstrap and role-based access to the global audit
  view.
- Local and same-Wi-Fi share URLs. The application detects the laptop's LAN
  address when a share is created.

## Technology stack

- **Application:** Python, Flask, Jinja templates, JavaScript
- **Cryptography:** AES-256-GCM, Ed25519, SHA-256, scrypt
- **Data layer:** SQLite for metadata and audit records; filesystem storage for
  encrypted blobs
- **Production serving:** Gunicorn behind Render's HTTPS edge
- **Verification:** Wireshark captures, application security checks, replay
  tests, and audit-chain verification

## Application flow

1. A user registers or signs in; the password is stored only as a scrypt hash.
2. The selected file is encrypted with a fresh per-file AES-GCM key.
3. The encrypted blob and wrapped key are stored; plaintext is discarded.
4. The owner creates a recipient-bound share with an expiry and download limit.
5. The recipient signs in, and the server verifies authorization, expiry,
   replay state, AES-GCM authentication, the plaintext digest, and the Ed25519
   signature before returning the file.
6. Security-relevant actions are appended to the account audit trail.

## Important project paths

| Path/configuration | Purpose |
| --- | --- |
| `app.py` | Flask application and security controls |
| `templates/` | Login, dashboard, sharing, security, audit, and admin pages |
| `static/` | Browser JavaScript and styles |
| `DEPLOYMENT.md` | Render deployment, TLS/Wireshark, tamper, replay, and RBAC walkthrough |
| `render.yaml` | Render service, persistent disk, and environment configuration |
| `DATABASE_PATH` | SQLite metadata database; defaults to `instance/secure_share.sqlite3` locally |
| `STORAGE_PATH` | Encrypted file blobs; defaults to `instance/encrypted_files` locally |

The SQLite database is metadata only: users, file metadata, share-token hashes,
audit records, and wrapped keys. Plaintext file contents are not stored there.

## Run locally on Windows

From PowerShell in this folder:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Generate a fresh local master key and Flask secret (do not commit `.env`):

```powershell
py -c "import base64,secrets; print('FILE_MASTER_KEY_B64=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()); print('FLASK_SECRET_KEY=' + secrets.token_urlsafe(48))"
```

Put the two generated values in `.env`, then start the development server:

```powershell
py app.py
```

Open `https://127.0.0.1:5000/login`. For a phone on the same Wi-Fi, allow
Python through Windows Firewall and open `https://<laptop-LAN-IP>:5000/login`.
The self-signed certificate must include that LAN IP; a browser warning is
expected for this classroom-only local certificate. DHCP can change the IP, so
regenerate the local certificate and restart the server when the address
changes. Never expose the development server directly to the public Internet.

## Render deployment

Use **New -> Blueprint** in Render and connect this repository. Render reads
`render.yaml`, runs Gunicorn, terminates public HTTPS, and mounts a persistent
disk at `/var/data`. The Blueprint is intentionally single-instance because
the current design uses SQLite and disk-backed encrypted blobs.

Set a new `FILE_MASTER_KEY_B64` in Render and keep an offline backup. Losing or
changing this key makes existing encrypted files and wrapped signing keys
unreadable. Render supplies `FLASK_SECRET_KEY`; do not commit either secret.
For admin access, set `ADMIN_SETUP_TOKEN` temporarily, claim the role from the
**Access control** page, then remove the token and redeploy/restart.

The full deployment checklist, backup limitations, public TLS capture, LAN
Wireshark comparison, replay demonstration, and audit-chain demonstration are
in [DEPLOYMENT.md](DEPLOYMENT.md).

## Academic demonstration boundaries

Use fake accounts and harmless sample files. Wireshark captures should contain
only traffic from your own devices. The tamper demo is intentionally
non-destructive and AES-GCM authentication is the authoritative integrity
check; SHA-256 is shown as a comparison fingerprint. This project is suitable
for a controlled course demonstration, not for production confidential data.
