# Render deployment guide

## Storage decision

`render.yaml` configures one paid web instance with a 1 GB persistent disk mounted at `/var/data`. SQLite and encrypted uploads both point inside that mount. Do not change this service to a Free instance for real uploads: Render Free services have ephemeral filesystems and cannot attach persistent disks. A persistent disk also means this service must remain single-instance; this SQLite-backed design is for a small classroom demonstration, not horizontal scaling.

## Prepare the GitHub repository

1. Create a **private** GitHub repository for this deployment copy.
2. From PowerShell, run:

   ```powershell
   Set-Location "C:\cns team-render-deploy"
   git init
   git add app.py requirements.txt templates static .gitignore .env.example .python-version render.yaml README.md DEPLOYMENT.md
   git status
   ```

3. Confirm `.env`, `instance/`, `certs/`, `*.sqlite3`, and private keys are not staged. Then commit and push using the commands GitHub gives for the new repository.

Do not push the original project folder or copy local `.env` values into this folder.

## Create the Render service

1. In Render, choose **New → Blueprint** and connect the private repository.
2. Render reads `render.yaml`. The Blueprint creates a paid `0.5c-512mb` web service and a persistent disk. Review the current price in Render before confirming; this configuration can incur charges.
3. When prompted for `FILE_MASTER_KEY_B64`, provide a **new deployment key**, generated locally with:

   ```powershell
   py -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
   ```

   Paste it directly into Render's secret prompt. Do not put it in `render.yaml`, Git, chat, or screenshots. Keep a secure offline backup: without this key, encrypted uploads cannot be decrypted. Do not reuse a key exposed from a local `.env` file.
4. Render generates `FLASK_SECRET_KEY`. The app automatically accepts Render's `RENDER_EXTERNAL_HOSTNAME` and uses `RENDER_EXTERNAL_URL` when creating share links.
5. Wait for the first deployment to finish. Open the Render-provided HTTPS URL and test with two fake accounts and a harmless sample file.

## What is configured

- Gunicorn is the production WSGI server; Render terminates public HTTPS, so local `certs/` files are not deployed.
- Secure session cookies are enabled with `COOKIE_SECURE=1`.
- SQLite database and encrypted file blobs use the persistent disk paths in `render.yaml`.
- The service runs one instance because SQLite and this disk-based upload design are not configured for horizontal scaling.

## Limitations before using real users or confidential files

This deployment is suitable for a controlled academic demo only. It does not yet provide managed database backups, object storage, rate limiting, malware scanning, account recovery, or a reviewed production key-management process. The disk is not a substitute for a separately tested backup. Use synthetic demo documents and check Render's current plan and disk costs before creating the service.

## Demonstrate TLS eavesdropping and stored-file integrity

## Signatures, access roles, replay attempts, and audit-chain demo

- **Ed25519 file signature:** each upload gets an account signing keypair. The private key is AES-GCM-wrapped under `FILE_MASTER_KEY_B64`; only the public key is kept in raw form. The owner-associated signature covers the file ID and SHA-256 of the plaintext. On download, CipherShare first checks AES-GCM, then the digest and signature, before sending the file. The Security demo page shows the signature status and a short public-key ID. This is an academic authenticity demonstration, not strong legal non-repudiation: the server holds the wrapping master key and can technically use the account key.
- **RBAC:** all accounts start as `user`. Generate a one-time token locally with `python -c "import secrets; print(secrets.token_urlsafe(32))"`; set it as `ADMIN_SETUP_TOKEN` in Render's environment, restart, sign in to the chosen account, open **Access control**, and claim the role with the token. Remove the token from Render immediately afterward. Admins can view system-wide audit events; the role does not expand access to other users' file contents. Do not share the setup token or grant roles directly by editing the database.
- **Replay demonstration:** create a share with a one-download limit, then download once as the intended recipient. Revisit the same share URL and attempt again. The second request is refused with HTTP 410 and records `REPLAY_ATTEMPT` plus `SHARE_REPLAY_BLOCKED`; it does not consume another download.
- **Tamper-evident audit chain:** open **Audit** to see the chain verification state and head SHA-256. Use **Simulate audit-record tampering** to modify an in-memory copy of one audit event. Verification should report a broken chain, while the database remains unchanged; the simulation itself is then appended to the real chain. A hash chain detects edits when checked, but an attacker able to rewrite the entire SQLite database can recompute it. Production needs an externally anchored signed checkpoint or a separate append-only logging service.

Legacy database rows are migrated when the app starts. Existing uploads made before signatures were added remain downloadable after AES-GCM verification, but are clearly marked unsigned; re-upload harmless demo files after the upgrade to demonstrate signature verification. Keep the same `FILE_MASTER_KEY_B64` across restarts, backups, and redeployments or encrypted files and wrapped signing keys will become unreadable.

The normal user audit page is scoped to events for that account and its owned files. Only the bootstrapped admin can open `/admin/audit` for the global event view.

### Public Render HTTPS capture (client side)

1. Open Wireshark on your laptop and capture on the active Wi-Fi/Ethernet adapter.
2. Visit the public `https://<your-service>.onrender.com` URL and use a fake account plus a harmless sample file.
3. Use the display filter `tls` or `tcp.port == 443` while logging in or transferring the sample.
4. Show the TLS handshake and encrypted application-data records. A network observer can still see connection metadata such as endpoints, timing, and packet sizes, but should not read the HTTP form body or file payload.

The capture is from your browser's connection to Render's public edge. Render terminates public TLS at its load balancer and forwards requests to the service, so this does not capture the Render instance's network interface or prove TLS on Render's internal hop. Wireshark on the client is the appropriate evidence for the public TLS connection. Do not try to capture unrelated users' traffic.

### Local phone-to-laptop capture

For a visible LAN server-IP example, run the local HTTPS app on your laptop and connect your own phone to it. Capture on either endpoint's active interface and filter with `ip.addr == <laptop-lan-ip> && tcp.port == 5000`. Use a certificate whose Subject Alternative Name matches the laptop IP. A browser certificate warning is an identity/trust warning; it is not proof that the connection is plaintext.

### Controlled HTTP comparison

Only compare HTTP on a private, isolated lab network, using a temporary local configuration and fake credentials. Never expose an HTTP version to the public internet. In Wireshark, HTTP requests and test form values may be readable; with HTTPS, expect TLS records instead.

### Non-destructive tamper simulation

1. Sign in and upload a harmless sample file.
2. Open **Security demo** and confirm the stored blob is `VALID`; record its current SHA-256.
3. Choose **Run one-bit tamper simulation** and confirm. The app changes one bit in an in-memory copy, shows the changed hash, and verifies that AES-GCM rejects that copy with `InvalidTag`.
4. Open **Audit** and show `TAMPER_TEST` followed by `INTEGRITY_FAILURE`.
5. Return to **Security demo**: the original stored blob should still be `VALID`. A normal download uses the unmodified stored file and can still succeed.

The displayed SHA-256 is a comparison fingerprint. AES-GCM authentication is the actual cryptographic integrity check. The simulation does not overwrite a trusted hash or modify the user's stored file.
