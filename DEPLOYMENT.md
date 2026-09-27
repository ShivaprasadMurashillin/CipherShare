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