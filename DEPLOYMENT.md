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
