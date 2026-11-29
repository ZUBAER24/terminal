# PYHOST MVP

A prototype dashboard wrapping the supplied `root.py` PRoot manager.

## Features
- Account registration/login
- Create Ubuntu 24.04/22.04, Debian 12/13, Alpine PRoot filesystems
- Start SSHX from inside a PRoot guest and display the returned session URL
- Browser WebSocket terminal
- Stop/delete instance

## Run locally
Use Linux x86_64, Python 3.11.4+, and a host that permits PRoot/ptrace and outbound HTTPS.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
export APP_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
uvicorn app:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000

## Heroku prototype deploy
```bash
heroku create YOUR-APP-NAME
heroku config:set APP_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
git init
git add .
git commit -m "Initial PYHOST MVP"
heroku git:remote -a YOUR-APP-NAME
git push heroku main
heroku logs --tail
```

## Important limitations / security
This is a demonstration MVP, **not a safe public multi-tenant VPS provider**.
- A Heroku dyno is not a VM. PRoot may fail if ptrace/syscalls or required binaries are blocked.
- Heroku local disk and SQLite data are ephemeral. Restart/replacement can erase VPS files and accounts. A persistent database and persistent worker/storage are needed for durability.
- All guest processes currently run under the same host account. PRoot is not a security boundary. Never expose this prototype to untrusted users or allow public signup on a shared dyno.
- SSHX links are bearer credentials. Anyone with the URL can access that session. Keep links private and stop sessions when not needed.
- The uploaded manager only supports x86_64 Linux and requires Python 3.11.4+.
- The browser terminal endpoint is a raw interactive shell. Production needs per-user isolated worker VMs/containers, quotas, authentication hardening, rate limits, audit logs, and a secure terminal gateway.
- The current process registry is in memory and is not restart-safe.
- SSHX auto-start is best-effort; its installer output and URL format may change.

For production, move provisioning and terminal processes to a separate persistent Linux worker per user (or strongly isolated microVM/container) and keep the dashboard on Heroku if desired.
