import asyncio, hashlib, hmac, json, os, re, secrets, shutil, sqlite3, subprocess, threading, time, pty, select
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from starlette.middleware.sessions import SessionMiddleware
from fastapi.templating import Jinja2Templates

import root as manager

BASE = Path(__file__).resolve().parent
DB = BASE / "pyhost.db"
APP_SECRET = os.environ.get("APP_SECRET", "CHANGE-ME-before-public-deployment-" + secrets.token_hex(12))
app = FastAPI(title="PYHOST")
app.add_middleware(SessionMiddleware, secret_key=APP_SECRET, same_site="lax", https_only=os.environ.get("COOKIE_SECURE", "0") == "1")
templates = Jinja2Templates(directory=str(BASE / "templates"))
locks = {}
sshx_processes = {}
shell_processes = {}

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            salt TEXT NOT NULL, password_hash TEXT NOT NULL, created REAL NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS vps(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            name TEXT NOT NULL, os_key TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'stopped',
            sshx_url TEXT, created REAL NOT NULL, UNIQUE(user_id,name))""")
init_db()

def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 240000).hex()
    return salt, digest

def current_user(request):
    uid = request.session.get("uid")
    if not uid:
        return None
    with db() as c:
        return c.execute("SELECT id,username FROM users WHERE id=?", (uid,)).fetchone()

def require_user(request):
    user = current_user(request)
    if not user:
        raise HTTPException(401, "Please log in")
    return user

def owned_vps(user_id, vps_id):
    with db() as c:
        return c.execute("SELECT * FROM vps WHERE id=? AND user_id=?", (vps_id, user_id)).fetchone()

def rootfs_path(name):
    return manager.VPS_DIR / name

def proot_command(name, guest_command=None):
    dest = rootfs_path(name)
    if not manager.install_proot():
        raise RuntimeError("Could not install or run PRoot on this host")
    shell = "/bin/bash" if (dest / "bin/bash").exists() else "/bin/sh"
    cmd = [str(manager.PROOT), "-0", "-r", str(dest), "-b", "/dev", "-b", "/proc",
           "-b", "/sys", "-b", "/etc/resolv.conf:/etc/resolv.conf", "-w", "/root", shell]
    if guest_command:
        cmd += ["-lc", guest_command]
    env = os.environ.copy()
    env.update({"HOME":"/root","USER":"root","LOGNAME":"root","SHELL":shell,
                "TERM":"xterm-256color","PROOT_NO_SECCOMP":"1"})
    return cmd, env

def install_and_create(name, os_key):
    manager.initialize()
    if os_key not in manager.OS_LIST:
        raise ValueError("Unsupported OS")
    manager.create_vps(name, manager.OS_LIST[os_key])
    if not rootfs_path(name).is_dir():
        raise RuntimeError("VPS installation did not complete. Check host logs and resource limits.")

def start_sshx(name):
    # SSHX runs inside the guest. Its public URL is a bearer credential: do not share it.
    bootstrap = "if command -v curl >/dev/null 2>&1; then :; elif command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y curl; elif command -v apk >/dev/null 2>&1; then apk add --no-cache curl; fi; curl -sSf https://sshx.io/get | sh -s run"
    command, env = proot_command(name, bootstrap)
    master_fd, slave_fd = pty.openpty()
    proc = subprocess.Popen(command, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
                            cwd=str(BASE), env=env, close_fds=True, start_new_session=True)
    os.close(slave_fd)
    sshx_processes[name] = (proc, master_fd)
    found = ""
    deadline = time.time() + 90
    while time.time() < deadline and proc.poll() is None:
        ready, _, _ = select.select([master_fd], [], [], 1)
        if ready:
            try:
                chunk = os.read(master_fd, 8192).decode("utf-8", "ignore")
            except OSError:
                break
            match = re.search(r"https://sshx\.io/[^\s\x1b]+", chunk)
            if match:
                found = match.group(0).rstrip(".,)")
                break
    if not found:
        proc.terminate()
        raise RuntimeError("SSHX did not return a session URL. Check outbound network and host compatibility.")
    return found

@app.get("/static.css")
async def css():
    return FileResponse(BASE / "static.css", media_type="text/css")

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    user = current_user(request)
    if not user:
        return templates.TemplateResponse("login.html", {"request": request})
    with db() as c:
        vps_list = c.execute("SELECT * FROM vps WHERE user_id=? ORDER BY id DESC", (user["id"],)).fetchall()
    return templates.TemplateResponse("dashboard.html", {"request": request, "user": user, "vps_list": vps_list})

@app.post("/register")
async def register(username: str = Form(...), password: str = Form(...)):
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", username) or len(password) < 10:
        return HTMLResponse("Username: 3-24 letters/numbers/._-; password: at least 10 characters.", 400)
    salt, digest = hash_password(password)
    try:
        with db() as c:
            cur = c.execute("INSERT INTO users(username,salt,password_hash,created) VALUES(?,?,?,?)",
                            (username, salt, digest, time.time()))
            uid = cur.lastrowid
    except sqlite3.IntegrityError:
        return HTMLResponse("Username already exists.", 409)
    response = RedirectResponse("/", 303)
    request_session = response
    # Set session on next login to avoid mutating a response object.
    return RedirectResponse("/?registered=1", 303)

@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchone()
    if not row:
        return HTMLResponse("Invalid username or password.", 401)
    _, digest = hash_password(password, row["salt"])
    if not hmac.compare_digest(digest, row["password_hash"]):
        return HTMLResponse("Invalid username or password.", 401)
    request.session["uid"] = row["id"]
    return RedirectResponse("/", 303)

@app.post("/logout")
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", 303)

@app.get("/api/vps")
async def list_vps(request: Request):
    user = require_user(request)
    with db() as c:
        rows = c.execute("SELECT id,name,os_key,status,sshx_url,created FROM vps WHERE user_id=? ORDER BY id DESC",
                         (user["id"],)).fetchall()
    return [dict(r) for r in rows]

@app.post("/api/vps")
async def create_vps(request: Request):
    user = require_user(request)
    payload = await request.json()
    name = str(payload.get("name","")).strip()
    os_key = str(payload.get("os","1"))
    if not manager.valid_name(name):
        raise HTTPException(400, "Invalid VPS name")
    if os_key not in manager.OS_LIST:
        raise HTTPException(400, "Invalid OS selection")
    with db() as c:
        if c.execute("SELECT 1 FROM vps WHERE user_id=? AND name=?", (user["id"],name)).fetchone():
            raise HTTPException(409, "Name already used")
        cur = c.execute("INSERT INTO vps(user_id,name,os_key,status,created) VALUES(?,?,?,?,?)",
                        (user["id"],name,os_key,"installing",time.time()))
        vid = cur.lastrowid
    # Prototype limitation: provisioning runs on this same web dyno.
    def work():
        try:
            install_and_create(name, os_key)
            with db() as c:
                c.execute("UPDATE vps SET status='stopped' WHERE id=?", (vid,))
        except Exception as e:
            with db() as c:
                c.execute("UPDATE vps SET status=? WHERE id=?", ("error: "+str(e)[:180],vid))
    threading.Thread(target=work, daemon=True).start()
    return {"id":vid,"status":"installing","message":"VPS installation started. Refresh the dashboard for status."}

@app.post("/api/vps/{vid}/start")
async def start_vps(vid: int, request: Request):
    user = require_user(request)
    row = owned_vps(user["id"],vid)
    if not row: raise HTTPException(404,"VPS not found")
    if not rootfs_path(row["name"]).is_dir(): raise HTTPException(409,"VPS files are missing on this dyno")
    def work():
        try:
            url = start_sshx(row["name"])
            with db() as c: c.execute("UPDATE vps SET status='running',sshx_url=? WHERE id=?", (url,vid))
        except Exception as e:
            with db() as c: c.execute("UPDATE vps SET status=? WHERE id=?", ("error: "+str(e)[:180],vid))
    threading.Thread(target=work, daemon=True).start()
    with db() as c: c.execute("UPDATE vps SET status='starting' WHERE id=?", (vid,))
    return {"status":"starting","message":"Starting SSHX inside the VPS."}

@app.post("/api/vps/{vid}/stop")
async def stop_vps(vid: int, request: Request):
    user = require_user(request); row = owned_vps(user["id"],vid)
    if not row: raise HTTPException(404,"VPS not found")
    proc_info = sshx_processes.pop(row["name"],None)
    if proc_info:
        proc, fd = proc_info
        proc.terminate()
        try: os.close(fd)
        except OSError: pass
    with db() as c: c.execute("UPDATE vps SET status='stopped',sshx_url=NULL WHERE id=?", (vid,))
    return {"status":"stopped"}

@app.delete("/api/vps/{vid}")
async def delete_vps(vid: int, request: Request):
    user = require_user(request); row = owned_vps(user["id"],vid)
    if not row: raise HTTPException(404,"VPS not found")
    proc_info = sshx_processes.pop(row["name"],None)
    if proc_info:
        proc, fd = proc_info
        proc.terminate()
        try: os.close(fd)
        except OSError: pass
    shutil.rmtree(rootfs_path(row["name"]), ignore_errors=True)
    with db() as c: c.execute("DELETE FROM vps WHERE id=?", (vid,))
    return {"status":"deleted"}

@app.websocket("/ws/terminal/{vid}")
async def terminal(ws: WebSocket, vid: int):
    await ws.accept()
    uid = ws.session.get("uid")
    if not uid or not owned_vps(uid,vid):
        await ws.send_text("Unauthorized or VPS not found.\r\n"); await ws.close(); return
    row = owned_vps(uid,vid)
    if not rootfs_path(row["name"]).is_dir():
        await ws.send_text("VPS filesystem is not present on this dyno.\r\n"); await ws.close(); return
    try:
        cmd, env = proot_command(row["name"])
        master_fd, slave_fd = pty.openpty()
        proc = subprocess.Popen(cmd, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
                                env=env, cwd=str(BASE), close_fds=True, start_new_session=True)
        os.close(slave_fd)
        shell_processes[vid] = (proc,master_fd)
        async def reader():
            while proc.poll() is None:
                ready,_,_ = await asyncio.to_thread(select.select,[master_fd],[],[],0.3)
                if ready:
                    try: data = os.read(master_fd,4096)
                    except OSError: break
                    if not data: break
                    await ws.send_text(data.decode("utf-8","replace"))
            await ws.send_text("\r\n[terminal session ended]\r\n")
        task = asyncio.create_task(reader())
        while True:
            msg = await ws.receive_text()
            os.write(master_fd,msg.encode())
        await task
    except WebSocketDisconnect:
        pass
    except Exception as e:
        try: await ws.send_text("\r\nTerminal error: "+str(e)+"\r\n")
        except Exception: pass
    finally:
        info = shell_processes.pop(vid,None)
        if info:
            proc,fd=info
            if proc.poll() is None: proc.terminate()
            try: os.close(fd)
            except OSError: pass
