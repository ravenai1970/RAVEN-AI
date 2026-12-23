"""Public link for RAVEN on Windows. Place next to raven.py.
Run with .venv/Scripts/python.exe raven_public_plus.py after signing into Tailscale.
Owner sign-in and dashboard on 8790, local chat on 8000, local API on 8787.
Tailscale shares guest chat and two API routes for explicitly enabled keys. --local disables sharing.
--reset-owner enables a one-time local reset without deleting keys or codes.
"""
import asyncio
import base64
from collections import deque
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
import uvicorn

try:
    import raven
except ModuleNotFoundError as exc:
    if exc.name == "raven":
        raise SystemExit("Put raven_public_plus.py in the same folder as raven.py.")
    raise

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
PUBLIC_ORIGIN = ""
COOKIE = "__Host-ravenVisit"
ART = base64.b64decode(raven.ART)
sessions = {}
recent = deque()
busy = asyncio.Lock()
LIFETIME = 8*3600


import httpx
import sqlite3
import hashlib
import sys
from contextlib import closing
from starlette.middleware.trustedhost import TrustedHostMiddleware

DB = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "RavenLocal" / "guest_allowances.sqlite"
OWNER_URL="http://127.0.0.1:8790"

owner=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
owner.add_middleware(TrustedHostMiddleware,allowed_hosts=["127.0.0.1"])
owner_sessions={}
wrong=deque()
guesses=deque()
token_alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def prepare():
    DB.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    with closing(sqlite3.connect(DB)) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS coupons(
            id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT, digest TEXT UNIQUE NOT NULL,
            amount INTEGER NOT NULL, remaining INTEGER NOT NULL CHECK(remaining>=0),
            made TEXT DEFAULT CURRENT_TIMESTAMP, claimed TEXT, visitor TEXT, revoked INTEGER DEFAULT 0)""")
        db.execute("CREATE INDEX IF NOT EXISTS visitor_idx ON coupons(visitor,revoked,remaining)")
        db.commit()


def hashed(value):
    return hashlib.sha256(value.encode()).hexdigest()


def visitor(request):
    value=request.cookies.get(COOKIE,"")
    if re.fullmatch("[A-Za-z0-9_-]{27,64}",value):
        return hashed(value)
    return None


def balance(who):
    if not who:
        return 0
    with closing(sqlite3.connect(DB)) as db:
        return db.execute("SELECT COALESCE(SUM(remaining),0) FROM coupons WHERE visitor=? AND revoked=0",
                          (who,)).fetchone()[0]


def charge(who):
    if not who:
        return None
    with closing(sqlite3.connect(DB)) as db:
        row=db.execute("""UPDATE coupons SET remaining=remaining-1 WHERE id=(
            SELECT id FROM coupons WHERE visitor=? AND revoked=0 AND remaining>0 ORDER BY id LIMIT 1)
            RETURNING id""",(who,)).fetchone()
        db.commit()
        return row[0] if row else None


def refund(ident):
    with closing(sqlite3.connect(DB)) as db:
        db.execute("UPDATE coupons SET remaining=remaining+1 WHERE id=? AND remaining<amount",(ident,))
        db.commit()


@app.get("/bonus")
async def bonus(request:Request):
    return {"left":balance(visitor(request))}


@app.post("/redeem")
async def redeem(request:Request):
    who=visitor(request)
    if not who:
        return error(400,"Enable cookies and reopen this page before using your code.")
    now=time.monotonic()
    expire(guesses,now,60)
    if len(guesses)>=40:
        return error(429,"Too many attempts. Try again in a minute.")
    try:
        code=(await read_json(request,512)).get("code")
        if not isinstance(code,str):
            raise ValueError()
        code=re.sub(r"[-\s]","",code.upper())
    except (ValueError,RecursionError,TimeoutError):
        return error(400,"Enter a valid bonus code.")
    with closing(sqlite3.connect(DB)) as db:
        row=db.execute("""UPDATE coupons SET visitor=?,claimed=CURRENT_TIMESTAMP
            WHERE digest=? AND visitor IS NULL AND revoked=0 RETURNING amount""",
            (who,hashed(code))).fetchone()
        db.commit()
    if not row:
        guesses.append(now)
        return error(400,"Invalid, revoked or already used code.")
    return {"added":row[0],"left":balance(who)}


@owner.middleware("http")
async def admin_local(request:Request, call_next):
    if request.method=="POST" and (request.headers.get("origin")!=OWNER_URL or
            request.headers.get("content-type")!="application/json"):
        return error(403,"Use the private control page.")
    response=await call_next(request)
    response.headers["Cache-Control"]="no-store"
    response.headers["Referrer-Policy"]="no-referrer"
    response.headers["Content-Security-Policy"]="default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'"
    response.headers["X-Content-Type-Options"]="nosniff"
    return response


@owner.get("/")
async def owner_page():
    return HTMLResponse(OWNER_PAGE.replace("MODE_STATE","setup" if SETUP_CODE else "login"))


@owner.get("/panel.js")
async def owner_script():
    return Response(OWNER_JS,media_type="text/javascript")


@owner.post("/codes")
async def codes(request:Request):
    try:
        data=await read_json(request,4096)
    except (ValueError,TimeoutError,RecursionError):
        return error(400,"Invalid request.")
    now=time.monotonic()
    expire(wrong,now,60)
    for k in list(owner_sessions):
        if owner_sessions[k]<=now:
            del owner_sessions[k]
    action=data.get("action")
    if action in ("signin","setup"):
        return await login(data)
    sid=request.headers.get("x-operator")
    if sid not in owner_sessions:
        return error(401,"Please sign in again.")
    if action=="lock":
        del owner_sessions[sid]
        return {"ok":True}
    if action in ("keys.list","keys.create","keys.revoke","keys.remote"):
        return key_actions(action[5:],data)
    with closing(sqlite3.connect(DB)) as db:
        db.row_factory=sqlite3.Row
        if action=="create":
            count=data.get("count")
            label=data.get("label","")
            if not isinstance(label,str) or len(label)>60 or type(count)!=int or not 1<=count<=100000:
                return error(400,"Choose 1 to 100,000 messages per code.")
            parts=[''.join(secrets.choice(token_alphabet) for _ in range(5)) for _ in range(4)]
            code='RVN-'+'-'.join(parts)
            cur=db.execute("INSERT INTO coupons(label,digest,amount,remaining) VALUES(?,?,?,?)",
                           (label.strip(),hashed(code.replace('-','')),count,count))
            db.commit()
            return {"id":cur.lastrowid,"code":code}
        if action=="list":
            rows=db.execute("SELECT id,label,amount,remaining,made,claimed,revoked FROM coupons ORDER BY id DESC")
            return {"items":[dict(x) for x in rows]}
        if action=="revoke" and type(data.get("id"))==int:
            db.execute("UPDATE coupons SET revoked=1 WHERE id=?",(data["id"],))
            db.commit()
            return {"ok":True}
    return error(400,"Unrecognized action.")

SETUP_CODE = None
auth_lock = asyncio.Lock()

def read_owner():
    with closing(sqlite3.connect(DB)) as db:
        return db.execute("SELECT username,salt,verifier FROM owner_account WHERE id=1").fetchone()


def init_owner(reset=False):
    global SETUP_CODE
    with closing(sqlite3.connect(DB)) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS owner_account(
                   id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL,
                   salt BLOB NOT NULL, verifier BLOB NOT NULL)""")
        db.commit()
    SETUP_CODE = f"{secrets.randbelow(10**10):010d}" if reset or not read_owner() else None


def password_hash(password, salt):
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**17, r=8, p=1,
                          dklen=32, maxmem=256*1024*1024)


async def login(data):
    global SETUP_CODE
    async with auth_lock:
        now=time.monotonic()
        expire(wrong,now,60)
        if len(wrong)>=5:
            return error(429,"Too many attempts. Wait one minute and try again.")
        name=data.get("username")
        password=data.get("password")
        if not isinstance(name,str) or not isinstance(password,str):
            return error(400,"Enter your username and password.")
        name=name.strip()
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,40}",name):
            return error(400,"Use 3–40 letters, numbers, dots, dashes or underscores for your username.")
        if not 15<=len(password)<=256 or password.isspace():
            return error(400,"Choose a password of 15–256 characters.")
        try:
            password.encode("utf-8")
        except UnicodeError:
            return error(400,"Enter a valid password.")
        if data["action"]=="setup":
            if SETUP_CODE is None:
                return error(403,"Setup is closed. Refresh this page to sign in.")
            code=data.get("setupCode")
            if not isinstance(code,str) or not code.isascii() or not secrets.compare_digest(code,SETUP_CODE):
                wrong.append(now)
                return error(401,"Check the setup code in your RAVEN terminal.")
            salt=secrets.token_bytes(16)
            verifier=await asyncio.to_thread(password_hash,password,salt)
            with closing(sqlite3.connect(DB)) as db:
                db.execute("INSERT OR REPLACE INTO owner_account VALUES(1,?,?,?)",(name,salt,verifier))
                db.commit()
            SETUP_CODE=None
            owner_sessions.clear()
        else:
            row=read_owner()
            if not row or SETUP_CODE is not None:
                return error(403,"Finish setting up your owner account first. Refresh this page.")
            saved,salt,expected=row
            actual=await asyncio.to_thread(password_hash,password,salt)
            if not secrets.compare_digest(actual,expected) or saved.casefold()!=name.casefold():
                wrong.append(now)
                return error(401,"The username or password is incorrect.")
            name=saved
        wrong.clear()
        secret=secrets.token_urlsafe(32)
        owner_sessions[secret]=time.monotonic()+1800
        return {"session":secret,"name":name}


@owner.get("/hood.png")
async def owner_art():
    return Response(ART,media_type="image/png")


KEY_DB = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "RavenLocal" / "model_keys.sqlite"
MODELS = {"raven-fast": raven.MODELS["fast"], "raven-max": raven.MODELS["max"]}
OLLAMA = "http://127.0.0.1:11434"
LIMIT = 256*1024
api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
gate = threading.BoundedSemaphore(1)
def setup_keys():
    KEY_DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(KEY_DB)) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS tokens (
           id TEXT PRIMARY KEY, label TEXT NOT NULL, scope TEXT NOT NULL,
           digest TEXT UNIQUE NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP,
           used TEXT, calls INTEGER DEFAULT 0)""")
        if "remote" not in {row[1] for row in db.execute("PRAGMA table_info(tokens)")}:
            db.execute("ALTER TABLE tokens ADD COLUMN remote INTEGER NOT NULL DEFAULT 0")
        db.commit()


def digest(key):
    return hashlib.sha256(key.encode()).hexdigest()


def lookup(value, remote=False):
    method, _, token = value.partition(" ")
    if method.lower() != "bearer" or not token.startswith("sk-raven-") or len(token)>128:
        return None
    with closing(sqlite3.connect(KEY_DB)) as db:
        return db.execute("SELECT id,scope FROM tokens WHERE digest=? AND (remote=1 OR ?=0)",
                          (digest(token),int(remote))).fetchone()


def problem(status, text):
    return JSONResponse({"error":{"message":text,"type":"raven_error","code":str(status)}},
                        status_code=status, headers={"Cache-Control":"no-store"})


def key_actions(action,data):
    with closing(sqlite3.connect(KEY_DB)) as db:
        db.row_factory = sqlite3.Row
        if action=="list":
            rows = db.execute("SELECT id,label,scope,created,used,calls,remote FROM tokens ORDER BY rowid DESC")
            return {"keys":[dict(row) for row in rows],
                    "base": PUBLIC_ORIGIN+"/v1" if PUBLIC_ORIGIN else ""}
        if action=="remote" and isinstance(data.get("id"),str) and type(data.get("allow"))==bool:
            changed=db.execute("UPDATE tokens SET remote=? WHERE id=?",(int(data["allow"]),data["id"])).rowcount
            db.commit()
            return {"changed":bool(changed)}
        if action=="create":
            scope = data.get("scope")
            name = data.get("label","")
            if scope not in (*MODELS,"all") or not isinstance(name,str) or len(name)>60:
                return error(400,"Check name and model.")
            ident = secrets.token_hex(6)
            token = "sk-raven-"+ident+"-"+secrets.token_urlsafe(32)
            db.execute("INSERT INTO tokens(id,label,scope,digest,remote) VALUES(?,?,?,?,?)",
                       (ident, name.strip() or "Untitled key", scope, digest(token),int(data.get("remote") is True)))
            db.commit()
            return {"key":token, "id":ident}
        if action=="revoke" and isinstance(data.get("id"),str):
            count = db.execute("DELETE FROM tokens WHERE id=?",(data["id"],)).rowcount
            db.commit()
            return {"revoked":bool(count)}
    return problem(400,"Unknown action.")


async def authorize_api(request: Request, call_next, remote=False):
    if request.headers.get("origin") or request.headers.get("sec-fetch-site"):
        return problem(403,"Use a server or local API client. Keep keys out of frontend code.")
    headers = request.headers.getlist("authorization")
    row = lookup(headers[0],remote) if len(headers)==1 else None
    if not row:
        return problem(401,"Use a valid RAVEN key enabled for remote access." if remote else "Missing or invalid RAVEN key.")
    request.state.key_id,request.state.scope=row
    request.state.remote=remote
    response=await call_next(request)
    response.headers["Cache-Control"]="no-store"
    return response


@api.middleware("http")
async def guard(request: Request, call_next):
    return await authorize_api(request,call_next)


@app.get("/v1/models")
@api.get("/v1/models")
async def models(request: Request):
    return {"object":"list","data":[{"id":m,"object":"model","created":0,"owned_by":"raven"}
            for m in MODELS if request.state.scope in ("all",m)]}


def payload(data):
    if not isinstance(data,dict):
        raise ValueError
    model = data.get("model", "raven-fast")
    messages = data.get("messages")
    if not isinstance(model,str) or model not in MODELS:
        raise ValueError
    if not isinstance(messages, list) or not 1 <= len(messages) <= 100:
        raise ValueError
    # General text chat and tool calls. No external media URLs or local file loading.
    for m in messages:
        if not isinstance(m,dict) or m.get("role") not in ("system","developer","user","assistant","tool"):
            raise ValueError
        if any(k not in ("role","content","tool_calls","tool_call_id","name") for k in m):
            raise ValueError
        content = m.get("content")
        if isinstance(content,list):
            if not all(isinstance(x,dict) and x.get("type")=="text" and
                       isinstance(x.get("text"),str) for x in content):
                raise ValueError
            m["content"] = "\n".join(x["text"] for x in content)
        elif not isinstance(content,str) and not (content is None and m.get("tool_calls")):
            raise ValueError
    if type(data.get("stream", False)) is not bool:
        raise ValueError
    keep = ("messages","stream","stream_options","temperature","top_p","tools","tool_choice",
            "response_format","stop","seed","frequency_penalty","presence_penalty")
    body = {k:data[k] for k in keep if k in data and data[k] is not None}
    length = data.get("max_completion_tokens") or data.get("max_tokens") or 1200
    if type(length) is not int or length <= 0:
        raise ValueError
    body.update(model=MODELS[model], reasoning_effort="none", max_tokens=length)
    return body


@app.post("/v1/chat/completions")
@api.post("/v1/chat/completions")
async def api_chat(request: Request):
    if request.headers.get("content-type","").split(";")[0].strip().lower() != "application/json":
        return problem(415, "Expected JSON.")
    try:
        data = await read_json(request, LIMIT)
    except TimeoutError:
        return problem(408, "Request body timed out.")
    except (ValueError,RecursionError):
        return problem(400, "Send a JSON object under 256 KiB.")
    try:
        scope = request.state.scope
        if isinstance(data, dict) and scope != "all":
            if data.setdefault("model",scope) != scope:
                return problem(403,"This key cannot use that model.")
        body = payload(data)
    except (ValueError, TypeError, RecursionError):
        return problem(400, "Use raven-fast or raven-max and text chat messages.")
    if not gate.acquire(blocking=False):
        return problem(429,"RAVEN is busy. Try again shortly.")
    try:
        with closing(sqlite3.connect(KEY_DB)) as db:
            changed = db.execute("""UPDATE tokens SET used=CURRENT_TIMESTAMP,calls=calls+1
                                     WHERE id=? AND (remote=1 OR ?=0)""",
                                 (request.state.key_id,int(request.state.remote))).rowcount
            db.commit()
        if not changed:
            gate.release()
            return problem(401, "Key access revoked.")
        client = httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(600,connect=5))
    except BaseException:
        gate.release()
        raise
    upstream = None
    streaming = False
    async def release():
        try:
            if upstream is not None:
                await upstream.aclose()
            await client.aclose()
        finally:
            gate.release()
    try:
        # Forward only approved JSON fields. Never forward the caller's API key.
        req = client.build_request("POST", OLLAMA+"/v1/chat/completions", json=body)
        upstream = await client.send(req,stream=True)
        if upstream.status_code != 200:
            return problem(502,"Ollama rejected this request. Check installed models and prompt size.")
        if body.get("stream"):
            class APIStream(StreamingResponse):
                async def __call__(self,scope,receive,send):
                    try:
                        await super().__call__(scope,receive,send)
                    finally:
                        await release()
            streaming = True
            return APIStream(upstream.aiter_bytes(),media_type="text/event-stream")
        return Response(await upstream.aread(),media_type="application/json")
    except httpx.HTTPError:
        return problem(503,"RAVEN is offline or timed out. Check Ollama.")
    finally:
        if not streaming:
            await release()



OWNER_PAGE='<!doctype html><html lang="en"><head><meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<title>RAVEN · Owner</title>\n<style>\n*{box-sizing:border-box} [hidden]{display:none!important}\n:root{color-scheme:dark;--edge:#593560;--muted:#cbafcf;--glow:#efb5fa}\nbody{background:radial-gradient(ellipse at 50% 14%,#420d4c,transparent 64%),#16051d;color:#fff9ff;margin:0;font:16px/1.5 "Segoe UI",sans-serif;min-height:100dvh}\nmain{max-width:870px;margin:auto;padding:28px 18px 50px}\nh1,h2,p{margin:0}h1,h2{font:normal 38px/1.15 Georgia,serif;letter-spacing:-.8px}h2{font-size:26px}\np,small{color:var(--muted);font-size:14px}small{display:block}p{margin:10px 0 20px}\n.brand{letter-spacing:6px;font:normal 20px Georgia;letter-spacing:6px}\n.hood{height:118px;aspect-ratio:360/430;margin:0 auto 6px;background:url(\'/hood.png\') 62.397% 8.185%/440.55556% 230.69767%;mask-image:radial-gradient(ellipse 52% 51%,black 78%,transparent 100%)}\n#login{max-width:430px;margin:clamp(0px,4dvh,65px) auto 0;text-align:center}\nform,.panel{border:1px solid var(--edge);background:#250d2dee;border-radius:22px;padding:clamp(18px,4vw,30px);margin:22px 0;text-align:left;box-shadow:0 15px 50px #12031a45}\nform h1{font-size:32px}form label{display:block;margin-top:15px}\ninput,button,select{font:inherit;color:inherit;border-radius:11px;padding:11px 14px;min-width:0;max-width:100%;border:1px solid transparent}\ninput,select{display:block;background:#18091e;border-color:#69416e;width:100%;margin:6px 0 0;font-size:16px}\nselect{min-height:48px}label{font-size:14px;color:#f7e4fb}\nbutton{cursor:pointer;background:#4e2557;font-weight:550;font-size:14px}\nbutton:hover{filter:brightness(1.17)}button:disabled{opacity:.6;cursor:wait}\nbutton.primary{background:#f3c3fd;color:#300c39;min-height:48px}\n#submit{width:100%;margin-top:23px;font-size:16px}\n:focus-visible{outline:2px solid var(--glow);outline-offset:3px}\n#help{margin:0 auto;color:var(--muted);font-size:13px}\n#notice{color:#ffd5ec;text-align:center;overflow-wrap:anywhere;font-size:14px}\nheader,.row,nav{display:flex;align-items:center;gap:12px;justify-content:space-between;flex-wrap:wrap}\nheader{border-bottom:1px solid var(--edge);padding-bottom:18px;margin-bottom:30px}\n#who{margin-left:auto;font-size:14px;overflow-wrap:anywhere;color:var(--muted)}\nnav{justify-content:start;margin:0 0 25px;gap:4px;background:#18061e;padding:5px;width:max-content;border-radius:14px}\nnav button{background:transparent;color:var(--muted)}nav button[aria-pressed=true]{background:#54265d;color:white}\n.row label,.grow{flex:1 1 174px;overflow-wrap:anywhere}.fields{align-items:end}.fields>button{flex:0 1 auto}\n#result input,code{font-family:Consolas,monospace;overflow-wrap:anywhere;font-size:15px}\n#result input{margin:15px 0}#result .row{justify-content:start}\n#endpoint{margin:0 0 20px;color:var(--glow)}\n#list{margin-top:14px}.item{padding:17px 0;border-top:1px solid var(--edge)}\n.revoke{background:transparent;color:#ffbbd2;border-color:#7e405b}\na{color:#f5caff}footer{margin-top:34px;font-size:14px}#refresh{background:transparent;color:var(--glow)}\n@media(max-width:540px){.fields>*{flex-basis:100%!important;width:100%}.hood{height:88px}main{padding-top:15px}.brand{font-size:17px}#who{display:none}}\n</style></head>\n<body data-mode="MODE_STATE"><main>\n<div id="login">\n<div class="hood" aria-hidden="true"></div><div class="brand">RAVEN</div>\n<form id="auth" method="post">\n<h1 id="heading">Owner sign in</h1>\n<p id="intro">Manage your API keys and usage codes.</p>\n<label id="setupRow" hidden>One-time setup code<input id="setup" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="10" pattern="[0-9]{10}" placeholder="10 digits from your terminal"></label>\n<label>Username<input id="user" name="username" autocomplete="username" maxlength="40" required></label>\n<label>Password<input id="password" type="password" name="password" autocomplete="current-password" required maxlength="256"></label>\n<label id="confirmRow" hidden>Confirm password<input id="confirm" type="password" autocomplete="new-password" maxlength="256"></label>\n<button class="primary" id="submit" type="submit">Sign in</button>\n</form><div id="help">Private dashboard · Only on this PC</div>\n</div>\n<div id="notice" role="status" aria-live="polite"></div>\n<div id="manage" hidden>\n<header><span class="brand">RAVEN</span><span id="who"></span><button id="lock">Sign out</button></header>\n<nav aria-label="Owner tools"><button id="keys">API Keys</button><button id="codes">Usage Codes</button></nav>\n<h1 id="toolTitle"></h1><p id="explain"></p>\n<div id="remotePanel" class="panel">\n<div class="row"><strong>Lovable connection</strong><button id="refreshBase">Refresh</button></div>\n<p id="remoteStatus"></p><div class="row"><code id="externalBase"></code><button id="copyExternal">Copy URL</button></div>\n<div class="row" style="margin-top:14px"><button class="primary" id="instructions">Copy Lovable prompt</button></div>\n<textarea id="manual" readonly hidden aria-label="Lovable setup instructions" style="width:100%;height:160px;margin-top:12px"></textarea>\n</div>\n<small id="localHeading">Local API · apps on this PC</small>\n<div id="endpoint" class="row"><code id="address">http://127.0.0.1:8787/v1</code><button id="copyBase">Copy address</button></div>\n<section id="maker" class="panel row fields">\n<label>Label (optional)<input id="label" maxlength="60" autocomplete="off"></label>\n<label id="modelRow">Model<select id="scope"><option value="raven-fast">Fast · 9B</option><option value="raven-max">Maximum · 27B</option><option value="all">Both models</option></select></label>\n<label id="countRow" hidden>Extra messages<input id="count" type="number" min="1" max="100000" value="25"></label>\n<label id="remoteRow" style="flex-basis:100%"><input id="remote" type="checkbox" style="display:inline;width:auto;margin:0 8px 0 0">Enable remote access for Lovable</label>\n<button id="create" class="primary">Generate key</button></section>\n<section id="result" class="panel" hidden><strong id="summary"></strong><small id="reminder"></small>\n<input id="value" type="password" aria-label="New secret" readonly autocomplete="off">\n<div class="row"><button class="primary" id="copy">Copy key</button><button id="show">Show</button><button id="done">Done</button></div></section>\n<div class="row"><h2 id="listTitle">Active keys</h2><button id="refresh">Refresh</button></div>\n<div id="list"></div>\n<footer><a href="http://127.0.0.1:8000/" target="_blank" rel="noopener noreferrer">Open local chat ↗</a></footer>\n</div></main><script src="/panel.js"></script></body></html>\n'
OWNER_JS='\'use strict\';\nconst el=id=>document.getElementById(id);\nlet setup=document.body.dataset.mode===\'setup\',session=\'\',timer,keys=location.hash!==\'#codes\',epoch=0;\nconst notice=s=>el(\'notice\').textContent=s;\nfunction setForm(){\n el(\'setupRow\').hidden=el(\'confirmRow\').hidden=!setup;\n el(\'setup\').required=el(\'confirm\').required=setup;\n el(\'password\').autocomplete=setup?\'new-password\':\'current-password\';\n el(\'heading\').textContent=setup?\'Set up your account\':\'Owner sign in\';\n el(\'intro\').textContent=setup?\'Enter the code from your RAVEN terminal. Choose a username and a password with at least 15 characters.\':\'Manage your API keys and usage codes.\';\n el(\'submit\').textContent=setup?\'Save and sign in\':\'Sign in\';\n}\nsetForm();\nfunction wipe(){\n el(\'result\').hidden=true;el(\'maker\').hidden=false;el(\'value\').value=\'\';el(\'value\').type=\'password\';el(\'show\').textContent=\'Show\';el(\'summary\').textContent=\'\';\n}\nfunction lock(){\n epoch++;clearTimeout(timer);session=\'\';wipe();el(\'manage\').hidden=true;el(\'login\').hidden=false;\n el(\'list\').replaceChildren();el(\'who\').textContent=\'\';el(\'label\').value=\'\';el(\'auth\').reset();notice(\'\');setForm();\n}\nasync function api(action,data={}){\n const stamp=epoch;\n const response=await fetch(\'/codes\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\',\'X-Operator\':session},body:JSON.stringify({action,...data})});\n const value=await response.json();\n if(stamp!==epoch)throw Error(\'View changed. Refresh the list to check for changes.\');\n if(!response.ok){if(response.status===401&&session)lock();throw Error(value.detail||\'Could not complete the request.\')}\n return value;\n}\nconst act=name=>keys?\'keys.\'+name:name;\nasync function run(button,job){\n if(button.disabled)return;\n button.disabled=true;notice(\'\');\n try{await job()}catch(err){notice(err.message)}finally{button.disabled=false}\n}\nasync function refresh(){\n const result=await api(act(\'list\')),list=el(\'list\'),items=keys?result.keys:result.items;\n if(keys){\n  el(\'externalBase\').textContent=result.base||\'\';\n  el(\'copyExternal\').disabled=el(\'instructions\').disabled=!result.base;\n  el(\'remoteStatus\').textContent=result.base?\'Wait for “Available on the internet” in your terminal. Use an enabled key in Lovable Secrets. The prompt contains only setup instructions and your API URL.\':\'No public URL yet. Start RAVEN with Tailscale Funnel and press Refresh.\';\n }\n list.replaceChildren();list.textContent=items.length?\'\':(keys?\'No API keys yet.\':\'No codes yet.\');\n for(const item of items){\n  const row=document.createElement(\'div\'),block=document.createElement(\'div\'),title=document.createElement(\'strong\'),desc=document.createElement(\'small\');\n  row.className=\'row item\';block.className=\'grow\';\n  title.textContent=keys?item.label:\'#\'+item.id+(item.label?\' · \'+item.label:\'\');\n  const state=item.revoked?\'Revoked\':item.claimed?(item.remaining?\'Redeemed\':\'Used up\'):\'Ready to share\';\n  desc.textContent=keys?[(item.scope===\'all\'?\'Both models\':item.scope),item.remote?\'Remote enabled\':\'Local only\',item.id,item.calls+\' requests\',item.used?\'Last used \'+item.used+\' UTC\':\'Created \'+item.created+\' UTC\'].join(\' · \'):state+\' · \'+(item.revoked?0:item.remaining)+\' of \'+item.amount+\' left · \'+item.made+\' UTC\';\n  block.append(title,desc);row.append(block);\n  if(keys||(!item.revoked&&item.remaining)){\n   const b=document.createElement(\'button\');b.className=\'revoke\';b.textContent=\'Revoke\';\n   b.onclick=()=>{if(confirm(keys?\'Revoke this key? Apps using it will lose access.\':\'Cancel remaining messages on code #\'+item.id+\'?\'))return run(b,async()=>{\n    await api(act(\'revoke\'),{id:item.id});if(el(\'value\').dataset.id===String(item.id))wipe();await refresh();\n   })};row.append(b);\n  }\n  if(keys){\n   const remote=document.createElement(\'button\');\n   remote.textContent=item.remote?\'Disable remote\':\'Enable remote\';\n   remote.onclick=()=>{if(confirm(item.remote?\'Block this key on the public API?\':\'Allow anyone with this key to call its models remotely?\'))return run(remote,async()=>{\n    await api(\'keys.remote\',{id:item.id,allow:!item.remote});await refresh();\n   })};row.append(remote)\n  }\n  list.append(row);\n }\n}\nasync function view(useKeys){\n keys=useKeys;epoch++;wipe();notice(\'\');el(\'label\').value=\'\';el(\'list\').replaceChildren();\n el(\'keys\').setAttribute(\'aria-pressed\',String(keys));el(\'codes\').setAttribute(\'aria-pressed\',String(!keys));\n el(\'remote\').checked=false;el(\'manual\').hidden=true;\n el(\'remotePanel\').hidden=el(\'localHeading\').hidden=el(\'remoteRow\').hidden=el(\'modelRow\').hidden=el(\'endpoint\').hidden=!keys;el(\'countRow\').hidden=keys;\n el(\'toolTitle\').textContent=keys?\'API keys\':\'Usage codes\';\n el(\'listTitle\').textContent=keys?\'Active keys\':\'Issued codes\';\n el(\'explain\').textContent=keys?\'Choose Both models for Overtime, enable remote access, then generate a key. Copy it now. Existing keys stay local until you enable them.\':\'Guests get six free messages per minute. A code adds extra messages to one browser. The shared limit still applies.\';\n el(\'create\').textContent=keys?\'Generate key\':\'Create code\';el(\'label\').placeholder=keys?\'My app\':\'Who is it for?\';\n await refresh();\n}\nel(\'auth\').onsubmit=e=>{\n e.preventDefault();\n return run(el(\'submit\'),async()=>{\n  const password=el(\'password\').value;\n  if(setup&&password!==el(\'confirm\').value)throw Error(\'The passwords must match.\');\n  const data=await api(setup?\'setup\':\'signin\',{username:el(\'user\').value,password,setupCode:el(\'setup\').value.trim()});\n  session=data.session;setup=false;el(\'auth\').reset();setForm();\n  el(\'who\').textContent=data.name;el(\'login\').hidden=true;el(\'manage\').hidden=false;\n  timer=setTimeout(()=>{lock();notice(\'Session expired. Sign in again.\')},1800000);\n  await view(keys);\n });\n};\nel(\'lock\').onclick=()=>{api(\'lock\').catch(()=>{});lock()};\nwindow.addEventListener(\'pageshow\',event=>{if(event.persisted)location.reload()});\nfor(const tab of [\'keys\',\'codes\'])el(tab).onclick=()=>{if(keys===(tab===\'keys\')||el(\'create\').disabled)return;\n if(!el(\'result\').hidden&&!confirm(\'Did you save it? You cannot view it again after switching.\'))return;\n return run(el(tab),()=>view(tab===\'keys\'))};\nel(\'refresh\').onclick=()=>run(el(\'refresh\'),refresh);\nel(\'create\').onclick=()=>run(el(\'create\'),async()=>{\n const data=await api(act(\'create\'),{label:el(\'label\').value.trim(),scope:el(\'scope\').value,remote:keys&&el(\'remote\').checked,count:Number(el(\'count\').value)});\n el(\'value\').dataset.id=String(data.id);el(\'value\').value=keys?data.key:data.code;\n el(\'value\').type=keys?\'password\':\'text\';el(\'show\').textContent=keys?\'Show\':\'Hide\';\n el(\'summary\').textContent=keys?\'Save your new API key\':\'Your new usage code\';\n el(\'reminder\').textContent=keys?\'Copy it now. Keep this key private.\':\'Copy it now. One guest can redeem it once.\';\n el(\'copy\').textContent=keys?\'Copy key\':\'Copy code\';el(\'label\').value=\'\';\n el(\'remote\').checked=false;el(\'result\').hidden=false;el(\'maker\').hidden=true;await refresh();\n});\nel(\'done\').onclick=()=>{wipe();notice(\'\')};\nel(\'show\').onclick=()=>{const f=el(\'value\');f.type=f.type===\'text\'?\'password\':\'text\';el(\'show\').textContent=f.type===\'text\'?\'Hide\':\'Show\'};\nasync function copy(text){try{await navigator.clipboard.writeText(text);notice(\'Copied.\')}catch{notice(\'Select the text and press Ctrl+C to copy. Use Show first if needed.\')}}\nel(\'copy\').onclick=()=>copy(el(\'value\').value);\nel(\'copyBase\').onclick=()=>copy(el(\'address\').textContent);\nel(\'refreshBase\').onclick=()=>run(el(\'refreshBase\'),refresh);\nel(\'copyExternal\').onclick=()=>copy(el(\'externalBase\').textContent);\nel(\'instructions\').onclick=async()=>{\n const base=el(\'externalBase\').textContent;\n if(!base)return;\n const prompt=`Connect this existing Overtime project to my RAVEN OpenAI-compatible text API on the backend. Use this exact HTTPS API base including the port and /v1 once: ${base}\nAsk for RAVEN_API_KEY through your secure Secrets form only if missing. Use it only on the server as Authorization: Bearer <RAVEN_API_KEY>. Never print, log, put in browser code, send in a query string, or ask for a secret in chat. Do not forward browser headers, cookies or ESPN tokens. Use a fixed server-side base URL. Do not follow redirects with credentials.\nFirst test GET ${base}/models and POST ${base}/chat/completions from the actual deployed backend. Send {"model":"raven-fast","messages":[{"role":"user","content":"Reply OK"}],"stream":false,"max_tokens":12}. Verify a nonempty choices[0].message.content. Report status only and give a clear error if the backend blocks the port, the key is local-only, or RAVEN is offline. Stop before switching providers on failure.\nOnce both tests pass, update createGatewayModel and any direct Groq calls in /api/chat and /api/analyze. Use an OpenAI-compatible chat completions client with the base above. Use raven-fast by default. Offer raven-max as a slower optional choice if /models lists it. Do not call /responses. Remove Groq-only request transforms. Keep the existing signed-in user checks, input limits, data sources, chat history, analytics, streaming, tools, JSON validation and user confirmation before ESPN writes. Limit request size to 256 KiB and keep prompts compact for a 4096-token context. Do not send personal identifiers, unrelated records or credentials to the model. Handle 401, 403, 429 and offline/timeout clearly with no paid fallback. Do not delete previous secrets. Test one chat, a read-only tool call and one analysis without making any ESPN changes. Report what passed and any remaining problem.`;\n try{await navigator.clipboard.writeText(prompt);notice(\'Setup prompt copied. Paste it into your Overtime project chat.\')}\n catch{el(\'manual\').value=prompt;el(\'manual\').hidden=false;el(\'manual\').select();notice(\'Press Ctrl+C to copy the selected instructions.\')}\n};\n'

def expire(q, now, elapsed):
    while q and q[0] <= now-elapsed:
        q.popleft()


def clean():
    now = time.monotonic()
    for key in list(sessions):
        if sessions[key][0] <= now:
            del sessions[key]
    return now


def error(status, text):
    return JSONResponse({"detail":text}, status_code=status)


@app.middleware("http")
async def secure(request: Request, call_next):
    # Authenticate before processing any API body. No operator or Ollama routes are mounted.
    if request.scope["path"].startswith("/v1/"):
        if not PUBLIC_ORIGIN:
            return problem(503,"Public API is offline.")
        return await authorize_api(request,call_next,remote=True)
    if request.method == "POST" and (
        not PUBLIC_ORIGIN or request.headers.get("origin") != PUBLIC_ORIGIN or
        request.headers.get("content-type","").split(";")[0] != "application/json"
    ):
        return error(403,"Use the shared HTTPS link.")
    response = await call_next(request)
    response.headers["Cache-Control"]="no-store"
    response.headers["Content-Security-Policy"]=(
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
    response.headers["Referrer-Policy"]="no-referrer"
    response.headers["X-Content-Type-Options"]="nosniff"
    return response


async def read_json(request, maximum):
    data = bytearray()
    async with asyncio.timeout(12):
        async for chunk in request.stream():
            if len(data)+len(chunk)>maximum:
                raise ValueError
            data.extend(chunk)
    value = json.loads(data)
    if not isinstance(value,dict):
        raise ValueError
    return value


@app.get("/api/status")
async def status():
    try:
        return await raven.status()
    except HTTPException:
        return error(503,"The host needs to start Ollama. Please try again later.")


@app.post("/api/chat")
async def chat(request: Request):
    try:
        data=await read_json(request,65536)
        body=raven.Chat.model_validate(data)
    except (ValueError,TypeError,TimeoutError,RecursionError):
        return error(400,"Please shorten your message and try again.")
    items=body.messages
    if not items[-1].content.strip() or len(items[-1].content)>4000 or any(
            m.role!=("assistant" if i%2 else "user") for i,m in enumerate(items)) or len(items)%2==0:
        return error(400,"Use a message of up to 4,000 characters.")
    now=clean()
    current=sessions.get(request.cookies.get(COOKIE))
    if current is None and visitor(request) and len(sessions)<2048:
        current=sessions.setdefault(request.cookies[COOKIE],(now+LIFETIME,deque()))
    # Cookie-free clients share a rate bucket. The global cap applies to everyone.
    if current is None:
        current=sessions.setdefault("anonymous",(now+LIFETIME,deque()))
    expire(recent,now,60)
    expire(current[1],now,60)
    if len(recent)>=15:
        return error(429,"Please wait a minute before sending another message.")
    if busy.locked():
        return error(429,"RAVEN is answering someone else. Try again shortly.")
    messages=[items[-1].model_dump()]
    remaining=5200-len(items[-1].content)
    for i in range(len(items)-3,-1,-2):
        remaining-=len(items[i].content)+len(items[i+1].content)
        if remaining<0:
            break
        messages[:0]=[items[i].model_dump(),items[i+1].model_dump()]
    payload={"model":raven.MODELS[body.mode],"stream":True,"think":False,"keep_alive":"5m",
             "options":{"num_ctx":4096,"num_predict":900},
             "messages":[{"role":"system","content":raven.SYSTEM}]+messages}
    paid=None
    if len(current[1])>=6:
        paid=charge(visitor(request))
        if paid is None:
            return error(429,"Six free messages used. Wait up to a minute or redeem a code.")
    else:
        current[1].append(now)
    await busy.acquire()
    complete=False
    recent.append(now)
    async def chunks():
        nonlocal complete
        try:
            async with asyncio.timeout(660 if body.mode=="max" else 150):
                async for line in raven.answer(payload):
                    if "error" in json.loads(line):
                        yield raven.event(error="RAVEN is unavailable. Ask the host to check Ollama.")
                        return
                    if json.loads(line).get("done"):
                        complete=True
                    yield line
        except Exception:
            yield raven.event(error="RAVEN could not finish the reply. Please try again.")
    class GuestStream(StreamingResponse):
        async def __call__(self,scope,receive,send):
            try:
                await super().__call__(scope,receive,send)
            finally:
                busy.release()
                if not complete:
                    if paid is not None:
                        refund(paid)
                    else:
                        try:
                            current[1].remove(now)
                        except ValueError:
                            pass
    return GuestStream(chunks(),media_type="application/x-ndjson")


# Only reuse the standalone chat presentation. No owner routes, key UI or local history.
markup,script=raven.PAGE.split("<script>",1)
script=script.split("</script>",1)[0]
# Preserve the two-model selector from the local chat.
markup=markup.replace('maxlength="6000"','maxlength="4000"')
markup=markup.replace('History is stored in this browser.','Guest chats disappear when you refresh or leave.')
markup=markup.replace('Recent chats','This session')
script=script.replace("localStorage.getItem('raven-chats-v1')","null")
script=script.replace("localStorage.setItem('raven-chats-v1',JSON.stringify(chats))","void 0")
script=script.replace("historyList.slice(-24)","historyList.slice(-4)")
script=script.replace("Ollama connected · ","Public chat · ").replace("Model missing. Check ollama list or choose another model.","This model is missing on the host PC. Try the other model.")
script=script.replace("r.body.pipeThrough(new TextDecoderStream())","decodeChunks(r.body)")
script+=r"""
async function* decodeChunks(body){
 const reader=body.getReader(),decoder=new TextDecoder();
 try{
  while(true){
   const {done,value}=await reader.read();
   if(done){yield decoder.decode();break}
   yield decoder.decode(value,{stream:true});
  }
 }finally{reader.releaseLock()}
}
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
"""
markup=markup.replace('<div id="status"', '<div class="privacy">Processed on the host’s PC. Avoid sharing sensitive details.</div><div id="status"')
markup=markup.replace('</style>', '.privacy{text-align:center;color:var(--muted);font-size:12px;margin-top:6px}#status{padding:5px 0 10px;min-height:34px}@media(max-height:600px){.privacy{font-size:11px}} </style>')
markup=markup.replace('<button class="icon" id="theme"', '<button id="useBonus" style="margin-left:auto;font-size:14px;background:var(--card);padding:7px 10px">Redeem code</button><button class="icon" id="theme"')
markup=markup.replace('</style>',"""#redeemBox{max-width:min(92vw,420px);border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:20px;padding:22px}#redeemBox::backdrop{background:#100018bb}#redeemBox p{font-size:14px;color:var(--muted)}#redeemBox input{background:var(--card);width:100%;padding:12px;border-radius:12px;margin-bottom:14px}#applyBonus{background:var(--action);color:white}@media(max-width:420px){.brand{font-size:16px;letter-spacing:2px;gap:2px}header{gap:2px;padding:0 5px}#useBonus{font-size:12px!important}} </style>""")
markup+='<dialog id="redeemBox" aria-labelledby="redeemTitle">\n<div class="row"><strong id="redeemTitle">Redeem code</strong><button id="closeRedeem" aria-label="Close">✕</button></div>\n<p id="leftCount"></p>\n<p>Your first 6 messages per minute are free. Extras apply automatically after that. If the server is busy, try again later.</p>\n<p>Redeem once on this device. Clearing cookies or switching browsers loses access to the balance.</p>\n<input id="bonusInput" maxlength="48" autocomplete="off" aria-label="Usage code" placeholder="RVN-…">\n<button id="applyBonus">Add messages</button><p role="status" id="feedback"></p>\n</dialog>\n'
script=script.replace("if(done)remember();","if(done)remember();syncBalance();")
script+='\n'+"const bonusButton=$('useBonus'),dialog=$('redeemBox');\nfunction showBalance(n){\n bonusButton.textContent=n?'Bonus · '+n:'Redeem code';\n $('leftCount').textContent=n+' extra messages left in this browser.';\n}\nasync function syncBalance(){\n try{const r=await fetch('/bonus');if(r.ok)showBalance((await r.json()).left)}catch{}\n}\nbonusButton.onclick=()=>{dialog.showModal();$('feedback').textContent='';$('bonusInput').focus();syncBalance()};\n$('closeRedeem').onclick=()=>dialog.close();\ndialog.onclose=()=>{$('bonusInput').value=''};\n$('bonusInput').onkeydown=e=>{if(e.key==='Enter')$('applyBonus').click()};\n$('applyBonus').onclick=async()=>{\n const b=$('applyBonus');b.disabled=true;\n try{\n  const r=await fetch('/redeem',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:$('bonusInput').value.trim()})});\n  const x=await r.json();if(!r.ok)throw Error(x.detail||'Could not redeem.');\n  $('bonusInput').value='';showBalance(x.left);$('feedback').textContent='Added '+x.added+' messages.'\n }catch(e){$('feedback').textContent=e.message}finally{b.disabled=false}\n};\nsyncBalance()\n"
GUEST=markup+'<script src="/chat.js"></script></body></html>'


# Add private links only after capturing the guest view.
raven.PAGE = raven.PAGE.replace('<input type="search" id="search"',
    '<button onclick="window.open(\'http://127.0.0.1:8790/#keys\',\'_blank\',\'noopener\')">API Keys</button>'
    '<button onclick="window.open(\'http://127.0.0.1:8790/#codes\',\'_blank\',\'noopener\')">Usage Codes</button>'
    '<input type="search" id="search"',1)

@app.get("/")
async def home(request:Request):
    response=HTMLResponse(GUEST)
    now=clean()
    visit=request.cookies.get(COOKIE) if visitor(request) else secrets.token_urlsafe(32)
    if visit not in sessions and len(sessions)<2048:
        sessions[visit]=(now+LIFETIME,deque())
    response.set_cookie(COOKIE,visit,secure=True,httponly=True,samesite="lax",max_age=365*86400,path="/")
    return response


@app.get("/chat.js")
async def chat_script(request:Request):
    return Response(script,media_type="text/javascript")


@app.get("/hood.png")
async def image():
    return Response(ART,media_type="image/png")


def launch_public():
    global PUBLIC_ORIGIN
    exe=Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Tailscale"/"tailscale.exe"
    if not exe.is_file():
        exe=shutil.which("tailscale")
    if not exe:
        raise RuntimeError("Install Tailscale for Windows from https://tailscale.com/download/windows and sign in.")
    state=json.loads(subprocess.check_output([exe,"status","--json"],timeout=15))
    if state.get("BackendState")!="Running":
        raise RuntimeError("Open Tailscale, connect your account and run this again.")
    host=state["Self"]["DNSName"].rstrip(".").lower()
    if not re.fullmatch(r"[a-z0-9.-]+\.ts\.net",host):
        raise RuntimeError("Check your Tailscale MagicDNS settings.")
    raw=subprocess.check_output([exe,"serve","status","--json"],timeout=15).strip()
    conf={} if raw.lower() in (b"",b"no serve config",b"no serve config.") else (json.loads(raw) or {})
    if "10000" in (conf.get("TCP") or {}) or any(k.endswith(":10000") for k in (conf.get("Web") or {})):
        raise RuntimeError("Tailscale already uses port 10000. Close any older Raven share window first.")
    PUBLIC_ORIGIN="https://"+host+":10000"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
        server=uvicorn.Server(uvicorn.Config(app,proxy_headers=False,access_log=False,
                log_level="warning",limit_concurrency=40,timeout_keep_alive=5))
        thread=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        thread.start()
        for _ in range(200):
            if server.started or not thread.is_alive():
                break
            time.sleep(.025)
        if not server.started:
            raise RuntimeError("Could not start the guest website.")
        print("Public RAVEN chat. Anyone with the link can use Fast and Maximum.")
        print("Lovable API base (after Funnel starts):", PUBLIC_ORIGIN+"/v1")
        print("Enable remote access for your Lovable key in the private owner dashboard.")
        print("Press Ctrl+C here to stop sharing.")
        try:
            print("Share the HTTPS link under Available on the internet.")
            print("Open any setup approval link yourself. Do not share that link.",flush=True)
            subprocess.run([exe,"funnel","--https=10000",str(port)],check=True)
        finally:
            server.should_exit=True
            thread.join(timeout=2)


from contextlib import ExitStack, contextmanager

@contextmanager
def local_service(application,port):
    with socket.socket() as sock:
        if os.name=="nt":
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        else:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try:
            sock.bind(("127.0.0.1",port))
        except OSError as exc:
            raise RuntimeError(f"Port {port} is busy. Stop earlier RAVEN windows with Ctrl+C and try again.") from exc
        server=uvicorn.Server(uvicorn.Config(application,proxy_headers=False,access_log=False,log_level="warning"))
        thread=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started or not thread.is_alive():
                    break
                time.sleep(.025)
            if not server.started:
                raise RuntimeError(f"Could not start port {port}.")
            yield thread
        finally:
            server.should_exit=True
            thread.join(timeout=3)


def launch():
    global PUBLIC_ORIGIN
    prepare()
    setup_keys()
    with ExitStack() as stack:
        threads=[stack.enter_context(local_service(site,port)) for site,port in
                 [(owner,8790),(api,8787),(raven.app,8000)]]
        init_owner("--reset-owner" in sys.argv)
        print("RAVEN owner sign-in:", OWNER_URL)
        if SETUP_CODE:
            print("One-time setup code:",SETUP_CODE)
            print("Use it only on the owner page above. Keep it private.")
        print("Local chat: http://127.0.0.1:8000")
        print("Local API: http://127.0.0.1:8787/v1")
        print("Keep this terminal open. Press Ctrl+C to stop RAVEN.",flush=True)
        if not any(x in sys.argv for x in ("--manager-only","--local","--reset-owner")):
            try:
                try:
                    launch_public()
                finally:
                    PUBLIC_ORIGIN=""
            except (KeyError,ValueError,TypeError,OSError,RuntimeError,subprocess.SubprocessError) as exc:
                print("Public sharing unavailable.",exc)
                print("Check Tailscale sign-in and Funnel permissions. Local services are still running.",flush=True)
            else:
                print("The public link closed. Local services are still running.",flush=True)
        while all(t.is_alive() for t in threads):
            time.sleep(.4)


if __name__=="__main__":
    try:
        launch()
    except (EOFError,KeyboardInterrupt):
        print("RAVEN stopped.")
    except (OSError,RuntimeError,sqlite3.Error) as exc:
        print("Could not start RAVEN.",exc)
        sys.exit(1)
