"""RAVEN with model-specific API keys. Save beside raven.py and run this file instead.
Two loopback services: 8000 for local chat and key management, 8787 for API clients.
Do not expose port 8000 or Ollama to the network. No external tunnel is started.
"""
import asyncio
from collections import deque
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import threading
import time

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

try:
    import raven
except ModuleNotFoundError as exc:
    if exc.name == "raven":
        raise SystemExit("Place this file in the same backend folder as raven.py.")
    raise

DB = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "RavenLocal" / "model_keys.sqlite"
MODELS = {"raven-fast": raven.MODELS["fast"], "raven-max": raven.MODELS["max"]}
OLLAMA = "http://127.0.0.1:11434"
LIMIT = 256*1024
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
gate = asyncio.Semaphore(1)
PIN = f"{secrets.randbelow(10**10):010d}"
failures = deque()
sessions = {}


def setup():
    DB.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(DB)) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS tokens (
           id TEXT PRIMARY KEY, label TEXT NOT NULL, scope TEXT NOT NULL,
           digest TEXT UNIQUE NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP,
           used TEXT, calls INTEGER DEFAULT 0)""")
        db.commit()


def digest(key):
    return hashlib.sha256(key.encode()).hexdigest()


def lookup(value):
    method, _, token = value.partition(" ")
    if method.lower() != "bearer" or not token.startswith("sk-raven-") or len(token)>128:
        return None
    with closing(sqlite3.connect(DB)) as db:
        return db.execute("SELECT id,scope FROM tokens WHERE digest=?", (digest(token),)).fetchone()


def problem(status, text):
    return JSONResponse({"error":{"message":text,"type":"raven_error","code":str(status)}},
                        status_code=status, headers={"Cache-Control":"no-store"})


@raven.app.post("/admin/keys", include_in_schema=False)
async def manage(request: Request):
    host = request.headers.get("host")
    if (host not in {"localhost:8000","127.0.0.1:8000"} or
            request.headers.get("origin") != "http://"+host or
            request.headers.get("content-type") != "application/json"):
        return problem(403,"Use the RAVEN page on this computer.")
    try:
        data = await request.json()
        if not isinstance(data,dict):
            raise ValueError
    except (ValueError, RecursionError):
        return problem(400,"Invalid request.")
    action = data.get("action")
    now = time.monotonic()
    for s in list(sessions):
        if sessions[s] <= now:
            del sessions[s]
    if action == "unlock":
        while failures and failures[0] < now-60:
            failures.popleft()
        if len(failures)>=5:
            return problem(429,"Wait a minute before trying again.")
        if not secrets.compare_digest(str(data.get("code","")).encode(), PIN.encode()):
            failures.append(now)
            return problem(401,"Check the owner code in your RAVEN terminal.")
        session = secrets.token_urlsafe(32)
        sessions[session] = now+1200
        return {"session":session}
    session = request.headers.get("x-raven-owner","")
    if session not in sessions:
        return problem(401,"Unlock with the current terminal code.")
    if action=="lock":
        del sessions[session]
        return {"locked":True}
    with closing(sqlite3.connect(DB)) as db:
        db.row_factory = sqlite3.Row
        if action=="list":
            rows = db.execute("SELECT id,label,scope,created,used,calls FROM tokens ORDER BY rowid DESC")
            return {"keys":[dict(row) for row in rows]}
        if action=="create":
            scope = data.get("scope")
            name = data.get("label","")
            if scope not in (*MODELS,"all") or not isinstance(name,str) or len(name)>60:
                return problem(400,"Check name and model.")
            ident = secrets.token_hex(6)
            token = "sk-raven-"+ident+"-"+secrets.token_urlsafe(32)
            db.execute("INSERT INTO tokens(id,label,scope,digest) VALUES(?,?,?,?)",
                       (ident, name.strip() or "Untitled key", scope, digest(token)))
            db.commit()
            return {"key":token, "id":ident}
        if action=="revoke" and isinstance(data.get("id"),str):
            count = db.execute("DELETE FROM tokens WHERE id=?",(data["id"],)).rowcount
            db.commit()
            return {"revoked":bool(count)}
    return problem(400,"Unknown action.")


@app.middleware("http")
async def guard(request: Request, call_next):
    if request.headers.get("origin") or request.headers.get("sec-fetch-site"):
        return problem(403,"Use a server or local API client. Keep keys out of frontend code.")
    headers = request.headers.getlist("authorization")
    row = lookup(headers[0]) if len(headers)==1 else None
    if not row:
        return problem(401,"Missing or invalid RAVEN key.")
    request.state.key_id,request.state.scope=row
    response=await call_next(request)
    response.headers["Cache-Control"]="no-store"
    return response


@app.get("/v1/models")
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
async def chat(request: Request):
    if request.headers.get("content-type","").split(";")[0].strip().lower() != "application/json":
        return problem(415, "Expected JSON.")
    buf = bytearray()
    async for part in request.stream():
        if len(buf)+len(part) > LIMIT:
            return problem(413, "Reduce the request size.")
        buf.extend(part)
    try:
        data = json.loads(buf)
        scope = request.state.scope
        if isinstance(data, dict) and scope != "all":
            if data.setdefault("model",scope) != scope:
                return problem(403,"This key cannot use that model.")
        body = payload(data)
    except (ValueError, TypeError, RecursionError):
        return problem(400, "Use raven-fast or raven-max and text chat messages.")
    if gate.locked():
        return problem(429,"RAVEN is busy. Try again shortly.")
    with closing(sqlite3.connect(DB)) as db:
        changed = db.execute("UPDATE tokens SET used=CURRENT_TIMESTAMP,calls=calls+1 WHERE id=?",
                             (request.state.key_id,)).rowcount
        db.commit()
    if not changed:
        return problem(401, "Key revoked.")
    await gate.acquire()
    client = httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(180,connect=5))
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
            async def chunks():
                try:
                    async for chunk in upstream.aiter_bytes():
                        yield chunk
                finally:
                    await release()
            streaming = True
            return StreamingResponse(chunks(),media_type="text/event-stream")
        return Response(await upstream.aread(),media_type="application/json")
    except httpx.HTTPError:
        return problem(503,"RAVEN is offline or timed out. Check Ollama.")
    finally:
        if not streaming:
            await release()


PANEL = r"""<style>
#openKeys{border:1px solid var(--line);font-weight:500}
#keysDialog{box-sizing:border-box;width:min(660px,94vw);max-height:90dvh;overflow:auto;overscroll-behavior:contain;padding:clamp(15px,4vw,30px);background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:23px;box-shadow:0 24px 110px #11001580}
#keysDialog::backdrop{background:#0b010fc2;backdrop-filter:blur(6px)}
#keysDialog h2{font:34px Georgia,serif;margin:0}
#keysDialog h3{margin:18px 0 8px;font-size:16px}
#keysDialog p,#keysDialog small{color:var(--muted);font-size:14px;line-height:1.45}
#keysDialog .keyrow{display:flex;align-items:center;gap:10px;flex-wrap:wrap;justify-content:space-between}
#keysDialog input,#keysDialog select{display:block;margin:5px 0;width:100%;padding:10px 12px;border-radius:10px;background:var(--card);border:1px solid var(--line);font-size:16px;color:var(--ink)}
#keysDialog label{flex:1 1 180px;font-size:14px}
#keysDialog button{font-size:14px;padding:10px 14px;background:var(--hover)}
#keysDialog .keyprimary{background:var(--action);color:white}
#keysDialog code{overflow-wrap:anywhere;font-size:14px}
#keysDialog .keyitem{padding:12px 0;border-top:1px solid #aa73a64a}
#keysDialog .keyitem>div{flex:1 1 210px;overflow-wrap:anywhere}
#keysDialog small{display:block}
#keysDialog #keySecret{border:1px solid var(--line);padding:13px;border-radius:12px;margin-top:16px}
#keysDialog #keyValue{font:14px monospace}
#keyNotice{min-height:18px;font-size:14px;margin-top:8px;color:var(--accent)}
#keyCode{letter-spacing:3px}
</style>
<dialog id="keysDialog" aria-labelledby="keyHeading">
<div class="keyrow"><h2 id="keyHeading">API Keys</h2><button id="keyClose" aria-label="Close key manager">Close</button></div>
<section id="keyUnlock">
<p>Enter the owner code printed in your VS Code terminal when RAVEN started.</p>
<label>Owner code<input type="password" inputmode="numeric" maxlength="10" id="keyCode" autocomplete="off"></label>
<button class="keyprimary" id="keyEnter">Unlock</button>
</section>
<section id="keyDashboard" hidden>
<h3>Local API address</h3>
<div class="keyrow"><code id="keyBase">http://127.0.0.1:8787/v1</code><button id="copyBase">Copy address</button></div>
<p>Use a compatible app on this PC. Keep keys in a backend or a private app setting.</p>
<section id="keyMaker">
<div class="keyrow">
<label>Key name (optional)<input maxlength="60" type="text" placeholder="My project" autocomplete="off" id="keyLabel"></label>
<label>Allow access to<select id="keyScope"><option value="raven-fast">Fast · 9B</option><option value="raven-max">Maximum · 27B</option><option value="all">Both models</option></select></label>
</div>
<div class="keyrow"><button class="keyprimary" id="keyCreate">＋ Generate key</button><button id="keyLock">Lock</button></div>
</section>
<div id="keySecret" hidden>
<strong>Save this key now</strong><small>This is the only time the full key is shown.</small>
<input id="keyValue" type="password" readonly autocomplete="off" aria-label="New key">
<div class="keyrow"><button id="keyCopy" class="keyprimary">Copy key</button><button id="keyShow">Show</button><button id="keyDone">Done</button></div>
</div>
<div class="keyrow"><h3>Active keys</h3><button id="keyRefresh">Refresh</button></div>
<input type="search" id="keySearch" placeholder="Search by name, model or ID" aria-label="Search keys">
<div id="keyList"></div>
</section>
<div role="status" id="keyNotice"></div>
</dialog>
<script>
(()=>{
const el=id=>document.getElementById(id), box=el('keysDialog');
let session='',entries=[],timeout;
const notify=message=>el('keyNotice').textContent=message;
function wipe(){
 el('keyValue').value='';el('keyValue').type='password';el('keyShow').textContent='Show';
 el('keySecret').hidden=true;el('keyMaker').hidden=false
}
function lock(){
 clearTimeout(timeout);session='';entries=[];wipe();el('keyCode').value='';el('keySearch').value='';
 el('keyList').replaceChildren();el('keyDashboard').hidden=true;el('keyUnlock').hidden=false
}
async function api(action,params={}){
 const r=await fetch('/admin/keys',{method:'POST',cache:'no-store',headers:{'Content-Type':'application/json','X-Raven-Owner':session},body:JSON.stringify({action,...params})});
 const data=await r.json();
 if(!r.ok){if(r.status===401)lock();throw Error(data.error?.message||'Please restart RAVEN.')}
 return data
}
async function run(button,fn){
 if(button.disabled)return;
 button.disabled=true;notify('');
 try{await fn()}catch(e){notify(e.message)}finally{button.disabled=false}
}
function drawKeys(){
 const list=el('keyList'), term=el('keySearch').value.toLowerCase();
 list.replaceChildren();
 for(const k of entries){
  const model=k.scope==='all'?'raven-fast + raven-max':k.scope;
  if(!(k.label+' '+model+' '+k.id).toLowerCase().includes(term))continue;
  const row=document.createElement('div');row.className='keyrow keyitem';
  const desc=document.createElement('div'),title=document.createElement('strong');
  title.textContent=k.label;desc.append(title);
  for(const text of [model+' · '+k.id, k.calls+' requests · '+(k.used?'Last used '+k.used+' UTC':'Created '+k.created+' UTC')]){
   const line=document.createElement('small');line.textContent=text;desc.append(line)
  }
  const revoke=document.createElement('button');revoke.textContent='Revoke';
  revoke.onclick=()=>{if(confirm('Revoke '+k.label+' ('+k.id+')? Apps using it will stop working.'))run(revoke,async()=>{
    await api('revoke',{id:k.id});if(el('keyValue').value.startsWith('sk-raven-'+k.id+'-'))wipe();
    await refresh();notify('Key revoked.')
  })};
  row.append(desc,revoke);list.append(row)
 }
 if(!list.children.length)list.textContent=term?'No matching keys.':'No keys yet.'
}
async function refresh(){entries=(await api('list')).keys;drawKeys()}
el('openKeys').onclick=()=>{
 menu(false);notify('');box.showModal();
 if(session){run(el('keyRefresh'),refresh)}else el('keyCode').focus()
};
el('keyClose').onclick=()=>box.close();
box.onclose=()=>{wipe();el('keyCode').value='';el('menu').focus()};
box.oncancel=e=>{if(el('keyCreate').disabled)e.preventDefault()};
el('keyEnter').onclick=()=>run(el('keyEnter'),async()=>{
 const code=el('keyCode').value.trim();el('keyCode').value='';
 session=(await api('unlock',{code})).session;
 timeout=setTimeout(()=>{lock();notify('Session expired. Unlock again.')},1200000);
 el('keyDashboard').hidden=false;el('keyUnlock').hidden=true;await refresh()
});
el('keyCode').onkeydown=e=>{if(e.key==='Enter')el('keyEnter').click()};
el('keyLock').onclick=()=>{api('lock').catch(()=>{});lock();notify('Locked.')};
el('keyRefresh').onclick=()=>run(el('keyRefresh'),refresh);
el('keySearch').oninput=drawKeys;
el('keyCreate').onclick=()=>run(el('keyCreate'),async()=>{
 el('keyClose').disabled=el('keyLock').disabled=true;
 try{
  const data=await api('create',{label:el('keyLabel').value.trim(),scope:el('keyScope').value});
  el('keyValue').value=data.key;el('keySecret').hidden=false;el('keyMaker').hidden=true;
  el('keyLabel').value='';el('keySearch').value='';el('keyCopy').focus();await refresh()
 }finally{el('keyClose').disabled=el('keyLock').disabled=false}
});
el('keyDone').onclick=()=>{wipe();notify('');el('keyLabel').focus()};
el('keyShow').onclick=()=>{
 const field=el('keyValue');field.type=field.type==='text'?'password':'text';
 el('keyShow').textContent=field.type==='text'?'Hide':'Show'
};
async function copy(text){
 try{await navigator.clipboard.writeText(text);notify('Copied.')}
 catch{notify('Clipboard unavailable. Select the text and copy it manually.')}
}
el('keyCopy').onclick=()=>copy(el('keyValue').value);
el('copyBase').onclick=()=>copy(el('keyBase').textContent);
})();
</script>
"""

raven.PAGE = raven.PAGE.replace('<input type="search" id="search"',
    '<button id="openKeys">API Keys</button><input type="search" id="search"', 1
    ).replace('</body>', PANEL + '</body>', 1)


def main():
    setup()
    with socket.socket() as websock, socket.socket() as apisock:
        try:
            for sock in (websock, apisock):
                if os.name == "nt":
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                else:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            websock.bind(("127.0.0.1", 8000))
            apisock.bind(("127.0.0.1", 8787))
        except OSError:
            print("Port 8000 or 8787 is busy. Stop earlier RAVEN servers with Ctrl+C and retry.")
            return
        config = dict(proxy_headers=False, access_log=False, log_level="warning")
        api_server = uvicorn.Server(uvicorn.Config(app, **config))
        web_server = uvicorn.Server(uvicorn.Config(raven.app, **config))
        thread = threading.Thread(target=api_server.run, kwargs={"sockets":[apisock]}, daemon=True)
        thread.start()
        for _ in range(200):
            if api_server.started or not thread.is_alive():
                break
            time.sleep(.025)
        if not api_server.started:
            api_server.should_exit=True
            raise SystemExit("Could not launch the local API.")
        print("RAVEN  http://127.0.0.1:8000   |   API  http://127.0.0.1:8787/v1")
        print("Owner code:", PIN, flush=True)
        print("Use this private code in Menu > API Keys. It changes each restart.")
        print("Keep this window open. Ctrl+C stops both servers.",flush=True)
        try:
            web_server.run(sockets=[websock])
        finally:
            api_server.should_exit=True
            thread.join(timeout=3)


if __name__ == "__main__":
    main()
