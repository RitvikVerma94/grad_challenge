"""Resettable local fixture with dummy users and deliberately switchable defects.

DEMO_VULNERABLE=1 (default) demonstrates an ownership leak and a stale success
message. Use only locally. No real credentials or business data belong here.
"""
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOST, PORT = '127.0.0.1', 8765
USERS = {'alice':('alice-demo','user'),'bob':('bob-demo','user'),'admin':('admin-demo','admin')}
LOCK = threading.RLock()
SESSIONS = {}
NOTES = {}
NEXT_ID = 3
VULNERABLE = os.getenv('DEMO_VULNERABLE','1')=='1'


def reset():
    global NEXT_ID
    with LOCK:
        NOTES.clear()
        NOTES.update({1:{'id':1,'owner':'alice','title':'Alice private note'},2:{'id':2,'owner':'bob','title':'Bob private note'}})
        SESSIONS.clear()
        NEXT_ID = 3


reset()
SHELL = '''<!doctype html><html><head><meta charset="utf-8"><title>Assurance workflow fixture</title>
<style>body{font:17px system-ui;max-width:850px;margin:40px auto;padding:20px;background:#faf8f4;color:#312d2a}nav a,button{margin:8px}input{padding:9px;margin:8px}button{padding:9px 15px}article{padding:12px;border:1px solid #ccc}</style></head>
<body><h1>Assurance workflow fixture</h1><nav><a href="/">Catalog</a><a href="/login">Login</a><a href="/notes">My notes</a><a href="/openapi.json">API specification</a></nav>CONTENT</body></html>'''
CATALOG = '''<h2>Catalog</h2><form id="search-form"><label>Search <input id="search" name="search"></label><button>Search</button></form>
<button id="menu" aria-expanded="false">Open menu</button><div id="extra" hidden><a href="/about">About fixture</a></div>
<section id="catalog"></section><button id="next">Next page</button><button id="details">Show details</button>
<dialog id="dialog"><h2>Catalog details</h2><p>Dummy inventory for assessment validation.</p><button id="close">Close details</button></dialog>
<script>let page=1;async function load(){const r=await fetch('/api/catalog?page='+page+'&search='+encodeURIComponent(document.querySelector('#search').value));const d=await r.json();document.querySelector('#catalog').textContent=JSON.stringify(d)}
document.querySelector('#next').onclick=()=>{page=page===1?2:1;load()};document.querySelector('#search-form').onsubmit=e=>{e.preventDefault();page=1;load()};
document.querySelector('#menu').onclick=()=>{const m=document.querySelector('#menu');m.setAttribute('aria-expanded',m.getAttribute('aria-expanded')==='true'?'false':'true');document.querySelector('#extra').hidden=!document.querySelector('#extra').hidden};
document.querySelector('#details').onclick=()=>document.querySelector('#dialog').showModal();document.querySelector('#close').onclick=()=>document.querySelector('#dialog').close();load();</script>'''
LOGIN = '''<h2>Sign in</h2><form id="login-form"><label>Username<input id="username" autocomplete="username"></label>
<label>Password<input id="password" type="password" autocomplete="current-password"></label><button id="sign-in">Sign in</button></form><div id="login-result"></div>
<script>document.querySelector('#login-form').onsubmit=async e=>{e.preventDefault();const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.querySelector('#username').value,password:document.querySelector('#password').value})});const d=await r.json();document.querySelector('#login-result').innerHTML=r.ok?'<h2 id="signed-in">Signed in as '+d.user+'</h2>':'Login failed'};</script>'''
NOTES_PAGE = '''<h2>My notes</h2><div id="identity"></div><div id="notes"></div><form id="note-form"><label>Optional local label<input id="note-extra"></label><label>Note title<input id="note-title" required></label><button id="save-note">Save note</button></form><div id="save-result"></div>
<script>async function refresh(){const r=await fetch('/api/notes');document.querySelector('#notes').textContent=JSON.stringify(await r.json());const u=await fetch('/api/me');document.querySelector('#identity').textContent=JSON.stringify(await u.json())}refresh();
document.querySelector('#note-form').onsubmit=async e=>{e.preventDefault();const title=document.querySelector('#note-title').value;const r=await fetch('/api/notes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title})});const d=await r.json();document.querySelector('#save-result').textContent=r.ok?('SAVE_MESSAGE'):'Sign in required';refresh()};</script>'''


def specification(base):
    ok = {'description':'Success','content':{'application/json':{'schema':{'type':'object'}}}}
    return {'openapi':'3.0.3','info':{'title':'Assurance fixture API','version':'1.0'},'servers':[{'url':base}],
        'paths':{
            '/api/catalog':{'get':{'parameters':[{'name':'page','in':'query','schema':{'type':'integer','minimum':1,'maximum':2}},
                {'name':'search','in':'query','schema':{'type':'string','maxLength':12}}],'responses':{'200':ok}}},
            '/api/me':{'get':{'responses':{'200':ok,'401':{'description':'Login required'}}}},
            '/api/notes':{'get':{'responses':{'200':ok,'401':{'description':'Login required'}}},
                'post':{'requestBody':{'required':True,'content':{'application/json':{'schema':{'type':'object','required':['title'],'properties':{'title':{'type':'string','minLength':1,'maxLength':80}}}}}},'responses':{'201':ok,'401':{'description':'Login required'}}}},
            '/api/notes/{id}':{'parameters':[{'name':'id','in':'path','required':True,'schema':{'type':'integer','minimum':1,'maximum':10}}],
                'get':{'responses':{'200':ok,'401':{'description':'Login required'},'403':{'description':'Forbidden'},'404':{'description':'Missing'}}}},
            '/api/broken':{'get':{'responses':{'200':ok}}}}}


class Handler(BaseHTTPRequestHandler):
    def user(self):
        cookies = dict(p.strip().split('=',1) for p in self.headers.get('Cookie','').split(';') if '=' in p)
        return SESSIONS.get(cookies.get('demo_session'))

    def respond(self,status,value,kind='application/json',headers=None):
        body = value if isinstance(value,bytes) else (json.dumps(value).encode() if kind=='application/json' else value.encode())
        self.send_response(status)
        self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        for key,value in (headers or {}).items():
            self.send_header(key,value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts=urlsplit(self.path)
        path,query=parts.path,parse_qs(parts.query)
        with LOCK:
            user=self.user()
            if path in {'/','/login','/notes','/about'}:
                content={'/':CATALOG,'/login':LOGIN,'/notes':NOTES_PAGE.replace('SAVE_MESSAGE', 'Saved' if VULNERABLE else "Saved: '+title+'"),
                         '/about':'<h2>Resettable fixture</h2><p>Dummy users, pagination, forms, dialogs and ownership checks.</p>'}[path]
                return self.respond(200,SHELL.replace('CONTENT',content),'text/html; charset=utf-8')
            if path=='/health':
                return self.respond(200,{'ok':True,'fixture':True,'vulnerable':VULNERABLE})
            if path=='/openapi.json':
                return self.respond(200,specification(f'http://127.0.0.1:{self.server.server_port}'))
            if path in {'/api/catalog','/api/items'}:
                try: page=max(1,min(2,int(query.get('page',['1'])[0])))
                except ValueError: return self.respond(400,{'error':'Invalid page'})
                items=[{'id':i,'name':f'demo-item-{i}'} for i in range(1,7)]
                search=query.get('search',[''])[0].lower()
                items=[i for i in items if search in i['name']]
                return self.respond(200,{'items':items[(page-1)*3:page*3],'page':page})
            if path=='/api/broken':
                return self.respond(500 if VULNERABLE else 200,{'message':'Deliberate fixture response'})
            if path=='/api/me':
                return self.respond(200 if user else 401,{'user':user,'role':USERS[user][1] if user else None})
            if path=='/api/notes':
                if not user: return self.respond(401,{'error':'Login required'})
                return self.respond(200,{'items':[n for n in NOTES.values() if n['owner']==user or user=='admin']})
            if path.startswith('/api/notes/'):
                if not user: return self.respond(401,{'error':'Login required'})
                try: note=NOTES.get(int(path.rsplit('/',1)[-1]))
                except ValueError: note=None
                if not note: return self.respond(404,{'error':'Missing'})
                if note['owner']!=user and user!='admin' and not VULNERABLE:
                    return self.respond(403,{'error':'Forbidden'})
                return self.respond(200,note)
            return self.respond(404,{'error':'Missing'})

    def do_POST(self):
        global NEXT_ID
        try: data=json.loads(self.rfile.read(min(64001,int(self.headers.get('Content-Length','0')))) or b'{}')
        except (ValueError,TypeError): return self.respond(400,{'error':'Invalid JSON'})
        path=urlsplit(self.path).path
        with LOCK:
            if path=='/api/reset':
                if data.get('confirm')!='reset-disposable-fixture': return self.respond(400,{'error':'Confirmation required'})
                reset()
                return self.respond(200,{'reset':True})
            if path=='/api/login':
                user=data.get('username')
                if user not in USERS or data.get('password')!=USERS[user][0]:
                    return self.respond(401,{'error':'Invalid credentials'})
                token=secrets.token_urlsafe(24)
                SESSIONS[token]=user
                return self.respond(200,{'user':user},headers={'Set-Cookie':f'demo_session={token}; HttpOnly; SameSite=Lax; Path=/'})
            if path=='/api/notes':
                user=self.user()
                if not user: return self.respond(401,{'error':'Login required'})
                title=data.get('title','')
                if not isinstance(title,str) or not 1<=len(title)<=80: return self.respond(400,{'error':'Invalid title'})
                note={'id':NEXT_ID,'owner':user,'title':title}
                NOTES[NEXT_ID]=note
                NEXT_ID+=1
                return self.respond(201,note)
            return self.respond(404,{'error':'Missing'})

    def do_DELETE(self):
        with LOCK:
            user=self.user()
            try: ident=int(urlsplit(self.path).path.rsplit('/',1)[-1])
            except ValueError: return self.respond(404,{'error':'Missing'})
            note=NOTES.get(ident)
            if not user: return self.respond(401,{'error':'Login required'})
            if not note: return self.respond(404,{'error':'Missing'})
            if note['owner']!=user and user!='admin': return self.respond(403,{'error':'Forbidden'})
            del NOTES[ident]
            return self.respond(200,{'deleted':ident})

    def log_message(self,*args):
        pass


if __name__=='__main__':
    print(f'Disposable fixture at http://{HOST}:{PORT}; dummy users alice/bob/admin; Ctrl+C to stop.',flush=True)
    try:
        ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
    except KeyboardInterrupt:
        pass
