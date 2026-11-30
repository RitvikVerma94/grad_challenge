"""Local-only fixture. Dummy data; intentionally omits security headers."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

HOST, PORT = '127.0.0.1', 8765
PAGE = b'''<!doctype html><html><head><title>VAPT Local Demo</title></head>
<body><h1>VAPT Local Demo</h1><button id="load">Load demo API</button>
<pre id="result"></pre><script>
document.querySelector('#load').onclick = async () => {
 const marker = new URLSearchParams(location.search).get('run') || 'manual';
 const r = await fetch('/api/items?run=' + encodeURIComponent(marker));
 document.querySelector('#result').textContent = JSON.stringify(await r.json());
};</script></body></html>'''

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = urlsplit(self.path).path
        if path == '/':
            body, kind, status = PAGE, 'text/html; charset=utf-8', 200
        elif path == '/health':
            body, kind, status = b'{"app":"vapt-local-fixture","ok":true}', 'application/json', 200
        elif path == '/api/items':
            body = json.dumps({'items': [{'id': 1, 'name': 'demo-item'}]}).encode()
            kind, status = 'application/json', 200
        else:
            body, kind, status = b'Not found', 'text/plain', 404
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

if __name__ == '__main__':
    print(f'Dummy fixture at http://{HOST}:{PORT}; Ctrl+C to stop.', flush=True)
    try:
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        pass
