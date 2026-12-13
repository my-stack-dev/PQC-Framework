"""Optional static loopback viewer, no assessment API and no outbound connections."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
ROUTES = {
    '/application-map.html': ('../application-map.html','text/html; charset=utf-8'),
    '/': ('index.html','text/html; charset=utf-8'),
    '/index.html': ('index.html','text/html; charset=utf-8'),
    '/styles.css': ('styles.css','text/css; charset=utf-8'),
    '/evidence.js': ('evidence.js','text/javascript; charset=utf-8'),
    '/groups.js': ('groups.js','text/javascript; charset=utf-8'),
    '/app.js': ('app.js','text/javascript; charset=utf-8'),
    '/demo.js': ('demo.js','text/javascript; charset=utf-8'),
}

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}':
            self.send_error(403)
            return
        if self.path not in ROUTES:
            self.send_error(404)
            return
        name, content_type = ROUTES[self.path]
        path = ROOT / name
        if not path.is_file():
            self.send_error(404)
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" if self.path == '/application-map.html' else CSP)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        self.send_error(405)

if __name__ == '__main__':
    with HTTPServer(('127.0.0.1',8765), Handler) as server:
        print('PostQuantumComputerReady 360: http://127.0.0.1:8765 (optional local viewer)', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
