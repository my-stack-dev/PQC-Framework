"""PostQuantumComputerReady 360 local evidence workspace; Python 3.10+, no packages."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit

from comparison import verify

ROOT = Path(__file__).resolve().parent
ASSETS = {'/': ('index.html', 'text/html'), '/workspace.css': ('workspace.css', 'text/css'),
          '/workspace.js': ('workspace.js', 'text/javascript'),
          '/application-map.html': ('application-map.html', 'text/html'),
          '/framework.html': ('framework.html', 'text/html'),
          '/framework.js': ('framework.js', 'text/javascript'),
          '/framework-data.js': ('framework-data.js', 'text/javascript'),
          '/framework.css': ('framework.css', 'text/css'),
          '/presets.html': ('presets.html', 'text/html'),
          '/presets.js': ('presets.js', 'text/javascript'),
          '/preset-data.js': ('preset-data.js', 'text/javascript'),
          '/presets.css': ('presets.css', 'text/css'),
          '/trends.html': ('trends.html', 'text/html'),
          '/trends.js': ('trends.js', 'text/javascript')}
for name, mime in [('index.html', 'text/html'), ('styles.css', 'text/css'), ('app.js', 'text/javascript'),
                   ('evidence.js', 'text/javascript'), ('groups.js', 'text/javascript'), ('demo.js', 'text/javascript')]:
    ASSETS['/comparison/' + name] = ('comparison/' + name, mime)
# One bundled taxonomy, shared with the direct-from-disk comparator.
GROUPS = json.JSONDecoder().raw_decode((ROOT / 'comparison/groups.js').read_text(encoding='utf-8').split('const QR_GROUPS = ', 1)[1])[0]
NOTICE = 'Imported claims are not independently verified. The digest does not establish who collected the evidence.'


def summarize(snapshot):
    rows = []
    for item in snapshot['observations']:
        group = item['group']
        group_id = next((key for key, entry in GROUPS['classes'].items() if group in entry['names']), 'unknown')
        label = GROUPS['classes'].get(group_id, {}).get('label', 'Unclassified group')
        if item['handshake'] != 'tls13_complete':
            reason = 'incomplete_handshake'
        elif item['trust'] != 'verified':
            reason = 'untrusted_peer'
        elif group_id == 'legacy':
            reason = 'legacy_group'
        elif group_id == 'unknown':
            reason = 'unclassified_group'
        else:
            reason = 'conclusive'
        rows.append({**item, 'group_class': label, 'group_class_id': group_id,
                     'assessment': label if reason == 'conclusive' else 'Inconclusive',
                     'reason': reason, 'next_step': GROUPS['reasons'][reason]})
    return {'policy': GROUPS['policy'], 'total': len(rows), 'conclusive': sum(r['reason'] == 'conclusive' for r in rows),
            'not_assessed': GROUPS['not_assessed'], 'rows': rows}


class Server(HTTPServer):
    def __init__(self, db, port=8765):
        self.db = db
        with closing(self.connect()) as con:
            con.execute('CREATE TABLE IF NOT EXISTS saved (sha256 TEXT PRIMARY KEY, saved_at TEXT NOT NULL, package TEXT NOT NULL)')
            con.commit()
        super().__init__(('127.0.0.1', port), Handler)

    def connect(self):
        return sqlite3.connect(self.db)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def send(self, status, body, mime, filename=None, map_page=False):
        self.send_response(status)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', ("default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" if map_page else "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'"))
        if filename:
            self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def as_json(self, status, result, filename=None):
        self.send(status, json.dumps(result, indent=2).encode(), 'application/json', filename)

    def reject(self, status, msg):
        self.as_json(status, {'error': msg})

    def allowed(self):
        host = f'127.0.0.1:{self.server.server_port}'
        return self.headers.get_all('Host') == [host] and self.headers.get('Origin') in (None, f'http://{host}') and self.headers.get('Sec-Fetch-Site') not in ('cross-site', 'same-site')

    def do_GET(self):
        if not self.allowed():
            return self.reject(403, 'Use the local workspace URL.')
        path = urlsplit(self.path).path
        if path in ASSETS:
            file, mime = ASSETS[path]
            return self.send(200, (ROOT / file).read_bytes(), mime, map_page=(path == '/application-map.html'))
        if path == '/api/history':
            with closing(self.server.connect()) as con:
                records = con.execute('SELECT saved_at, package FROM saved ORDER BY rowid DESC LIMIT 100').fetchall()
            results = []
            for saved_at, raw in records:
                package = verify.parse(raw)
                claim, _ = verify.unpack(package)
                review = summarize(claim)
                results.append({**{k: claim[k] for k in ('kind', 'target', 'captured_at')}, 'sha256': package['sha256'],
                                'saved_at': saved_at, 'total': review['total'], 'conclusive': review['conclusive']})
            return self.as_json(200, results)
        match = re.fullmatch(r'/api/history/([a-f0-9]{64})(?:/(source|review)\.json)?', path)
        if not match:
            return self.reject(404, 'Not found.')
        digest, mode = match.groups()
        with closing(self.server.connect()) as con:
            found = con.execute('SELECT package, saved_at FROM saved WHERE sha256=?', (digest,)).fetchone()
        if not found:
            return self.reject(404, 'Snapshot not found.')
        package = verify.parse(found[0])
        snapshot, _ = verify.unpack(package)
        label = f'postquantumcomputerready-360-{snapshot["kind"]}-{digest[:12]}'
        if mode == 'source':
            return self.as_json(200, package, label + '-source.json')
        result = {'schema': 'qr-snapshot-review-1', 'source_sha256': digest, 'saved_at': found[1], 'notice': NOTICE,
                  **{k: snapshot[k] for k in ('kind', 'target', 'captured_at', 'source')}, **summarize(snapshot)}
        return self.as_json(200, result, label + '-review.json' if mode == 'review' else None)

    def do_POST(self):
        if not self.allowed() or self.headers.get('X-QR-Workspace') != '1':
            return self.reject(403, 'Use the local workspace.')
        if self.path == '/api/demo':
            packages = [verify.read(ROOT / f'comparison/fixtures/{slot}-synthetic.json') for slot in ('before', 'after')]
        elif self.path == '/api/import':
            try:
                lengths = self.headers.get_all('Content-Length') or []
                if len(lengths) != 1 or self.headers.get('Transfer-Encoding') or not re.fullmatch(r'[0-9]{1,8}', lengths[0]):
                    raise ValueError('Content-Length is required.')
                length = int(lengths[0])
                if not 0 < length <= verify.MAX:
                    return self.reject(413, 'Evidence must be 1 byte to 256 KiB.')
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError('Incomplete upload.')
                packages = [verify.parse(raw.decode('utf-8'))]
            except (ValueError, RecursionError, OSError):
                return self.reject(400, 'Could not read the UTF-8 JSON evidence file.')
        else:
            return self.reject(404, 'No such action.')
        try:
            for package in packages:
                _, legacy = verify.unpack(package)
                if legacy:
                    raise ValueError('Legacy evidence lacks required comparison context.')
        except (ValueError, RecursionError) as exc:
            return self.reject(422, 'Evidence nesting is too deep.' if isinstance(exc, RecursionError) else str(exc))
        now = datetime.now(timezone.utc).isoformat(timespec='seconds')
        with closing(self.server.connect()) as con:
            with con:
                for package in packages:
                    con.execute('INSERT OR IGNORE INTO saved VALUES (?, ?, ?)', (package['sha256'], now, json.dumps(package)))
        self.as_json(200, {'saved': [p['sha256'] for p in packages]})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--database', type=Path, default=ROOT / 'workspace.sqlite3')
    args = parser.parse_args()
    with Server(args.database, args.port) as server:
        print(f'Open http://127.0.0.1:{server.server_port}  (Ctrl+C to stop)', flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
