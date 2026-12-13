import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from server import Server


class Workspace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / 'test.db'
        self.start()

    def start(self):
        self.server = Server(self.db, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .02})
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def tearDown(self):
        self.stop()
        self.tmp.cleanup()

    def call(self, method, path, body=None, **headers):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            conn.request(method, path, body, headers)
            r = conn.getresponse()
            data = r.read()
            return r.status, json.loads(data) if r.headers.get('Content-Type','').startswith('application/json') else data
        finally:
            conn.close()

    def test_demo_persists_without_duplicates(self):
        for _ in range(2):
            self.assertEqual(self.call('POST','/api/demo', **{'X-QR-Workspace':'1'})[0], 200)
        self.stop()
        self.start()
        code, rows = self.call('GET','/api/history')
        self.assertEqual(code, 200)
        self.assertEqual(sorted((r['conclusive'],r['total'],r['kind']) for r in rows),[(1,2,'synthetic'),(3,3,'synthetic')])
        for row in rows:
            root = '/api/history/' + row['sha256']
            self.assertEqual(self.call('GET', root + '/source.json')[1]['sha256'],row['sha256'])
            self.assertEqual(self.call('GET', root + '/review.json')[1]['kind'],'synthetic')

    def test_valid_and_tampered_import(self):
        for f, code in [('before-synthetic.json',200),('tampered-synthetic.json',422)]:
            self.assertEqual(self.call('POST','/api/import',(Path('comparison/fixtures')/f).read_bytes(), **{'X-QR-Workspace':'1'})[0], code)
        self.assertEqual(len(self.call('GET','/api/history')[1]),1)

    def test_rejects_oversize_malformed_and_duplicate(self):
        for body,code in [(b'x'*262145,413),(b'{',400),(b'{"sha256":0,"sha256":1}',400)]:
            self.assertEqual(self.call('POST','/api/import',body,**{'X-QR-Workspace':'1'})[0],code)
        self.assertEqual(self.call('GET','/api/history')[1],[])

    def test_review_export_has_provenance_reason_and_scope(self):
        body = self.call('POST','/api/demo', **{'X-QR-Workspace':'1'})[1]
        rev = self.call('GET','/api/history/'+body['saved'][1]+'/review.json')[1]
        self.assertEqual(rev['policy'], 'qr-tls-groups-2')
        self.assertEqual(rev['source_sha256'],body['saved'][1])
        self.assertIn('saved_at', rev)
        self.assertIn('TLS CertificateVerify signature',rev['not_assessed'])
        self.assertEqual(rev['rows'][1]['reason'],'untrusted_peer')
        self.assertEqual(rev['rows'][1]['group_class_id'],'hybrid')

    def test_map_is_linked_from_both_views(self):
        for view in ('/', '/comparison/index.html'):
            code, page = self.call('GET', view)
            self.assertEqual(code, 200)
            self.assertIn(b'application-map.html', page)
        code, page = self.call('GET', '/application-map.html')
        self.assertEqual(code, 200)
        self.assertIn(b'Menu &amp; control index', page)
        self.assertIn(b'Offline boundary', page)
        self.assertNotIn(b'<script', page)

    def test_no_scan_routes_and_local_boundary(self):
        self.assertEqual(self.call('POST','/api/assessments',b'{}',**{'X-QR-Workspace':'1'})[0],404)
        self.assertEqual(self.call('POST','/api/demo')[0],403)
        self.assertEqual(self.call('POST','/api/demo',**{'X-QR-Workspace':'1','Origin':'https://example.invalid'})[0],403)
        self.assertEqual(self.call('GET','/api/history',Host='example.invalid')[0],403)
        self.assertEqual(self.call('GET','/workspace.sqlite3')[0],404)


if __name__ == '__main__':
    unittest.main()
