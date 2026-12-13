"""Local regression tests; only the loopback static viewer is contacted."""
import copy
import http.client
import json
from pathlib import Path
import threading
import unittest
from http.server import HTTPServer
import server
import verify

ROOT = Path(__file__).parent / 'fixtures'

def fixture(name):
    return verify.read(ROOT / (name + '.json'))

class VerificationTest(unittest.TestCase):
    def test_reference_hashes(self):
        for side in ('before','after'):
            with self.subTest(side=side):
                raw = fixture(side + '-raw')
                sealed = fixture(side + '-synthetic')
                self.assertEqual(verify.pack(raw),sealed)
                self.assertEqual(verify.unpack(sealed),(raw,False))

    def test_tampering(self):
        with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
            verify.unpack(fixture('tampered-synthetic'))

    def test_noncanonical_even_with_valid_digest(self):
        noncanonical = json.dumps(fixture('before-raw'), indent=2)
        with self.assertRaisesRegex(ValueError,'Noncanonical'):
            verify.unpack({'canonical':noncanonical,'sha256':verify.digest(noncanonical)})

    def test_legacy_is_flagged(self):
        data = {'policy':'QR-TLS-1.0','probes':{},'target':'old.example.com'}
        raw = verify.canonical(data)
        self.assertEqual(verify.unpack({'evidence':data,'canonical':raw,'sha256':verify.digest(raw)}),(data,True))

    def test_incomplete_and_duplicate_context_are_rejected(self):
        raw = fixture('before-raw')
        dup = copy.deepcopy(raw); dup['observations'].append(dup['observations'][0])
        with self.assertRaisesRegex(ValueError,'Duplicate'):
            verify.pack(dup)
        raw['observations'][0]['handshake'] = 'inconclusive'
        with self.assertRaisesRegex(ValueError,'incomplete'):
            verify.pack(raw)

    def test_duplicate_json_keys_fail_cli(self):
        with self.assertRaisesRegex(ValueError,'Duplicate JSON key'):
            verify.parse('{"group":"X25519","group":null}')

class LoopbackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(('127.0.0.1',0),server.Handler)
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True); cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close(); cls.thread.join(timeout=2)

    def request(self, method, path, **kwargs):
        conn = http.client.HTTPConnection('127.0.0.1', self.srv.server_port,timeout=2)
        try:
            conn.request(method,path,**kwargs)
            r=conn.getresponse()
            return r.status, dict(r.getheaders()),r.read()
        finally:
            conn.close()

    def test_local_app_and_static_assets_available_with_no_connect_policy(self):
        for path in ('/','/styles.css','/evidence.js','/demo.js','/app.js'):
            with self.subTest(path=path):
                status, headers, data = self.request('GET',path)
                self.assertEqual(status,200)
                self.assertTrue(data)
                self.assertIn("connect-src 'none'",headers['Content-Security-Policy'])

    def test_original_api_paths_disabled(self):
        self.assertEqual(self.request('GET','/api/session')[0],404)
        self.assertEqual(self.request('GET','/api/tls')[0],404)
        self.assertEqual(self.request('POST','/api/tls')[0],405)

    def test_no_arbitrary_files_or_nonlocal_host(self):
        self.assertEqual(self.request('GET','/verify.py')[0],404)
        self.assertEqual(self.request('GET','/fixtures/before-raw.json')[0],404)
        self.assertEqual(self.request('GET','/', headers={'Host':'unexpected.invalid'})[0],403)
