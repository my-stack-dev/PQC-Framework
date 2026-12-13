"""Seal or check saved TLS evidence, offline, using Python 3.10+ standard library."""
import argparse
import datetime as dt
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

MAX = 256 * 1024
SCHEMA = 'qr-tls-snapshot-1'

def canonical(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False)

def fields(value, spec):
    return isinstance(value, dict) and value.keys() == set(spec.split())

def text(value, limit):
    return isinstance(value, str) and len(value) <= limit and bool(re.fullmatch(r'[!-~](?:[ -~]*[!-~])?', value))

def validate(o):
    if not fields(o, 'schema kind target captured_at source observations') or o['schema'] != SCHEMA:
        raise ValueError('Unsupported snapshot schema or fields.')
    if o['kind'] not in ('observed', 'synthetic') or not text(o['source'], 140):
        raise ValueError('Missing or invalid evidence kind or source.')
    if not text(o['target'], 253) or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', o['target']):
        raise ValueError('Enter a lowercase DNS hostname, not a URL.')
    if o['target'].endswith('.invalid') and o['kind'] != 'synthetic':
        raise ValueError('A reserved .invalid fixture hostname cannot be labelled observed.')
    if not isinstance(o['captured_at'], str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', o['captured_at']):
        raise ValueError('Invalid UTC capture timestamp.')
    dt.datetime.fromisoformat(o['captured_at'][:-1] + '+00:00')
    if not isinstance(o['observations'], list) or not 1 <= len(o['observations']) <= 100:
        raise ValueError('A snapshot needs 1 to 100 observations.')
    seen = set()
    context = 'path vantage offer trust_profile'.split()
    for r in o['observations']:
        if not fields(r, 'path vantage offer trust_profile handshake group trust') or not all(text(r[k], 100) for k in context):
            raise ValueError('Missing or invalid path, vantage, offer or trust profile.')
        group = r['group']
        if r['handshake'] not in ('tls13_complete', 'inconclusive') or r['trust'] not in ('verified', 'failed', 'unknown') or (group is not None and (not isinstance(group, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', group))):
            raise ValueError('Invalid handshake, group or trust value.')
        if r['handshake'] != 'tls13_complete' and (group is not None or r['trust'] == 'verified'):
            raise ValueError('An incomplete handshake cannot claim a negotiated group or verified trust.')
        ident = tuple(r[k] for k in context)
        if ident in seen:
            raise ValueError('Duplicate observation context.')
        seen.add(ident)

def digest(canonical_text):
    return hashlib.sha256(canonical_text.encode('utf-8')).hexdigest()

def pack(data):
    validate(data)
    raw = canonical(data)
    return {'canonical': raw, 'sha256': digest(raw)}

def reject_duplicates(pairs):
    result = {}
    for k,v in pairs:
        if k in result:
            raise ValueError('Duplicate JSON key.')
        result[k] = v
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=reject_duplicates)

def unpack(package):
    legacy = fields(package,'canonical evidence sha256')
    if not (legacy or fields(package,'canonical sha256')) or not isinstance(package['canonical'],str) or not isinstance(package['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',package['sha256']):
        raise ValueError('Expected a sealed evidence package.')
    if not hmac.compare_digest(digest(package['canonical']), package['sha256']):
        raise ValueError('SHA-256 mismatch.')
    data = parse(package['canonical'])
    if legacy:
        if (not isinstance(data,dict) or data.get('policy') != 'QR-TLS-1.0' or not text(data.get('target'),253) or not isinstance(data.get('probes'),dict) or canonical(data) != canonical(package['evidence'])):
            raise ValueError('Unrecognised or inconsistent v0.1 evidence.')
    else:
        validate(data)
        if canonical(data) != package['canonical']:
            raise ValueError('Noncanonical payload.')
    return data, legacy

def read(path):
    with Path(path).open('rb') as handle:
        raw = handle.read(MAX + 1)
    if len(raw) > MAX:
        raise ValueError('Evidence file exceeds 256 KiB.')
    return parse(raw.decode('utf-8'))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file', help='JSON evidence file')
    parser.add_argument('--seal', action='store_true', help='Write a sealed package to standard output; input must be a raw v0.2 snapshot.')
    args = parser.parse_args()
    try:
        value = read(args.file)
        if args.seal:
            print(json.dumps(pack(value), indent=2))
        else:
            _, legacy = unpack(value)
            print('SHA-256 matches. ' + ('Legacy format: not comparable. ' if legacy else '') + 'Source authenticity was not checked.')
    except (ValueError, OSError, RecursionError) as exc:
        print(f'Evidence error: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
