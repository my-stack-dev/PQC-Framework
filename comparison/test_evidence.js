'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const QR = require('./evidence.js');
const fixture = x => fs.readFileSync(`fixtures/${x}.json`,'utf8');
const sealed = async o => QR.unpack(JSON.stringify(await QR.pack(o)));
const raw = side => JSON.parse(fixture(`${side}-raw`));
const pair = async (before=raw('before'),after=raw('after')) => QR.compare(await sealed(before),await sealed(after));

test('Python-generated files round-trip with exact browser-compatible hashes', async () => {
  for (const side of ['before','after']) {
    const s = await QR.unpack(fixture(side+'-synthetic'));
    assert.deepEqual(s.data,raw(side));
    assert.deepEqual(await QR.pack(s.data),JSON.parse(fixture(side+'-synthetic')));
  }
});
test('tampered payload fails', async () => await assert.rejects(QR.unpack(fixture('tampered-synthetic')), /SHA-256 mismatch/));
test('demo isolates authenticated group transition, failed trust and missing path', async () => {
  const r = await pair();
  assert.deepEqual([r.kind,r.matchedPaths,r.paths,r.matched,r.total,r.complete],['synthetic',2,3,2,3,1]);
  assert.match(r.rows[0].summary,/Classical to hybrid/);
  assert.equal(r.rows[1].after.group,'X25519MLKEM768');
  assert.equal(r.rows[1].after.trust,'failed');
  assert.equal(r.rows[1].state,'inconclusive');
  assert.equal(r.rows[2].after,undefined);
  assert.equal(r.rows[2].state,'inconclusive');
});
test('labels for path/vantage/offer/trust matter and path counts are independent',async () => {
  const b=raw('after'); b.observations[0].offer='different';
  const r=await pair(undefined,b); assert.deepEqual([r.matchedPaths,r.matched,r.total,r.complete],[2,1,4,0]);
});
test('unknown and cipher-suite-like strings are not classified',async () => {
  for (const label of ['fakeX25519MLKEM768','TLS_AES_128_GCM_SHA256',null]) {
    const b=raw('after'); b.observations[0].group=label;
    assert.match((await pair(undefined,b)).rows[0].summary,/missing or not classified/);
  }
});
test('no authenticated comparison when handshake incomplete',async () => {
  const b=raw('after'); Object.assign(b.observations[0],{handshake:'inconclusive',group:null,trust:'unknown'});
  assert.equal((await pair(undefined,b)).complete,0);
  b.observations[0].trust='verified';
  assert.throws(()=>QR.validate(b),/incomplete/);
});
test('wrong target, time and mixed demo status cannot compare',async () => {
  const a=raw('before'), b=raw('after');
  assert.match((await pair(b,a)).error,/later/);
  assert.match((await pair(a,{...b,target:'other.example.invalid'})).error,/Targets differ/);
  assert.match((await pair({...a,target:'example.com'},{...b,target:'example.com',kind:'observed'})).error,/cannot be compared/);
});
test('duplicates, invalid dates, unsupported fields and observed fixture reject', () => {
  const a=raw('before');
  assert.throws(()=>QR.validate({...a,observations:[...a.observations,a.observations[0]]}),/Duplicate/);
  for (const captured_at of ['2026-02-30T09:00:00Z','0000-01-01T09:00:00Z','2026-01-01T24:00:00Z']) assert.throws(()=>QR.validate({...a,captured_at}),/timestamp/);
  assert.throws(()=>QR.validate({...a,secret:'extra field'}),/schema/);
  assert.throws(()=>QR.validate({...a,kind:'observed'}),/fixture hostname/);
});
test('legacy envelope checks integrity but cannot issue comparison',async () => {
  const data={policy:'QR-TLS-1.0',target:'old.example.com',probes:{}}; const canonical = QR.canonical(data);
  const digest = require('node:crypto').createHash('sha256').update(canonical).digest('hex');
  const old=await QR.unpack(JSON.stringify({evidence:data,canonical,sha256:digest}));
  assert.equal(old.legacy,true);
  assert.match(QR.compare(old,await sealed(raw('after'))).error,/no migration verdict/);
  await assert.rejects(QR.unpack(JSON.stringify({evidence:{...data,target:'different.example.com'},canonical,sha256:digest})),/inconsistent/);
});
test('noncanonical byte stream and oversize file fail even when valid-looking',async () => {
  const canonical=JSON.stringify(raw('before'),null,2);
  const sha256=require('node:crypto').createHash('sha256').update(canonical).digest('hex');
  await assert.rejects(QR.unpack(JSON.stringify({canonical,sha256})),/canonical format/);
  await assert.rejects(QR.unpack(' '.repeat(QR.MAX+1)),/256 KiB/);
});

test('primary-source taxonomy distinguishes standardized hybrid, registered pure and obsolete draft', async () => {
  for (const [group, expected] of Object.entries({X25519MLKEM768:'hybrid',SecP256r1MLKEM768:'hybrid',SecP384r1MLKEM1024:'hybrid',MLKEM512:'pure',MLKEM768:'pure',MLKEM1024:'pure',X25519Kyber768Draft00:'legacy',SecP256r1Kyber768Draft00:'legacy'})) {
    const b=raw('after'); b.observations[0].group=group;
    const result=await pair(undefined,b);
    assert.equal(QR.classify(group),expected);
    assert.equal(result.policy,'qr-tls-groups-2');
    assert.ok(result.not_assessed.includes('TLS CertificateVerify signature'));
    assert.equal(result.rows[0].reason,expected==='legacy'?'legacy_group':'conclusive');
  }
});
test('reason codes distinguish trust and path coverage',async () => {
  const result=await pair();
  assert.equal(result.rows[1].reason,'untrusted_peer');
  assert.equal(result.rows[2].reason,'missing_context');
  assert.ok(result.rows[1].next_step.includes('hostname'));
});
test('migration summary separates a return to classical from missing evidence', async () => {
  const a=raw('before'), b=raw('after');
  a.observations[0].group='MLKEM768'; b.observations[0].group='X25519';
  const r=await pair(a,b);
  assert.equal(r.changes.mlkem_to_classical,1);
  assert.equal(r.changes.classical_to_mlkem,0);
  assert.equal(r.changes.inconclusive,2);
  assert.equal(r.rows[0].change,'mlkem_to_classical');
});
