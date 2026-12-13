'use strict';
const groupRegistry = typeof module !== 'undefined' ? require('./groups.js') : QR_GROUPS;
const QR = (() => {
  const MAX = 256 * 1024;
  const schema = 'qr-tls-snapshot-1';
  const field = (value, max = 100) => typeof value === 'string' && value.length <= max && /^[!-~](?:[ -~]*[!-~])?$/.test(value);
  const keys = (o, list) => {
    const expected = list.split(' ');
    return o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).length === expected.length && expected.every(k => Object.hasOwn(o,k));
  };
  const canonical = (o, depth = 0) => {
    if (depth > 20) throw Error('Evidence is nested too deeply.');
    if (Array.isArray(o)) return '[' + o.map(v => canonical(v, depth + 1)).join(',') + ']';
    if (o !== null && typeof o === 'object') return '{' + Object.keys(o).sort().map(k => JSON.stringify(k) + ':' + canonical(o[k], depth + 1)).join(',') + '}';
    return JSON.stringify(o);
  };
  const id = r => JSON.stringify([r.path, r.vantage, r.offer, r.trust_profile]);
  const pathId = r => JSON.stringify([r.path, r.vantage]);
  function validate(o) {
    if (!keys(o, 'schema kind target captured_at source observations') || o.schema !== schema) throw Error('Unsupported snapshot schema or fields.');
    if (!['synthetic','observed'].includes(o.kind) || !field(o.source, 140)) throw Error('Missing or invalid evidence kind or source.');
    if (!field(o.target, 253) || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(o.target)) throw Error('Enter a lowercase DNS hostname, not a URL.');
    if (o.target.endsWith('.invalid') && o.kind !== 'synthetic') throw Error('A reserved .invalid fixture hostname cannot be labelled observed.');
    if (typeof o.captured_at !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(o.captured_at) || o.captured_at.startsWith('0000-') || !Number.isFinite(Date.parse(o.captured_at)) || new Date(o.captured_at).toISOString() !== o.captured_at.replace('Z','.000Z')) throw Error('Invalid UTC capture timestamp.');
    if (!Array.isArray(o.observations) || !o.observations.length || o.observations.length > 100) throw Error('A snapshot needs 1 to 100 observations.');
    const seen = new Set();
    for (const r of o.observations) {
      if (!keys(r, 'path vantage offer trust_profile handshake group trust') || !['path','vantage','offer','trust_profile'].every(k => field(r[k]))) throw Error('Missing or invalid path, vantage, offer or trust profile.');
      if (!['tls13_complete','inconclusive'].includes(r.handshake) || !['verified','failed','unknown'].includes(r.trust) || (r.group !== null && (typeof r.group !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(r.group)))) throw Error('Invalid handshake, group or trust value.');
      if (r.handshake !== 'tls13_complete' && (r.group !== null || r.trust === 'verified')) throw Error('An incomplete handshake cannot claim a negotiated group or verified trust.');
      if (seen.has(id(r))) throw Error('Duplicate observation context in one snapshot.');
      seen.add(id(r));
    }
  }
  async function sha(text) {
    if (!globalThis.crypto?.subtle) throw Error('SHA-256 unavailable here. Use a current desktop browser or the optional loopback viewer.');
    const raw = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(raw), v => v.toString(16).padStart(2,'0')).join('');
  }
  async function pack(o) {
    validate(o);
    const text = canonical(o);
    return {canonical:text,sha256:await sha(text)};
  }
  async function unpack(text) {
    if (new TextEncoder().encode(text).length > MAX) throw Error('Evidence file exceeds 256 KiB.');
    let p, o;
    try { p = JSON.parse(text); } catch { throw Error('Not a valid JSON evidence file.'); }
    const legacy = keys(p,'canonical evidence sha256');
    if ((!legacy && !keys(p,'canonical sha256')) || typeof p.canonical !== 'string' || typeof p.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(p.sha256)) throw Error('Expected a sealed evidence package with canonical text and lowercase SHA-256.');
    if (await sha(p.canonical) !== p.sha256) throw Error('SHA-256 mismatch. The package was not loaded.');
    try { o = JSON.parse(p.canonical); } catch { throw Error('Canonical payload is not JSON.'); }
    if (legacy) {
      if (canonical(o) !== canonical(p.evidence) || o?.policy !== 'QR-TLS-1.0' || !field(o.target, 253) || !o.probes || typeof o.probes !== 'object' || Array.isArray(o.probes)) throw Error('Unrecognised or inconsistent v0.1 evidence.');
      return {legacy:true, data:o, digest:p.sha256};
    }
    validate(o);
    if (canonical(o) !== p.canonical) throw Error('Payload is not in the required canonical format.');
    return {legacy:false,data:o,digest:p.sha256};
  }
  const classify = group => Object.keys(groupRegistry.classes).find(k => groupRegistry.classes[k].names.includes(group)) || 'unknown';
  const label = k => groupRegistry.classes[k]?.label || 'Unclassified group';
  function verdict(a,b) {
    if (!a || !b) return ['inconclusive','Inconclusive: context missing from one snapshot.','missing_context'];
    if ([a,b].some(o => o.handshake !== 'tls13_complete')) return ['inconclusive','Inconclusive: TLS 1.3 did not complete in both snapshots.','incomplete_handshake'];
    if ([a,b].some(o => o.trust !== 'verified')) return ['inconclusive','Inconclusive: certificate trust was not reported verified in both snapshots.','untrusted_peer'];
    const x = classify(a.group), y = classify(b.group);
    if ([x,y].includes('legacy')) return ['inconclusive','Inconclusive for current ML-KEM: obsolete Kyber draft group reported.','legacy_group'];
    if ([x,y].includes('unknown')) return ['inconclusive','Inconclusive: negotiated group is missing or not classified by this build.','unclassified_group'];
    if (x !== y) {
      const names = {classical:'classical',hybrid:'hybrid',pure:'pure ML-KEM'};
      const first = names[x][0].toUpperCase() + names[x].slice(1);
      return ['complete', `${first} to ${names[y]} observed on this context.`,'conclusive'];
    }
    return ['complete', a.group === b.group ? `Same reported group: ${b.group}.` : `Reported group changed within ${label(y)}.`, 'conclusive'];
  }
  function compare(a,b) {
    if (!a || !b) return {error:'Load one before snapshot and one after snapshot to compare.'};
    if (a.legacy || b.legacy) return {error:'The v0.1 format lacks comparable path, vantage and offer metadata. Its hash can be checked, but no migration verdict is issued.'};
    const x = a.data, y = b.data;
    if (x.kind !== y.kind) return {error:'Synthetic and observed evidence cannot be compared.'};
    if (x.target !== y.target) return {error:'Targets differ. Use snapshots for the same hostname.'};
    if (x.captured_at >= y.captured_at) return {error:'After must have a later UTC capture timestamp than before.'};
    const start = new Map(x.observations.map(r => [id(r),r])), end = new Map(y.observations.map(r => [id(r),r]));
    const union = new Set([...start.keys(), ...end.keys()]);
    const pathsBefore = new Set(x.observations.map(pathId));
    const pathsAfter = new Set(y.observations.map(pathId));
    const paths = new Set([...pathsBefore, ...pathsAfter]);
    const matchedPaths = [...pathsBefore].filter(k => pathsAfter.has(k)).length;
    let matched = 0, complete = 0;
    const changes = {classical_to_mlkem:0,mlkem_to_classical:0,within_class_or_mlkem_mode:0,unchanged_group:0,inconclusive:0};
    const rows = Array.from(union, k => {
      const before = start.get(k), after = end.get(k), context = before || after;
      if (before && after) matched++;
      const [state, summary, reason] = verdict(before,after);
      let change = 'inconclusive';
      if (state === 'complete') {
        complete++;
        if (before.group === after.group) change = 'unchanged_group';
        else if (classify(before.group) === 'classical' && classify(after.group) !== 'classical') change = 'classical_to_mlkem';
        else if (classify(after.group) === 'classical' && classify(before.group) !== 'classical') change = 'mlkem_to_classical';
        else change = 'within_class_or_mlkem_mode';
      }
      changes[change]++;
      return {context,before,after,state,summary,reason,change,next_step:groupRegistry.reasons[reason]};
    });
    return {target:x.target,kind:x.kind,policy:groupRegistry.policy,not_assessed:groupRegistry.not_assessed,changes,rows,matched,total:union.size,paths:paths.size,matchedPaths,complete};
  }
  return {MAX,canonical,pack,unpack,compare,classify,label,validate};
})();
if (typeof module !== 'undefined') module.exports = QR;
