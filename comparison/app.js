'use strict';
const $ = id => document.getElementById(id);
const element = (type,text,cls) => {
  const n = document.createElement(type);
  if (text !== undefined) n.textContent = text;
  if (cls) n.className = cls;
  return n;
};
const sides = ['before','after'];
let entries = {before:null,after:null};
let result = null;
const version = {before:0,after:0};
const trust = {verified:'Verified (reported)',failed:'Failed (reported)',unknown:'Unknown'};
function setMeta(side,text,error=false) {
  const n = $(side + '-meta'); n.textContent = text; n.className = error ? 'meta error' : 'meta';
}
function setEntry(side, entry) {
  entries[side] = entry;
  const d = entry.data;
  const kind = entry.legacy ? 'V0.1 LEGACY · Comparison unavailable' : d.kind === 'synthetic' ? 'SYNTHETIC · Not measured' : 'IMPORTED · Source not authenticated';
  setMeta(side, `${kind} | ${d.target} | ${entry.legacy ? 'legacy format' : d.captured_at + ' · ' + d.source} | SHA-256 matches: ${entry.digest}`);
}
function clear() {
  for (const side of sides) { version[side]++; entries[side]=null; $(side).value=''; setMeta(side,'No snapshot loaded.'); }
  render();
}
function observation(title,x) {
  const n = element('div',undefined,'obs'); n.append(element('strong',title));
  if (!x) { n.append(element('p','No observation in this snapshot.')); return n; }
  const d = element('dl');
  for (const [k,v] of [['Handshake', x.handshake === 'tls13_complete' ? 'TLS 1.3 complete' : 'Inconclusive'],['Group',x.group ? `${x.group} (${QR.label(QR.classify(x.group))})` : 'Not reported'],['Cert trust',trust[x.trust]]]) d.append(element('dt',k),element('dd',v));
  n.append(d); return n;
}
function render() {
  const summary = $('summary'), counts = $('counts'), rows = $('rows');
  counts.replaceChildren(); rows.replaceChildren(); counts.hidden = true; $('export').hidden=true; $('boundary').hidden=true;
  result = QR.compare(entries.before,entries.after);
  if (result.error) { summary.textContent = result.error; summary.className = entries.before && entries.after ? 'note error' : 'note'; return; }
  const r = result;
  summary.textContent = (r.kind === 'synthetic' ? 'SYNTHETIC DEMO · Nothing was measured. ' : 'IMPORTED EVIDENCE · Collector claims, not re-verified here. ') + r.target;
  summary.className = 'note state';
  summary.textContent += ` | ${r.changes.classical_to_mlkem} classical to ML-KEM · ${r.changes.mlkem_to_classical} ML-KEM to classical · ${r.changes.inconclusive} inconclusive`;
  for (const [num,label] of [[`${r.matchedPaths}/${r.paths}`,'Path + vantage in both snapshots'],[`${r.matched}/${r.total}`,'Matched observation contexts'],[`${r.complete}/${r.total}`,'Conclusive context comparisons']]) {
    const n = element('div',undefined,'metric'); n.append(element('strong',num),element('span',label)); counts.append(n);
  }
  counts.hidden=false; $('export').hidden=false; $('boundary').hidden=false;
  $('basis').textContent = `Policy ${r.policy}. Denominator: union of recorded contexts, not the whole network. Capture times and source labels are reported, not independently verified.`;
  $('unmeasured').replaceChildren(...r.not_assessed.map(s => element('li',s)));
  for (const x of r.rows) {
    const c = x.context;
    const card = element('article',undefined,'row');
    card.append(element('h3',`${c.path} · ${c.vantage}`),element('p',`Offer: ${c.offer} | Trust profile: ${c.trust_profile}`,'context'),element('p',x.summary,'verdict ' + (x.state === 'inconclusive' ? 'warn' : '')));
    if (x.state === 'inconclusive') card.append(element('p',`Next step: ${x.next_step}`,'context'));
    const pair = element('div',undefined,'observations'); pair.append(observation('Before',x.before),observation('After',x.after)); card.append(pair); rows.append(card);
  }
}
for (const side of sides) $(side).addEventListener('change', async () => {
  const file = $(side).files[0]; if (!file) return;
  const current = ++version[side]; entries[side] = null; setMeta(side,'Checking evidence…'); render();
  try {
    if (file.size > QR.MAX) throw Error('Evidence file exceeds 256 KiB.');
    const text = new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
    const e = await QR.unpack(text); if (current === version[side]) { setEntry(side,e); render(); }
  } catch (e) { if (current === version[side]) { setMeta(side,'Not loaded. ' + e.message,true); render(); } }
  finally { if (current === version[side]) $(side).value=''; }
});
$('clear').addEventListener('click',clear);
$('demo').addEventListener('click', async () => {
  clear(); const generation = sides.map(s => version[s]);
  await Promise.all(sides.map(async (s,i) => {
    try { const e = await QR.unpack(JSON.stringify(QR_DEMO[s])); if (version[s] === generation[i]) setEntry(s,e); }
    catch(e) { if (version[s] === generation[i]) setMeta(s,e.message,true); }
  })); render();
});
$('export').addEventListener('click',() => {
  if (!result || result.error) return;
  const data = {
    schema:'qr-tls-comparison-1', before_sha256:entries.before.digest, after_sha256:entries.after.digest,
    before_capture:entries.before.data.captured_at, after_capture:entries.after.data.captured_at,
    before_source:entries.before.data.source, after_source:entries.after.data.source,
    note:'Imported claims only. SHA-256 does not establish authenticity. Not a compliance or estate-wide readiness verdict.', ...result
  };
  const url = URL.createObjectURL(new Blob([JSON.stringify(data,null,2)+'\n'],{type:'application/json'}));
  const link=element('a'); link.href=url; link.download=`postquantumcomputerready-360-${result.kind}-comparison.json`; link.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
});
render();
