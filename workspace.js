'use strict';
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => { const n = document.createElement(tag); n.textContent = text; if(cls)n.className = cls; return n; };
const kind = (value) => value === 'synthetic' ? 'Synthetic demo' : 'Imported observations';
async function api(path, opts) {
  const response = await fetch(path, opts);
  const data = await response.json();
  if (!response.ok) throw Error(data.error || 'Request failed.');
  return data;
}
async function renderHistory() {
  const rows = await api('/api/history');
  const items = $('items'); items.replaceChildren();
  if (!rows.length) items.append(el('p','No snapshots yet. Import a file or load the synthetic demo.','muted'));
  rows.forEach(row => {
    const card = el('article','','card'), button = el('button','Review snapshot');
    button.addEventListener('click', () => detail(row.sha256).catch(e => $('feedback').textContent=e.message));
    card.append(el('span',kind(row.kind),'badge '+row.kind),el('h3',row.target),el('p',`${row.conclusive}/${row.total} conclusive contexts`),el('p',`Capture time (reported): ${row.captured_at}`),button);
    items.append(card);
  });
}
async function detail(digest) {
  const root = '/api/history/' + digest, row = await api(root);
  $('detail-title').textContent = kind(row.kind) + ': ' + row.target;
  $('detail-summary').textContent = `${row.conclusive}/${row.total} conclusive contexts · ${row.policy}. ${row.notice}`;
  $('provenance').textContent = `Source (reported): ${row.source} | Capture time (reported): ${row.captured_at} | Saved locally: ${row.saved_at} | Source SHA-256: ${row.source_sha256}`;
  $('scope').replaceChildren(...row.not_assessed.map(s => el('li',s)));
  $('exports').replaceChildren();
  for (const [name,label] of [['source','Download sealed snapshot'],['review','Download review JSON']]) {
    const link = el('a',label,'btn'); link.href = root + '/' + name + '.json'; $('exports').append(link);
  }
  $('observations').replaceChildren();
  for (const context of row.rows) {
    const card = el('article','','card');
    card.append(el('h3',context.path),el('p',`${context.vantage} · ${context.offer} · ${context.trust_profile}`),
      el('p',`Group: ${context.group || 'Not reported'} (${context.group_class})`),el('p',`Certificate trust (reported): ${context.trust}`),
      el('p',`TLS observation: ${context.handshake}`),el('p',`Context result: ${context.assessment}`),el('p',`Next step: ${context.next_step}`));
    $('observations').append(card);
  }
  $('detail').hidden=false; $('detail').focus();
}
async function action(path, body, label) {
  const buttons = [$('demo'),$('import-form').querySelector('button')]; buttons.forEach(b => b.disabled = true);
  try { const result = await api(path,{method:'POST',headers:{'X-QR-Workspace':'1'},body}); await renderHistory(); $('feedback').textContent = label; await detail(result.saved[0]); }
  catch(e) { $('feedback').textContent = e.message; }
  finally { buttons.forEach(b => b.disabled = false); }
}
$('import-form').addEventListener('submit', e => { e.preventDefault(); const f=$('snapshot').files[0]; if(f) action('/api/import',f,'Evidence checked and saved (duplicate digests keep one entry).'); });
$('demo').addEventListener('click', () => action('/api/demo',undefined,'Synthetic snapshots loaded. No endpoint was measured.'));
renderHistory().catch(e => $('feedback').textContent = e.message);
