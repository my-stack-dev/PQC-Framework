'use strict';
const refs=typeof module==='undefined'?KAT_REFERENCES:require('./preset-data.js');
const plain=o=>o!==null&&typeof o==='object'&&!Array.isArray(o);
const keys=(o,fields)=>plain(o)&&Object.keys(o).length===fields.length&&fields.every(k=>Object.hasOwn(o,k));
function strictJSON(text){
 if(typeof text!=='string'||text.length>1048576)throw Error('JSON must be text up to 1 MiB.');
 let p=0;const skip=()=>{while(/[\t\n\r ]/.test(text[p]||'')&&p<text.length)p++;};
 function read(depth){if(depth>48)throw Error('JSON is nested too deeply.');skip();const c=text[p];
  if(c==='{'||c==='['){const obj=c==='{', out=obj?Object.create(null):[], close=obj?'}':']';p++;skip();if(text[p]===close){p++;return out;}while(p<text.length){if(obj){skip();const k=token();if(typeof k!=='string')throw Error('Expected an object key.');if(Object.hasOwn(out,k))throw Error('Duplicate JSON key.');skip();if(text[p++]!==':')throw Error('Expected a colon.');out[k]=read(depth+1);}else out.push(read(depth+1));skip();const sep=text[p++];if(sep===close)return out;if(sep!==',')throw Error('Invalid JSON separator.');}}
  else return token();throw Error('Incomplete JSON.');
 }
 function token(){const m=/^(?:"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null)/.exec(text.slice(p));if(!m)throw Error('Invalid JSON value.');p+=m[0].length;const v=JSON.parse(m[0]);if(typeof v==='number'&&(!Number.isFinite(v)||Number.isInteger(v)&&!Number.isSafeInteger(v)))throw Error('Unrepresentable JSON number.');return v;}
 const out=read(0);skip();if(p!==text.length)throw Error('Trailing JSON content.');return out;
}
function canonical(v){
 if(typeof v==='string'){for(const c of v)if(c.length===1&&c.charCodeAt(0)>=0xd800&&c.charCodeAt(0)<=0xdfff)throw Error('Invalid Unicode in JSON.');return JSON.stringify(v);}
 if(Array.isArray(v))return '['+v.map(canonical).join(',')+']';
 if(plain(v))return '{'+Object.keys(v).sort().map(k=>canonical(k)+':'+canonical(v[k])).join(',')+'}';
 return JSON.stringify(v);
}
async function sha(s){if(!globalThis.crypto?.subtle)throw Error('SHA-256 unavailable. Use a current Chrome browser or the loopback workspace.');const buf=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s));return Array.from(new Uint8Array(buf),x=>x.toString(16).padStart(2,'0')).join('');}
async function receipt(text){
 const obj=strictJSON(text);if(!plain(obj)||obj.format!=='pqc-proof receipt 1'||![4,5].includes(obj.format_version)||typeof obj.receipt_id!=='string'||!/^[a-f0-9]{64}$/.test(obj.receipt_id))throw Error('Expected PQ-Proof receipt JSON format 4 or 5 with a valid receipt ID.');
 const body={...obj};delete body.receipt_id;const digest=await sha(canonical(body));if(digest!==obj.receipt_id)throw Error('Receipt digest does not match.');
 return {digest,version:obj.format_version,verdict:['pass','fail','undecided'].includes(obj.verdict)?obj.verdict:'not recorded'};
}
async function kat(text){
 const data=strictJSON(text);if(!keys(data,['schema','param','version','records'])||data.schema!=='pqc-public-kat-outputs-1'||!Array.isArray(data.records)||!data.records.length||data.records.length>20)throw Error('Expected normalized public-output JSON with 1 to 20 records.');
 const ref=refs.find(r=>r.param===data.param&&r.version===data.version);if(!ref)throw Error('That parameter and version are not bundled.');
 const seen=new Set(), records=[];
 for(const row of data.records){if(!keys(row,['count',...ref.fields])||!Number.isSafeInteger(row.count)||row.count<0||seen.has(row.count)||!ref.fields.every(k=>typeof row[k]==='string'&&row[k].length<=20000&&/^(?:[a-fA-F0-9]{2})+$/.test(row[k])))throw Error('Invalid or duplicate record. Only the named public fields are accepted.');seen.add(row.count);const known=ref.records.find(r=>r.count===row.count);if(!known)throw Error('Case '+row.count+' is outside the pinned excerpt.');const record={count:row.count};for(const f of ref.fields)record[f]=row[f].toLowerCase();records.push({count:row.count,match:await sha(canonical(record))===known.sha256});}
 return {param:ref.param,version:ref.version,records,total:ref.records.length,fields:ref.fields,source:ref.source,source_file_sha256:ref.source_file_sha256};
}
const flows=[
 ['Whole flow',[['Saved inputs','Use existing offline snapshot pairs for a migration comparison.','comparison/index.html'],['Deterministic comparison','Compare equivalent saved TLS contexts; trust and groups stay separate.','comparison/index.html'],['Evidence review','Check a saved PQ-Proof receipt ID or a selected public-output fixture.','#receipt']]],
 ['Scan and CBOM',[['Upstream only','PQ-Proof compares original and migrated source inventories. The upstream scanner and CBOM exporter are not run here.'],['Available locally','See repository choices and evidence limits.','framework.html#repositories']]],
 ['TLS weakening',[['Available locally','Review recorded TLS observations and before/after exchange changes. This does not run PQ-Proof source-code weakening checks.','comparison/index.html'],['Upstream only','Live probing is not included.']]],
 ['PQC use',[['Available locally','Classify group names in saved TLS/SSH reports, not implementation conformance.','framework.html#endpoint'],['Upstream only','PQ-Proof source-pattern proof rules are not ported.']]],
 ['Allowlist and human check',[['Design reference','Upstream links exceptions to scope and recorded human review. The local app does not make or apply exception approvals.'],['Available locally','Record evidence gaps in the financial checklist. No binding verdict is issued.','framework.html#finance']]],
 ['Evidence and --verify',[['Available locally','Recompute the embedded PQ-Proof receipt ID from canonical JSON.','#receipt'],['Upstream only','Full folder manifests, artifact files, ruleset checks and receipt consistency are not verified here.']]],
 ['KpqC implementation',[['Available locally','Compare public known-answer outputs against pinned excerpts from two parameter/version pairs.','#kat'],['Upstream only','question-sheet generation, full private-field checks and the remaining parameter sets are not included.']]],
 ['NIST audit (pq-verify)',[['Upstream only','PQ-Proof can reference a separately run audit. This app does not run pq-verify, reproduce its tests, or validate audit reports.'],['What is available','A receipt digest check alone is not an audit.','#receipt']]]
];
if(typeof module!=='undefined')module.exports={strictJSON,canonical,receipt,kat,flows};
if(typeof document!=='undefined'){
 const $=id=>document.getElementById(id), el=(tag,text)=>{const e=document.createElement(tag);e.textContent=text;return e;};
 const buttons=$('presets');
 function choose(i){const [title,steps]=flows[i];$('flow-name').textContent=title;Array.from(buttons.children).forEach((b,j)=>b.setAttribute('aria-pressed',String(i===j)));$('flow').replaceChildren(...steps.map(([label,text,href],j)=>{const li=el('li',''),d=el('details',''),s=el('summary',''),tag=el('span',`Step ${j+1} · ${label}`);tag.className='tag';s.append(tag,document.createTextNode(text));d.append(s);if(href){const a=el('a','Open this tool');a.href=href;d.append(a);} else d.append(el('p','Reference step only. No action runs here.'));li.append(d);return li;}));}
 flows.forEach(([title],i)=>{const b=el('button',title);b.type='button';b.onclick=()=>choose(i);buttons.append(b);});choose(0);
 function bind(name,fn,display){const file=$(name+'-file'),button=$(name+'-check'),result=$(name+'-result');let run=0;file.onchange=()=>{run++;result.textContent='';};button.onclick=async()=>{const id=++run;try{const f=file.files[0];if(!f||!f.size||f.size>1048576)throw Error('Select a JSON file up to 1 MiB.');result.textContent='Checking…';const txt=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(await f.arrayBuffer());const r=await fn(txt);if(id===run)result.textContent=display(r);}catch(e){if(id===run)result.textContent=e.message;}};}
 bind('receipt',receipt,r=>`Receipt digest matches: ${r.digest}. Format ${r.version}. Verdict claimed by source: ${r.verdict}. Attached artifacts and authenticity were not verified.`);
 bind('kat',kat,r=>`${r.records.filter(x=>x.match).length}/${r.records.length} supplied cases match (${r.total} in pinned excerpt). ${r.param} · ${r.version} · Fields: ${r.fields.join(', ')}. ${r.records.map(x=>`Case ${x.count}: ${x.match?'matches':'differs'}`).join('; ')}. Source: ${r.source}. Source file SHA-256: ${r.source_file_sha256}.`);
}
