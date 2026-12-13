'use strict';
const SOURCES = [
 ['EU Delegated Regulation 2024/1774, Article 6','Binding instrument within its scope; the checklist does not decide applicability.','https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj/eng'],
 ['FINMA Guidance 05/2026','Swiss supervisory guidance; not a universal binding deadline.','https://www.finma.ch/en/news/2026/07/20260709-mm-am-05-26/'],
 ['G7 Cyber Expert Group financial-sector roadmap','Financial-sector migration guidance.','https://www.gov.uk/government/publications/advancing-a-coordinated-roadmap-for-the-transition-to-post-quantum-cryptography-in-the-financial-sector'],
 ['EU coordinated PQC roadmap','Coordination and migration guidance.','https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography'],
 ['NIST FIPS 203, 204 and 205','Algorithm standards, not financial-sector regulations or deployment certifications.','https://www.nist.gov/news-events/news/2024/08/announcing-approval-three-federal-information-processing-standards-fips'],
 ['ISO/IEC 27002:2022','Information-security control guidance; no clause-by-clause PQC mapping claimed.','https://www.iso.org/standard/75652.html'],
 ['IEEE 1363.1-2008','Inactive-Reserved per IEEE; historical reference only, not scored.','https://standards.ieee.org/ieee/1363.1/3074/'],
 ['IQCDL standards page','Secondary alignment reference; not a source of legal requirements.','https://iqcdl.org/standards']
];
const PROFILES = [
 ['G7 financial-sector guidance',2,[['Inventory','List affected systems, owners and crypto dependencies.'],['Prioritisation','Record sensitive data lifetimes and critical services.'],['Migration','Keep an owner, milestones, test evidence and rollback approach.']]],
 ['Swiss FINMA guidance',1,[['Institution-specific risk','Record an institution-specific quantum risk assessment.'],['Migration strategy','Keep a roadmap with owners and milestones.'],['Operational resilience','Document how critical business processes remain protected during migration.']]],
 ['EU DORA encryption controls',0,[['Documented policy','Keep the encryption and cryptographic-controls policy.'],['Classification and ICT risk','Link policy to approved data classification and ICT risk assessment.'],['Technology change','Record processes for tracking cryptanalysis and changing cryptography where needed.'],['Mitigation records','Record mitigation and monitoring measures with reasons where applicable.']]]
];
const SCHEMA='pqc-endpoint-evidence-1';
const own=(o,fields)=>o && Object.getPrototypeOf(o)===Object.prototype && Object.keys(o).length===fields.length && fields.every(k=>Object.hasOwn(o,k));
function scope(text) {
 if(typeof text!=='string'||text.length>300||!/^(https|ssh):\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?\/?$/.test(text.trim())) throw Error('Use an HTTPS or SSH URL with a hostname and optional port, no credentials, path, query or fragment.');
 const u=new URL(text.trim()); const port=Number(u.port || (u.protocol==='https:'?443:22)); if(port<1)throw Error('Invalid port.');
 return {host:u.hostname,port,protocol:u.protocol==='https:'?'TLS':'SSH'};
}
const TLS_HYBRID=['X25519MLKEM768','SecP256r1MLKEM768','SecP384r1MLKEM1024'];
const TLS_PURE=['MLKEM512','MLKEM768','MLKEM1024'];
const TLS_OBSOLETE=['X25519Kyber768Draft00','SecP256r1Kyber768Draft00'];
const SSH_HYBRID=['mlkem768x25519-sha256','sntrup761x25519-sha512','sntrup761x25519-sha512@openssh.com'];
const CLASSIC={TLS:['X25519','x25519','secp256r1','secp384r1','P-256','P-384','ffdhe2048'],SSH:['curve25519-sha256','curve25519-sha256@libssh.org','ecdh-sha2-nistp256','diffie-hellman-group14-sha256']};
const text=(s,max)=>typeof s==='string'&&s.length>0&&s.length<=max&&/^[ -~]+$/.test(s);
const alg=s=>typeof s==='string'&&/^[A-Za-z0-9@._+-]{1,100}$/.test(s);
function evaluate(input,label) {
 const target=scope(label);
 if(!own(input,['schema','kind','host','port','protocol','captured_at','source','source_version','version','offered_key_exchange','negotiated_key_exchange','cipher','peer_verification'])||input.schema!==SCHEMA) throw Error('Unsupported report schema or fields.');
 if(input.host!==target.host||input.port!==target.port||input.protocol!==target.protocol) throw Error('The report does not match the endpoint label, port and protocol.');
 if(!['synthetic','observed'].includes(input.kind)||(target.host.endsWith('.invalid')&&input.kind!=='synthetic')) throw Error('Invalid evidence kind for this endpoint.');
 if(!text(input.source,120)||!text(input.source_version,70)||!text(input.version,24)) throw Error('Missing or invalid source, source version or protocol version.');
 const timestamp=input.captured_at;if(typeof timestamp!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(timestamp)||!Number.isFinite(Date.parse(timestamp))||new Date(timestamp).toISOString()!==timestamp.replace('Z','.000Z'))throw Error('A valid UTC capture timestamp is required.');
 const offer=input.offered_key_exchange, group=input.negotiated_key_exchange;
 if(!(offer===null||Array.isArray(offer)&&offer.length<=80&&offer.every(alg)&&new Set(offer).size===offer.length)||!(group===null||alg(group))||!(input.cipher===null||alg(input.cipher))||!['verified','failed','unknown'].includes(input.peer_verification))throw Error('Invalid algorithms or trust status. Use null for unavailable values.');
 const warnings=[];
 if(target.protocol==='TLS'&&['TLS 1.0','TLS 1.1'].includes(input.version))warnings.push('Legacy TLS version reported. Review the service policy and retire deprecated protocol versions after interoperability testing.');
 if(target.protocol==='SSH'&&['diffie-hellman-group1-sha1','diffie-hellman-group14-sha1'].includes(group))warnings.push('Legacy SSH key exchange reported. Review client and server configuration and replace this exchange with a supported modern option.');
 if(target.protocol==='SSH'&&['3des-cbc','arcfour','arcfour128','arcfour256'].includes(input.cipher))warnings.push('Legacy SSH cipher reported. Review approved modern authenticated ciphers for both peers and verify the result.');
 const knownVersion=target.protocol==='TLS'?input.version==='TLS 1.3':input.version==='SSH 2.0';
 let category='Unclassified or unmeasured', next='Record the actual negotiated key exchange and peer verification result from the same approved observation.';
 if(!knownVersion){ category='Protocol version outside this review policy'; next='Record a TLS 1.3 or SSH 2.0 observation; review protocol settings separately.'; }
 else if(target.protocol==='TLS'&&TLS_OBSOLETE.includes(group)){category='Obsolete Kyber draft';next='Review whether the approved client and service support a current ML-KEM group. Verify the migrated path again.';}
 else if((target.protocol==='TLS'?TLS_HYBRID:SSH_HYBRID).includes(group)){category='Recognised hybrid key exchange';next='Preserve this evidence and check certificate or host-key authentication independently.';}
 else if(target.protocol==='TLS'&&TLS_PURE.includes(group)){category='Registered pure ML-KEM group';next='Review interoperability for this exact profile; a registered group does not imply universal support.';}
 else if(CLASSIC[target.protocol].includes(group)){category='Classical key exchange reported';next='Review whether both approved peers support a current hybrid group; record a new authenticated observation after migration.';}
 if(input.peer_verification!=='verified')next='Obtain a verified '+(target.protocol==='TLS'?'certificate chain and hostname':'SSH host-key')+' result for the same observation. '+next;
 return {schema:'pqc-endpoint-review-1',policy:'pqc-framework-offline-1',input,category,next,warnings,authenticated_conclusion:knownVersion&&input.peer_verification==='verified'&&!['Obsolete Kyber draft','Unclassified or unmeasured'].includes(category)?'Recognised exchange with reported peer verification':'Inconclusive',scope_note:'Saved source claims only. No connection, certificate verification, host-key verification or independent test was performed. Offered does not mean negotiated; one observation does not establish support across clients or paths.'};
}
function parseBrief(raw,label,captured_at,source_version) {
 const target=scope(label);
 if(target.protocol!=='TLS'||!raw.split(/\r?\n/).includes('CONNECTION ESTABLISHED'))throw Error('Expected an OpenSSL brief TLS connection summary.');
 const pick=(...patterns)=>{
  const hits=raw.split(/\r?\n/).flatMap(line=>patterns.map(p=>line.match(p)?.[1]).filter(Boolean));
  if(new Set(hits).size>1)throw Error('Conflicting values in brief output. Use one connection per file.');
  return hits[0]||null;
 };
 const version=pick(/^Protocol version: TLSv(1\.[0-3]) *$/);
 if(!version)throw Error('Protocol version is missing or unsupported.');
 return {schema:SCHEMA,kind:target.host.endsWith('.invalid')?'synthetic':'observed',...target,captured_at,source:'OpenSSL brief text (endpoint label supplied by reviewer)',source_version,version:'TLS '+version,
  offered_key_exchange:null, negotiated_key_exchange:pick(/^Negotiated TLS1\.3 group: ([A-Za-z0-9_-]+) *$/), cipher:pick(/^Ciphersuite: ([A-Za-z0-9_-]+) *$/),peer_verification:'unknown'};
}
if(typeof module!=='undefined')module.exports={evaluate,scope,parseBrief,PROFILES,SOURCES};
if(typeof document!=='undefined'){
 const $=id=>document.getElementById(id), el=(tag,t)=>{const x=document.createElement(tag);x.textContent=t;return x;};
 if(location.protocol==='file:'){$('workspace-link').href='comparison/index.html';$('workspace-link').textContent='Before/after comparison';}
 const link=(label,url)=>{const a=el('a',label);a.href=url;a.rel='noopener noreferrer';return a;};
 function download(data,file){const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)+'\n'],{type:'application/json'}));const a=el('a','');a.href=url;a.download=file;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
 const statuses=['Unknown','Evidence recorded','Gap identified','Applicability not determined'];
 const selections=PROFILES.map(p=>p[2].map(()=>statuses[0]));
 const profile=$('profile');PROFILES.forEach((p,i)=>{const opt=el('option',p[0]);opt.value=i;profile.append(opt);});
 SOURCES.forEach(([name,kind,url])=>{const li=el('li','');li.append(link(name,url),document.createTextNode(' | '+kind));$('sources').append(li);});
 function counts(){const states=selections[profile.value];$('coverage').textContent=`${states.filter(s=>s===statuses[1]).length}/${states.length} items marked evidence recorded. No compliance verdict.`;}
 function checklist(){const idx=Number(profile.value);const p=PROFILES[idx];$('profile-note').textContent=SOURCES[p[1]][1];$('checks').replaceChildren();p[2].forEach(([title,description],i)=>{const card=el('article',''), label=el('label',title+' status'), select=el('select','');card.className='card';select.id='check-'+i;label.htmlFor=select.id;statuses.forEach(v=>select.append(el('option',v)));select.value=selections[idx][i];select.onchange=()=>{selections[idx][i]=select.value;counts();};card.append(el('h3',title),el('p',description),label,select);$('checks').append(card);});counts();}
 profile.onchange=checklist;checklist();
 $('finance-export').onclick=()=>{const i=Number(profile.value),p=PROFILES[i];download({schema:'pqc-finance-checklist-1',profile:p[0],source:SOURCES[p[1]][2],reference_checked:'2026-12-13',controls:p[2].map(([name,prompt],j)=>({name,prompt,status:selections[i][j]})),note:'Self-recorded checklist; not a compliance or applicability verdict.'},'financial-pqc-checklist.json');};
 let result=null, job=0;
 function show(r){result=r;const o=r.input;$('result').hidden=false;$('endpoint-message').textContent='Saved report reviewed. No endpoint contacted.';$('evidence-title').textContent=(o.kind==='synthetic'?'Synthetic demo: ':'Imported claims: ')+o.host+':'+o.port;$('provenance').textContent=`Source (reported): ${o.source} ${o.source_version} | Capture time (reported): ${o.captured_at}`;const rows=[['Protocol version (reported)',o.version],['Offered key exchange (reported)',o.offered_key_exchange===null?'Not provided':o.offered_key_exchange.join(', ')||'No entries in supplied list'],['Negotiated key exchange (reported)',o.negotiated_key_exchange||'Not provided'],['Cipher or cipher suite (reported)',o.cipher||'Not provided'],['Peer verification (reported)',o.peer_verification],['Interpretation',r.category+' | '+r.authenticated_conclusion],...r.warnings.map(w=>['Evidence warning',w]),['Next step',r.next],['Scope limit',r.scope_note]];$('findings').replaceChildren(...rows.map(([a,b])=>{const card=el('div','');card.className='card';card.append(el('strong',a),el('p',b));return card;}));}
 function demo(p){job++;const ssh=p==='SSH';const label=ssh?'ssh://demo.example.invalid':'https://demo.example.invalid';$('target').value=label;$('report').value='';show(evaluate({schema:SCHEMA,kind:'synthetic',host:'demo.example.invalid',port:ssh?22:443,protocol:p,captured_at:'2026-12-13T12:00:00Z',source:'Bundled example (not measured)',source_version:'1',version:ssh?'SSH 2.0':'TLS 1.3',offered_key_exchange:ssh?['mlkem768x25519-sha256','curve25519-sha256']:['X25519MLKEM768','X25519'],negotiated_key_exchange:ssh?'curve25519-sha256':'X25519MLKEM768',cipher:ssh?'chacha20-poly1305@openssh.com':'TLS_AES_256_GCM_SHA384',peer_verification:ssh?'verified':'unknown'},label));}
 $('demo').onclick=()=>demo('SSH');$('tls-demo').onclick=()=>demo('TLS');
 $('report-form').onsubmit=async e=>{e.preventDefault();const current=++job;result=null;$('result').hidden=true;$('endpoint-message').textContent='Checking saved report…';const f=$('report').files[0],label=$('target').value,format=$('format').value,captured=$('capture').value.trim(),version=$('tool-version').value.trim();try{if(!f||f.size>262144)throw Error('Select JSON up to 256 KiB.');const raw=new TextDecoder('utf-8',{fatal:true}).decode(await f.arrayBuffer()); const input=format==='brief'?parseBrief(raw,label,captured,version):JSON.parse(raw);const r=evaluate(input,label);if(job===current)show(r);}catch(e){if(job===current)$('endpoint-message').textContent=e.message;}};
 $('format').onchange=()=>{$('brief-meta').hidden=$('format').value!=='brief';};
 $('endpoint-export').onclick=()=>{if(result)download(result,'endpoint-evidence-review.json');};
 const list=$('repos');function catalogue(){const q=$('search').value.trim().toLowerCase();const matches=REPOSITORY_MAP.filter(r=>`${r.name} ${r.role} ${r.lane}`.toLowerCase().includes(q));$('repo-count').textContent=`${matches.length} of ${REPOSITORY_MAP.length} entries`;list.replaceChildren(...matches.map(r=>{const li=el('li','');li.className='card';li.append(r.url?link(r.name,r.url):el('strong',r.name),el('p',r.role+' | '+r.lane));return li;}));}$('search').oninput=catalogue;catalogue();
}
