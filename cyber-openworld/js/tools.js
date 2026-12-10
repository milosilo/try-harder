'use strict';
/* Job tools besides the terminal: mail, capture (logs), config, chat and exam.
   Each tool renders into its pane of the job console and reports progress through
   flag(), fb(), wrongTry() and strike() from console.js. Nothing here touches a real system:
   links never open and files never run. */

const nameOf=a=>{const m=String(a).match(/^\s*"?([^"<]*?)"?\s*<[^>]+>\s*$/);return m&&m[1]?m[1]:String(a)};
const addrOf=a=>{const m=String(a).match(/<([^>]+)>/);return m?m[1]:String(a)};
/* paragraphs with [text](url) links, escaped */
function richText(src){return String(src).split(/\n\s*\n/).map(p=>{let h='',last=0;const re=/\[([^\]]+)\]\(([^)\s]+)\)/g;let m;
 while((m=re.exec(p))){h+=esc(p.slice(last,m.index))+`<a class="lk" href="#" data-u="${esc(m[2])}">${esc(m[1])}</a>`;last=m.index+m[0].length}
 return '<p>'+(h+esc(p.slice(last))).replace(/\n/g,'<br>')+'</p>'}).join('')}

/* ---------- mail ---------- */
const MS={sel:null,read:{},rep:{},hdr:false};
function mlInit(j){MS.sel=null;MS.read={};MS.rep={};MS.hdr=false;
 $('pMail').innerHTML='<div class="mail" id="mWrap"><div class="mlist" id="mList"></div><div class="mview" id="mView"></div></div>';mlList();mlView()}
function mlList(){const M=job.mail;
 $('mList').innerHTML=`<div class="mbox"><b>${esc(M.box)}</b><span>${esc(M.label||'Inbox')} · ${M.msgs.length}</span></div>`+M.msgs.map(x=>
  `<button type="button" class="mi${MS.read[x.id]?'':' new'}${MS.sel===x.id?' sel':''}${MS.rep[x.id]?' rep':''}" data-id="${esc(x.id)}"><span class="r1"><b>${esc(nameOf(x.from))}</b><time>${esc(x.date)}</time></span><span class="s">${esc(x.subj)}</span>${x.tag?`<em class="att">${esc(x.tag)}</em>`:''}${x.att?'<em class="att">ATT</em>':''}${MS.rep[x.id]?'<em class="rp">REPORTED</em>':''}</button>`).join('')}
function mlView(){const v=$('mView'),M=job.mail,x=M.msgs.find(m=>m.id===MS.sel);$('mWrap').classList.toggle('reading',!!x);
 if(!x){v.innerHTML='<div class="mempty"><b>Select an email to read it.</b><span>Hover or tap a link or attachment to inspect it. Nothing opens or runs here.</span></div>';return}
 const hdr=(x.hdr||[]).map(([k,val])=>`<span class="hk">${esc(k)}:</span> ${esc(val)}`).join('\n');
 v.innerHTML=`<div class="mhd"><button type="button" class="btn alt sm back" data-m="back">&lsaquo; Inbox</button><h3>${esc(x.subj)}</h3>
  <div class="from"><b>${esc(nameOf(x.from))}</b> <span>&lt;${esc(addrOf(x.from))}&gt;</span></div>
  <div class="meta">To: ${esc(x.to||M.box)} · ${esc(x.date)}</div>
  <div class="acts"><button type="button" class="btn alt sm" data-m="hdr">${MS.hdr?'Hide headers':'Show headers'}</button>${M.ro?'':'<button type="button" class="btn sm warn" data-m="report">Report phish</button><button type="button" class="btn alt sm" data-m="safe">Looks safe</button>'}</div>
  <pre class="hdrs"${MS.hdr?'':' hidden'}>${hdr||'No extra headers.'}</pre></div>
  <div class="mbody">${richText(x.body)}</div>
  ${x.att?`<div class="matt">${x.att.map((a,i)=>`<button type="button" class="ac" data-att="${i}"><b>${esc(a.n)}</b><span>${esc(a.sz||'')}</span></button>`).join('')}</div>`:''}
  <div class="peek" id="mPeek">Hover or tap a link to see where it really goes.</div>`}
function mlPeek(html){const p=$('mPeek');if(p)p.innerHTML=html}
$('pMail').addEventListener('click',e=>{const t=e.target.closest('[data-id],[data-m],[data-att],a.lk');if(!t||!job||!job.mail)return;e.preventDefault();const M=job.mail;
 if(t.dataset.id){MS.sel=t.dataset.id;MS.read[MS.sel]=1;mlList();mlView();const m=M.msgs.find(x=>x.id===MS.sel);if(m&&m.onOpen)flag(m.onOpen);return}
 const x=M.msgs.find(m=>m.id===MS.sel);if(!x)return;
 if(t.classList.contains('lk')){mlPeek(`Link text: <b>${esc(t.textContent)}</b><br>Real address: <code>${esc(t.dataset.u)}</code>`);if(x.onLink)flag(x.onLink);return}
 if(t.dataset.att!==undefined){const a=x.att[+t.dataset.att];mlPeek(`Attachment <b>${esc(a.n)}</b><br>${esc(a.info||'No details.')}`);return}
 const m=t.dataset.m;
 if(m==='back'){MS.sel=null;mlList();mlView();return}
 if(m==='hdr'){MS.hdr=!MS.hdr;mlView();if(MS.hdr&&x.onHdr)flag(x.onHdr);return}
 if(m==='report'){if(MS.rep[x.id])return fb('Already reported.','d');
  if(x.phish){MS.rep[x.id]=1;mlList();fb(x.repOk||'Reported. The email went to quarantine and the security team was alerted.','g');flag('report:'+x.id);flag('report')}
  else{wrongTry();for(const q of job.q)if(!q.solved&&q.flag==='report')q.tries++;fb(x.repNo||'That one checks out: the sender domain is genuine and the header checks pass. Not reported.','e')}return}
 if(m==='safe'){if(x.phish){wrongTry();fb('Careful. Look at the headers and where the links really go before you trust it.','e')}else fb('Marked as safe.','d')}});
$('pMail').addEventListener('mouseover',e=>{const a=e.target.closest('a.lk');if(a)mlPeek(`Link text: <b>${esc(a.textContent)}</b><br>Real address: <code>${esc(a.dataset.u)}</code>`)});

/* ---------- capture / log viewer ---------- */
const LG={f:'',sel:-1,stat:''};
const LGA={'ip.src':['src'],'ip.dst':['dst'],'ip.addr':['src','dst'],'addr':['src','dst'],'host':['src','dst'],'port':['sport','dport'],'tcp.port':['sport','dport'],'udp.port':['sport','dport'],
 'tcp.dstport':['dport'],'udp.dstport':['dport'],'tcp.srcport':['sport'],'udp.srcport':['sport'],'frame.len':['len'],'protocol':['proto']};
const lgCol=k=>(job.logs.cols.find(c=>c.k===k)||{l:(job.logs.labels||{})[k]||k}).l;
function lgKeys(name){const n=name.toLowerCase(),L=job.logs;if(L.cols.some(c=>c.k===n))return[n];if(L.alias&&L.alias[n])return L.alias[n];if(LGA[n])return LGA[n];if(L.rows.some(r=>n in r))return[n];return null}
function lgTerm(row,t){t=t.trim();if(!t)return true;let neg=false;if(/^(!|not\s+)/i.test(t)){neg=true;t=t.replace(/^(!|not\s+)\s*/i,'')}
 const m=t.match(/^([\w.]+)\s*(==|!=|>=|<=|>|<|=|\s+contains\s+|\s+startswith\s+)\s*(.+)$/i);let r;
 if(m){const keys=lgKeys(m[1]);if(!keys)throw new Error('Unknown field: '+m[1]);const op=m[2].trim().toLowerCase(),val=m[3].trim().replace(/^["']|["']$/g,'').toLowerCase();
  const cell=k=>String(row[k]??'').toLowerCase();
  if(op==='!=')r=keys.every(k=>cell(k)!==val);
  else r=keys.some(k=>{const c=cell(k);if(op==='=='||op==='=')return c===val;if(op==='contains')return c.includes(val);if(op==='startswith')return c.startsWith(val);const a=parseFloat(c),b=parseFloat(val);return op==='>'?a>b:op==='<'?a<b:op==='>='?a>=b:a<=b})}
 else{const v=t.replace(/^["']|["']$/g,'').toLowerCase();r=job.logs.cols.some(c=>String(row[c.k]??'').toLowerCase().includes(v))||String(row.x||'').toLowerCase().includes(v)}
 return neg?!r:r}
const lgMatch=(row,expr)=>!expr.trim()||expr.split(/\s*(?:\|\||\s+or\s+)\s*/i).some(o=>o.split(/\s*(?:&&|\s+and\s+)\s*/i).every(t=>lgTerm(row,t)));
/* KQL-style queries: Table | where ... | summarize count() by Field | take N. Without a pipe it is the plain filter. */
const kqlTerm=p=>p.replace(/([\w.]+)\s*!(?:has|contains)\s+/gi,'not $1 contains ').replace(/\s+has\s+/gi,' contains ').replace(/\s*=~\s*/g,'==');
function lgQuery(expr){const L=job.logs,s=expr.trim();if(!s)return{rows:L.rows};
 const parts=s.replace(/\|\|/g,'\u0001').split('|').map(x=>x.replace(/\u0001/g,'||').trim()).filter(Boolean);
 if(parts.length<2&&!/^(where|summarize|take|limit)\s/i.test(s))return{rows:L.rows.filter(r=>lgMatch(r,s))};
 let rows=L.rows,stat=null,take=0;
 parts.forEach((p,i)=>{let m;
  if(i===0&&/^[A-Za-z_]\w*$/.test(p))return;
  if((m=p.match(/^summarize\s+count\(\s*\)\s+by\s+([\w.]+)$/i))){const k=lgKeys(m[1]);if(!k)throw new Error('Unknown field: '+m[1]);stat=k[0];return}
  if((m=p.match(/^(?:take|limit)\s+(\d+)$/i))){take=+m[1];return}
  if(/^(count|project|sort|order|extend|top|distinct|render)\b/i.test(p))return;
  if((m=p.match(/^where\s+([\s\S]+)$/i)))p=m[1];else throw new Error('This console supports where, summarize count() by and take');
  const c=kqlTerm(p);rows=rows.filter(r=>lgMatch(r,c))});
 return{rows:take?rows.slice(0,take):rows,stat}}
const lgSyncStat=()=>{const sel=$('lgStat');if(!sel)return;if(LG.stat&&![...sel.options].some(o=>o.value===LG.stat)){const o=document.createElement('option');o.value=LG.stat;o.textContent=lgCol(LG.stat);sel.appendChild(o)}sel.value=LG.stat};
const lgSet=f=>{LG.f=f;LG.sel=-1;try{const q=lgQuery(f);if(q.stat){LG.stat=q.stat;lgSyncStat()}}catch(_){}lgRender();if(job.logs.onFilter)job.logs.onFilter(f)};
function lgInit(j){const L=j.logs;LG.f='';LG.sel=-1;LG.stat='';
 $('pLogs').innerHTML=`<div class="logs"><div class="lhead"><b>${esc(L.title)}</b><span>${esc(L.sub||'')}</span></div>
  <form class="lbar" id="lgForm" autocomplete="off"><input class="inp" id="lgF" placeholder="${esc(L.ph||'filter')}" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="search"><button class="btn sm" type="submit">Filter</button><button class="btn alt sm" type="button" id="lgClr">Clear</button></form>
  <div class="lmeta"><span id="lgCount"></span><label>Count by <select id="lgStat"><option value="">none</option>${(L.stat||[]).map(k=>`<option value="${k}">${esc(lgCol(k))}</option>`).join('')}</select></label></div>
  <div class="lstat" id="lgS"></div><div class="ltab" id="lgT"></div><div class="ldet" id="lgD"><span class="dim">Tap a row for details.</span></div></div>`;
 $('lgForm').addEventListener('submit',e=>{e.preventDefault();lgSet($('lgF').value)});
 $('lgF').addEventListener('focus',()=>{lastIn=$('lgF')});
 $('lgClr').onclick=()=>{$('lgF').value='';LG.f='';LG.sel=-1;lgRender()};
 $('lgStat').onchange=e=>{LG.stat=e.target.value;lgRender()};
 lgRender()}
function lgRender(){const L=job.logs;let rows,bad='';try{rows=lgQuery(LG.f).rows}catch(e){rows=[];bad=e.message}
 $('lgF').classList.toggle('badf',!!bad);
 $('lgCount').innerHTML=bad?`<span class="er">${esc(bad)}. Fields: ${esc((L.fields||L.cols.map(c=>c.k)).join(', '))}</span>`:`Showing <b>${rows.length}</b> of ${L.rows.length} ${esc(L.unit||'rows')}`;
 const shown=rows.slice(0,400);
 $('lgT').innerHTML=`<table><thead><tr>${L.cols.map(c=>`<th>${esc(c.l)}</th>`).join('')}</tr></thead><tbody>${shown.map(r=>{const i=L.rows.indexOf(r);return `<tr data-r="${i}" class="${LG.sel===i?'sel ':''}${r.hl?'hl':''}">${L.cols.map(c=>`<td class="c-${c.k}">${esc(r[c.k]??'')}</td>`).join('')}</tr>`}).join('')}</tbody></table>`;
 const st=$('lgS');if(!LG.stat){st.innerHTML='';st.hidden=true}else{st.hidden=false;const cnt=new Map();for(const r of rows){const v=String(r[LG.stat]??'');cnt.set(v,(cnt.get(v)||0)+1)}
  const top=[...cnt].sort((a,b)=>b[1]-a[1]).slice(0,8),mx=top.length?top[0][1]:1;
  st.innerHTML=`<div class="sh">Count by ${esc(lgCol(LG.stat))} · tap a row to filter</div>`+top.map(([v,c])=>`<button type="button" data-sv="${esc(v)}"><span>${esc(v||'(empty)')}</span><i style="width:${Math.max(4,c/mx*100)}%"></i><b>${c}</b></button>`).join('')}}
$('pLogs').addEventListener('click',e=>{if(!job||!job.logs)return;const tr=e.target.closest('tr[data-r]'),sv=e.target.closest('[data-sv]');
 if(sv){const f=(LG.f.trim()&&!LG.f.includes('|')?LG.f.trim()+' && ':'')+`${LG.stat}==${sv.dataset.sv}`;$('lgF').value=f;lgSet(f);return}
 if(tr){LG.sel=+tr.dataset.r;const r=job.logs.rows[LG.sel];for(const x of $('lgT').querySelectorAll('tr.sel'))x.classList.remove('sel');tr.classList.add('sel');
  const keys=Object.keys(r).filter(k=>k!=='x'&&k!=='hl');$('lgD').innerHTML=keys.map(k=>`<span><i>${esc(lgCol(k))}</i>${esc(r[k])}</span>`).join('')+(r.x?`<p>${esc(r.x)}</p>`:'')}});

/* ---------- SIEM alert queue: triage each alert as a true positive, benign positive or false positive ---------- */
const SIV={tp:'True positive',bp:'Benign positive',fp:'False positive'};
const SIVD={tp:'Real malicious activity. Escalate it.',bp:'Real activity that is expected or approved, like a scheduled test.',fp:'The rule fired on something it was not built to catch. Tune the rule.'};
let siSel=null;
function siInit(j){siSel=null;job.st.si={};siRender()}
function siRender(){const Q=job.siem,v=job.st.si,open=Q.alerts.filter(a=>!v[a.id]).length;
 const list=Q.alerts.map(a=>`<button type="button" class="sa${siSel===a.id?' on':''}${v[a.id]?' done':''}" data-s="open" data-v="${a.id}"><i class="sev s${a.sev[0]}">${esc(a.sev)}</i><span class="tx"><b>${esc(a.rule)}</b><small>${esc(a.id)} · ${esc(a.time)} · ${esc(a.ent)}</small></span><em>${v[a.id]?esc(SIV[v[a.id]]):'NEW'}</em></button>`).join('');
 $('pSiem').innerHTML=`<div class="siem${siSel?' reading':''}"><div class="lhead"><b>${esc(Q.title)}</b><span>${esc(Q.sub||'')} · ${open} open</span></div><div class="sgrid"><div class="sq"><div class="sql">${list}</div>${siCtx('')}</div><div class="sv" id="siV">${siView()}</div></div></div>`}
/* the Context box sits under the queue; phones show a copy inside the alert, since the queue is hidden while you read one */
const siCtx=cls=>{const c=(job.siem.ctx||[]).map(c=>`<div class="sc"><b>${esc(c.h)}</b>${c.items.map(x=>`<span>${esc(x)}</span>`).join('')}</div>`).join('');return c?`<div class="sctx${cls}"><div class="lg">Context</div>${c}</div>`:''};
function siView(){const a=siSel&&job.siem.alerts.find(x=>x.id===siSel);if(!a)return '<div class="sempty dim">Pick an alert from the queue. Read its evidence and the context, then give it a verdict.</div>';
 const v=job.st.si[a.id];
 return `<div class="shd"><button type="button" class="btn alt sm back" data-s="back">&lsaquo; Queue</button><div class="sevl"><i class="sev s${a.sev[0]}">${esc(a.sev)}</i><span>${esc(a.id)} · ${esc(a.time)}</span></div><h3>${esc(a.rule)}</h3><div class="meta">${esc(a.ent)}</div></div>`+
  `<div class="sf">${Object.entries(a.f).map(([k,x])=>`<span><i>${esc(k)}</i>${esc(x)}</span>`).join('')}</div>`+(a.raw?`<pre class="sraw">${esc(a.raw)}</pre>`:'')+
  ((a.pivot||[]).length&&job.tools.includes('logs')?`<div class="spv"><span>Pivot to ${esc(toolName(job,'logs'))}</span>${a.pivot.map(q=>`<button type="button" class="btn alt sm" data-s="pivot" data-q="${esc(q)}">${esc(q)}</button>`).join('')}</div>`:'')+siCtx(' m')+
  (v?`<div class="svd done"><b>Closed: ${esc(SIV[v])}</b><p>${esc(a.ok||'')}</p></div>`:
   `<div class="svd"><div class="lg">Verdict</div><div class="vb">${Object.keys(SIV).map(k=>`<button type="button" class="vv v${k}" data-s="verdict" data-v="${k}"><b>${SIV[k]}</b><small>${SIVD[k]}</small></button>`).join('')}</div></div>`)}
$('pSiem').addEventListener('click',e=>{const b=e.target.closest('[data-s]');if(!b||!job||!job.siem)return;const s=b.dataset.s;
 if(s==='open'){siSel=b.dataset.v;siRender();const v=$('siV');if(v)v.scrollTop=0;return}
 if(s==='back'){siSel=null;siRender();return}
 if(s==='pivot'){const q=b.dataset.q;setTool('logs');$('lgF').value=q;lgSet(q);return}
 if(s==='verdict'){const a=job.siem.alerts.find(x=>x.id===siSel),v=b.dataset.v;if(!a||job.st.si[a.id])return;
  if(v===a.v){job.st.si[a.id]=v;siRender();flag('verdict:'+a.id);fb(a.ok||`${SIV[v]}: logged.`,'g')}
  else{wrongTry();const q=job.q.find(x=>x.flag==='verdict:'+a.id);if(q)q.tries++;const t=(a.no&&a.no[v])||'Not quite. Read the evidence and the context again.';fb(t,'e');const n=$('siV').querySelector('.svd');if(n){let p=n.querySelector('.sno');if(!p){p=document.createElement('p');p.className='sno';n.appendChild(p)}p.textContent=t}}}});

/* ---------- config editor (router, firewall, server settings) ---------- */
const CF={v:{},rules:[]};
function cfInit(j){const C=j.cfg;CF.v={};for(const g of C.groups||[])for(const f of g.f)CF.v[f.k]=f.v;CF.rules=(C.rules?C.rules.rows:[]).map(r=>Object.assign({},r));cfRender()}
function cfField(f){const v=CF.v[f.k],h=f.h?`<small>${esc(f.h)}</small>`:'';
 if(f.type==='sel')return `<label class="cf"><span>${esc(f.l)}</span><select data-k="${f.k}">${f.o.map((o,i)=>`<option value="${i}"${i===v?' selected':''}>${esc(o)}</option>`).join('')}</select>${h}</label>`;
 if(f.type==='tog')return `<label class="cf tog"><span>${esc(f.l)}</span><input type="checkbox" data-k="${f.k}"${v?' checked':''}><i></i>${h}</label>`;
 if(f.type==='ro')return `<div class="cf ro"><span>${esc(f.l)}</span><code>${esc(v)}</code>${h}</div>`;
 return `<label class="cf"><span>${esc(f.l)}</span><input class="inp" data-k="${f.k}" value="${esc(v)}" placeholder="${esc(f.ph||'')}" autocapitalize="off" autocorrect="off" spellcheck="false">${h}</label>`}
function cfRules(){const R=job.cfg.rules,cols=R.cols||[['src','Source'],['dst','Destination'],['port','Port']],acts=R.acts===undefined?['ALLOW','DENY']:R.acts;
 return `<div class="cg rules"><div class="lg">${esc(R.t)}</div><div class="rtab"><table><thead><tr><th>#</th><th>On</th>${acts?'<th>Action</th>':''}${cols.map(c=>`<th>${esc(c[1])}</th>`).join('')}<th>Note</th></tr></thead><tbody>${CF.rules.map((r,i)=>
 `<tr class="${r.on?'':'off'}"><td>${i+1}</td><td><label class="tog sm"><input type="checkbox" data-ri="${i}" data-rk="on"${r.on?' checked':''}><i></i></label></td>${acts?`<td><select data-ri="${i}" data-rk="act">${acts.map(a=>`<option${a===r.act?' selected':''}>${a}</option>`).join('')}</select></td>`:''}${cols.map(c=>`<td>${esc(r[c[0]]??'')}</td>`).join('')}<td class="nt">${esc(r.note||'')}</td></tr>`).join('')}</tbody></table></div>${R.foot?`<small>${esc(R.foot)}</small>`:''}</div>`}
/* first enabled rule that matches wins; no match means the implicit deny */
function fwEval(rules,p){for(let i=0;i<rules.length;i++){const r=rules[i];if(!r.on)continue;const hit=(a,b)=>a==='Any'||a===b;if(hit(r.src,p.src)&&hit(r.dst,p.dst)&&hit(r.port,p.port))return{i,act:r.act}}return{i:-1,act:'DENY'}}
function cfTester(){const T=job.cfg.tester;const sel=(id,o)=>`<select id="${id}">${o.map(x=>`<option>${esc(x)}</option>`).join('')}</select>`;
 return `<div class="cg tester"><div class="lg">Packet tester</div><div class="trow">${sel('tsSrc',T.src)}<span>to</span>${sel('tsDst',T.dst)}<span>port</span>${sel('tsPort',T.port)}<button type="button" class="btn alt sm" data-cf="test">Test</button></div><div id="tsRes" class="dim">Pick a source, destination and port to see which rule matches.</div></div>`}
function cfRender(){const C=job.cfg;let h=`<div class="cfg"><div class="lhead"><b>${esc(C.title)}</b><span>${esc(C.sub||'')}</span></div>`;
 for(const g of C.groups||[])h+=`<div class="cg"><div class="lg">${esc(g.t)}</div>${g.f.map(cfField).join('')}</div>`;
 if(C.rules)h+=cfRules();if(C.tester)h+=cfTester();if(C.preview)h+=`<div class="cg"><div class="lg">${esc(C.previewT||'Preview')}</div><pre class="cprev" id="cfPrev"></pre></div>`;
 h+=`<div class="capply"><button class="btn" type="button" data-cf="apply">${esc(C.applyLabel||'Apply config')}</button><span id="cfRes" class="dim">${esc(C.applyHint||'Nothing changes until you apply it.')}</span></div></div>`;
 $('pCfg').innerHTML=h;cfPrev()}
const cfPrev=()=>{const p=$('cfPrev');if(p&&job.cfg.preview)p.textContent=job.cfg.preview(CF)};
function cfApply(){const C=job.cfg,bad=C.validate&&C.validate(CF);if(bad){wrongTry();$('cfRes').innerHTML=`<span class="er">${esc(bad)}</span>`;fb(bad,'e');return}
 const tasks=job.q.filter(q=>q.test);let pass=0;const fail=[];
 for(const q of tasks){let ok=false;try{ok=!!q.test(CF)}catch(_){}if(ok)pass++;else fail.push(q.label)}
 for(const q of tasks)if(!q.solved){let ok=false;try{ok=!!q.test(CF)}catch(_){}if(ok)flag(q.flag)}
 const vb=C.applyLabel?'Checked':'Applied',msg=fail.length?`${vb}. ${pass} of ${tasks.length} checks pass. Still failing: ${fail.join('; ')}.`:`${vb}. All ${tasks.length} checks pass.`;
 $('cfRes').innerHTML=`<span class="${fail.length?'wa':'ok'}">${esc(msg)}</span>`;if(fail.length){job.applies=(job.applies||0)+1;if(job.applies>2)wrongTry()}if(!job.q.every(q=>q.solved))fb(msg,fail.length?'w':'g')}
$('pCfg').addEventListener('change',e=>{const t=e.target;if(!job||!job.cfg)return;
 if(t.dataset.k){const f=(job.cfg.groups||[]).flatMap(g=>g.f).find(x=>x.k===t.dataset.k);CF.v[t.dataset.k]=f.type==='tog'?t.checked:f.type==='sel'?+t.value:t.value;cfPrev();return}
 if(t.dataset.ri!==undefined){const r=CF.rules[+t.dataset.ri];if(t.dataset.rk==='on'){r.on=t.checked;t.closest('tr').classList.toggle('off',!r.on)}else r.act=t.value;cfPrev()}});
$('pCfg').addEventListener('input',e=>{const t=e.target;if(t.dataset.k&&t.tagName==='INPUT'&&t.type!=='checkbox'){CF.v[t.dataset.k]=t.value;cfPrev()}});
$('pCfg').addEventListener('focusin',e=>{if(e.target.tagName==='INPUT'&&e.target.type!=='checkbox')lastIn=e.target});
$('pCfg').addEventListener('click',e=>{const b=e.target.closest('[data-cf]');if(!b||!job||!job.cfg)return;
 if(b.dataset.cf==='apply')cfApply();
 if(b.dataset.cf==='test'){const p={src:$('tsSrc').value,dst:$('tsDst').value,port:$('tsPort').value},r=fwEval(CF.rules,p);
  $('tsRes').innerHTML=r.i<0?`No rule matched: <b class="er">DENY</b> (implicit deny)`:`Rule ${r.i+1} matched first: <b class="${r.act==='ALLOW'?'ok':'er'}">${r.act}</b>`;if(job.cfg.tester.onTest)job.cfg.tester.onTest(p,r)}});

/* ---------- chat (calls and messages with an NPC) ---------- */
const CT={node:null,busy:false,tok:0};
function ctInit(j){CT.node=null;CT.busy=false;CT.tok++;
 $('pChat').innerHTML=`<div class="chat"><div class="lhead"><b>${esc(j.chat.title)}</b><span>${esc(j.chat.sub||'')}</span></div><div class="clog" id="ctLog"></div><div class="copts" id="ctOpts"></div></div>`;ctGo(j.chat.start,true)}
function ctLine(w,t,cls){const d=document.createElement('div');d.className='cl '+(cls||'npc');d.innerHTML=(w?`<b>${esc(w)}</b>`:'')+`<span>${esc(t)}</span>`;const L=$('ctLog');L.appendChild(d);L.scrollTop=L.scrollHeight}
function ctGo(id,instant){const C=job.chat,n=C.nodes[id];CT.node=id;CT.busy=true;$('ctOpts').innerHTML='';const tok=++CT.tok;
 const lines=[...(n.sys||[]).map(t=>['',t,'sys']),...(n.npc||[]).map(t=>[n.who||C.who,t,'npc'])];let k=0;
 const step=()=>{if(tok!==CT.tok)return;if(k<lines.length){const [w,t,c]=lines[k++];ctLine(w,t,c);setTimeout(step,instant&&k===1?60:420);return}
  CT.busy=false;if(n.flag)flag(n.flag);ctOpts()};step()}
function ctOpts(){const n=job.chat.nodes[CT.node];const o=$('ctOpts');
 if(!n.opts||!n.opts.length){o.innerHTML=`<div class="cend">${esc(n.endText||'Conversation ended.')}</div>`;return}
 o.innerHTML=n.opts.map((x,i)=>x.used?'':`<button type="button" data-o="${i}">${esc(x.t)}</button>`).join('')}
$('pChat').addEventListener('click',e=>{const b=e.target.closest('[data-o]');if(!b||!job||!job.chat||CT.busy)return;const n=job.chat.nodes[CT.node],x=n.opts[+b.dataset.o];
 ctLine('You',x.say||x.t,'me');
 if(x.need&&!hasFlag(x.need)){wrongTry();CT.busy=true;$('ctOpts').innerHTML='';setTimeout(()=>{ctLine(job.chat.mentor||'Dee (mentor)',x.needMsg,'tip');CT.busy=false;ctOpts();fb(x.needMsg,'w')},380);return}
 if(x.bad){wrongTry();x.used=1;CT.busy=true;$('ctOpts').innerHTML='';setTimeout(()=>{ctLine(job.chat.mentor||'Dee (mentor)',x.bad,'tip');CT.busy=false;ctOpts();fb(x.bad,'w')},380);return}
 if(x.flag)flag(x.flag);if(x.go)setTimeout(()=>ctGo(x.go),300);else ctOpts()});

/* ---------- exam (multiple choice questions in the main area) ---------- */
function exRender(){if(!job||!job.tools.includes('exam'))return;const qs=job.q.map((q,i)=>[q,i]).filter(([q])=>q.exam);
 const done=qs.filter(([q])=>q.solved).length,first=qs.filter(([q])=>q.solved&&q.first).length;
 $('pExam').innerHTML=`<div class="exam"><div class="lhead"><b>${esc((job.exam&&job.exam.title)||'Practice exam')}</b><span>${done}/${qs.length} answered · ${first} right first time</span></div>${job.exam&&job.exam.note?`<p class="enote">${esc(job.exam.note)}</p>`:''}`+
  qs.map(([q,i])=>`<div class="eq${q.solved?' ok':''}" id="eq${i}" data-i="${i}"><h5>Q${q.n}${q.solved?(q.first?' · right first time':' · answered'):''}</h5><p>${esc(q.label)}</p>${q.solved?`<div class="got">${esc(q.got)}</div>${q.ok?`<div class="why">${esc(q.ok)}</div>`:''}`:`<div class="ch">${q.choices.map((c,k)=>`<button type="button" data-k="${k}">${esc(c)}</button>`).join('')}</div>`}</div>`).join('')+'</div>'}
$('pExam').addEventListener('click',e=>{const b=e.target.closest('.ch button');if(!b||!job)return;const i=+b.closest('.eq').dataset.i,q=job.q[i];
 const sc=$('pExam').scrollTop;answer(i,q.choices[+b.dataset.k],null,true);if(!q.solved){const d=$('eq'+i);if(d){d.classList.remove('bad');void d.offsetWidth;d.classList.add('bad')}}else $('pExam').scrollTop=sc});
