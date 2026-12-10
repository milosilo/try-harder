'use strict';
/* Job console: tools on the left (terminal, mail, capture, config, chat, exam) and the mission panel on the right
   (objective, scope, findings, intel). On phones the mission panel folds into a one-finding bar.
   Finding kinds: text answer (check), multiple choice (choices; choices[0] is right unless answer is set, shown shuffled),
   task (flag: solved when a tool calls flag(name)), config task (flag + test(CF), checked on Apply), exam (choice shown in the Exam tool). */
let job=null,hintN=0,lastIn=null,solving=false,curTool='term';
const out=$('out');
const TOOLN={notes:'Notes',term:'Terminal',mail:'Mail',logs:'Capture',cfg:'Config',chat:'Chat',exam:'Exam',siem:'Alerts'};
const PANE={notes:'pNotes',term:'pTerm',mail:'pMail',logs:'pLogs',cfg:'pCfg',chat:'pChat',exam:'pExam',siem:'pSiem'};
const toolName=(j,t)=>(t==='logs'&&j.logs&&j.logs.tab)||(t==='siem'&&j.siem&&j.siem.tab)||(t==='cfg'&&j.cfg&&j.cfg.tab)||(t==='chat'&&j.chat&&j.chat.tab)||TOOLN[t];
const labIn=(j,t)=>{const n=toolName(j,t);return /lab/i.test(n)?'':' in '+n};
const print=(s,c)=>{const d=document.createElement('div');if(c)d.className=c;d.textContent=s;out.appendChild(d);out.scrollTop=out.scrollHeight};
const isTouch=()=>document.body.classList.contains('touch');
const norm=x=>String(x).normalize('NFKC').toLowerCase().replace(/[‐-―−]/g,'-').replace(/[`"'‘’“”()<>\[\]]/g,' ').replace(/\s+/g,' ').trim().replace(/[.,;!?]+$/,'').trim();
function qMatch(q,raw){const a=norm(raw);if(!a)return false;const c=[a],i=a.lastIndexOf(':');if(i>=0)c.push(a.slice(i+1).trim());
 const ok=x=>{if(!x)return false;if(typeof q.check==='function')return q.check(x);if(q.check instanceof RegExp)return q.check.test(x);return [].concat(q.check).some(v=>norm(v)===x)};
 return c.some(ok)}
const setPrompt=()=>{$('tprompt').textContent=`${shPretty()} $`};
const shuffle=a=>{for(let i=a.length-1;i>0;i--){const k=Math.floor(MR()*(i+1));[a[i],a[k]]=[a[k],a[i]]}return a};
const fb=(m,c)=>{const e=$('jFb');e.textContent=m;e.className='fb '+(c||'')};
const wrongTry=()=>{if(job)job.wrong++};
const hasFlag=n=>!!job&&!!job.flags&&job.flags.has(n);
const result=()=>({wrong:job.wrong,hints:hintN,strikes:job.strikes,first:job.q.filter(q=>q.first).length,total:job.q.length});

function renderQs(){const box=$('jQs');box.innerHTML='';let first=true,done=0;
 job.q.forEach((q,i)=>{const d=document.createElement('div');d.className='q';d.dataset.i=i;const cur=()=>{if(first&&!q.solved){d.classList.add('cur');first=false}};
  if(q.solved)done++;
  if(q.exam){d.classList.add('ex');if(q.solved)d.classList.add('ok');d.innerHTML=`<label>Q${q.n} · ${esc(q.short||q.label)}</label>`;cur()}
  else if(q.solved){d.classList.add('ok');d.innerHTML=`<label>${esc(q.label)}</label><div class="got">${esc(q.got)}</div>${job.les&&q.choices&&q.ok?`<div class="why">${esc(q.ok)}</div>`:''}`}
  else if(q.flag){d.classList.add('task');d.innerHTML=`<label>${esc(q.label)}</label><div class="how">${esc(q.how||'')}</div>`;cur()}
  else if(q.choices){d.innerHTML=`<label>${esc(q.label)}</label><div class="ch">${q.choices.map((c,k)=>`<button type="button" data-k="${k}">${esc(c)}</button>`).join('')}</div>`;cur()}
  else{d.innerHTML=`<label for="qa${i}">${esc(q.label)}</label><form class="qa" autocomplete="off"><input class="inp" id="qa${i}" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="send" placeholder="${esc(q.ph||'your answer')}"><button class="btn sm" type="submit">Submit</button></form>`;cur()}
  box.appendChild(d)});
 $('jCount').textContent=`${done}/${job.q.length}`;
 for(const f of box.querySelectorAll('form.qa')){const i=+f.parentNode.dataset.i,inp=f.querySelector('input');
  inp.addEventListener('focus',()=>{lastIn=inp});
  f.addEventListener('submit',e=>{e.preventDefault();const v=inp.value.trim();if(!v){fb('Type your answer in the box first.','e');inp.focus();return}answer(i,v,inp)})}
 for(const b of box.querySelectorAll('.ch button'))b.addEventListener('click',()=>{const i=+b.closest('.q').dataset.i;answer(i,job.q[i].choices[+b.dataset.k],null,true)});
 for(const d of box.querySelectorAll('.q.ex'))d.addEventListener('click',()=>{setTool('exam');const t=$('eq'+d.dataset.i);if(t)t.scrollIntoView({block:'start',behavior:'smooth'})});
 exRender()}

const shake=i=>{const d=$('jQs').querySelector(`.q[data-i="${i}"]`);if(d){d.classList.remove('bad');void d.offsetWidth;d.classList.add('bad')}};
function answer(i,v,inp,isChoice,fromTerm){const q=job.q[i];if(!q||q.solved||solving)return;
 if(fromTerm)print(`[finding] ${q.label}: ${v}`,'c');
 const ok=isChoice?q.choices.indexOf(v)===q.answer:qMatch(q,v);
 if(ok)return solveQ(i,v,fromTerm);
 q.tries++;job.wrong++;const m=q.no&&q.tries===1?q.no:job.les?(q.tries>1?'Not quite. The Notes tab covers this one.':'Not quite. Try again: the right pick shows why.'):q.tries>1?'Not confirmed. Press Hint for the next step.':'Not confirmed. Check the evidence and try again.';
 fb(m,'e');if(fromTerm)print(m,'e');shake(i);if(inp)try{inp.select()}catch(_){}}
function solveQ(i,got,fromTerm){const q=job.q[i];q.solved=true;q.got=got;q.first=q.tries===0;
 const m=q.ok||'Confirmed. Logged to the client report.';fb(m,'g');if(fromTerm)print(m,'g');renderQs();
 if(job.q.every(x=>x.solved)){solving=true;const j=job,wait=q.exam||j.les?2200:1300;setTimeout(()=>fb(j.les?'Lab and checks done. Scoring the lesson...':'All findings confirmed. Closing the contract...','g'),q.exam||j.les?900:0);setTimeout(()=>(j.les?finishLesson:finishJob)(j,result()),wait)}
 else if(!isTouch()&&!fromTerm&&curTool!=='term'){const nx=$('jQs').querySelector('.q.cur input');if(nx&&document.activeElement&&document.activeElement.closest&&document.activeElement.closest('#jQs'))nx.focus()}}
/* tools call flag(name) when the player does the thing a task finding asks for */
function flag(name){if(!job)return;job.flags.add(name);job.q.forEach((q,i)=>{if(!q.solved&&q.flag===name)solveQ(i,q.done||'Done')})}
/* out-of-scope action: three strikes end the contract */
function strike(msg){if(!job||solving)return msg;job.strikes++;pips();const m=`${msg} Scope strike ${job.strikes} of 3.`;fb(m,'e');
 if(job.strikes>=3){solving=true;const j=job;setTimeout(()=>failJob(j,msg+' That was the third out-of-scope action, so the client ended the contract.'),1200)}return m}
const pips=()=>{const p=$('jPips');p.hidden=!job.strict;p.innerHTML='<span>SCOPE</span>'+[0,1,2].map(k=>`<i class="${k<job.strikes?'x':''}"></i>`).join('')};
const firstOpen=()=>job.q.findIndex(q=>!q.solved&&!q.choices&&!q.flag);

function runLine(raw){const line=raw.trim();print(`${shPretty()} $ ${line}`,'c');if(!line)return;
 const w=line.split(/\s+/)[0].toLowerCase();
 if(w==='exit')return closeJob();if(w==='hint')return giveHint();
 if(w==='submit'){const v=line.slice(6).trim(),i=firstOpen();if(!v)return print('usage: submit <answer>, or use the Findings panel','e');if(i<0)return print('No open text findings. Use the Findings panel.','e');return answer(i,v,null,false,true)}
 const r=shExec(line,{print});if(r.clear){out.innerHTML='';return}
 if(r.nf){const i=job.q.findIndex(q=>!q.solved&&!q.choices&&!q.flag&&qMatch(q,line));if(i>=0){print('That looks like a finding, so it was logged.','d');return answer(i,line,null,false,true)}
  print(r.out+' Findings go in the panel'+(isTouch()?' below.':' on the right.'),'e');return}
 if(r.out!=='')print(r.out,r.err?(r.scope?'w':'e'):(r.ok?'g':''));setPrompt()}

function giveHint(){const h=job.hints||[];if(!h.length)return fb('No intel for this one.','d');const t=h[Math.min(hintN,h.length-1)];
 if(hintN<h.length){const p=document.createElement('p');p.textContent=(hintN+1)+'. '+t;const box=$('jHints');if(!hintN)box.innerHTML='';box.appendChild(p)}hintN++;
 fb('Hint: '+t,'w');if(curTool==='term')print('Hint: '+t,'w');
 if(!isTouch()&&curTool==='term')setTimeout(()=>{try{(lastIn&&lastIn.offsetParent?lastIn:$('tin')).focus()}catch(_){}},30)}

function setTool(t){if(!job||!job.tools.includes(t))t=job.tools[0];curTool=t;
 for(const [k,id] of Object.entries(PANE))$(id).classList.toggle('on',k===t);
 for(const b of $('jTabs').children)b.classList.toggle('on',b.dataset.t===t);
 if(t==='term'&&!isTouch())setTimeout(()=>{try{$('tin').focus()}catch(_){}},30)}
$('jTabs').addEventListener('click',e=>{const b=e.target.closest('button[data-t]');if(b)setTool(b.dataset.t)});

function openJob(j){job=j;hintN=0;lastIn=null;solving=false;overlay=true;out.innerHTML='';job.wrong=0;job.strikes=0;job.applies=0;job.flags=new Set();job.st={};if(j.reset)j.reset(j);
 let n=0;j.q0=j.q0||j.q;job.q=j.q0.map(q=>{const c=Object.assign({},q,{solved:false,got:'',tries:0,first:false});if(c.exam)c.n=++n;
  if(c.choices){const right=c.choices[q.answer??0];c.choices=shuffle(c.choices.slice());c.answer=c.choices.indexOf(right)}return c});
 if(j.chat)for(const nd of Object.values(j.chat.nodes))for(const o of nd.opts||[])o.used=0;
 shStart(j);const tr=TRACKS[j.track]||TRACKS.foundations;
 $('jTag').textContent=tr.short;$('jTag').style.background=tr.color;$('jTitle').textContent=j.name;$('jSub').textContent=`${j.code||'contract'} · ${j.client}`;
 $('jObj').textContent=j.objective;$('jScope').textContent=j.scope;$('jHints').innerHTML='<p class="dim">Stuck? Press Hint.</p>';fb(j.tip||'Work the evidence, then log each finding here.','d');pips();
 $('jSide').classList.remove('open');$('jBrief').textContent='Brief';
 $('jTabs').innerHTML=j.tools.map(t=>`<button type="button" data-t="${t}">${esc(toolName(j,t))}</button>`).join('');$('jTabs').hidden=j.tools.length<2;
 if(j.tools.includes('notes'))ntInit(j);if(j.tools.includes('mail'))mlInit(j);if(j.tools.includes('logs'))lgInit(j);if(j.tools.includes('cfg'))cfInit(j);if(j.tools.includes('siem'))siInit(j);
 renderQs();setPrompt();$('chips').innerHTML='';
 if(j.tools.includes('term')){print(`${j.les?'HBS Academy lab':'HBS field console'} · ${j.code||''} · ${j.user||'analyst'}@${j.host||'laptop'}`,'d');print(`Scope: ${j.scope}`,'d');
  print('Investigate with the terminal. Log each answer in Findings'+(isTouch()?' below.':' on the right.')+' Type help for commands.','d');
  $('chips').innerHTML=(j.chips||[]).map(c=>`<button type="button" data-c="${esc(c)}">${esc(c.trim())}</button>`).join('')}
 $('job').classList.add('on');setTool(j.tools[0]);
 if(j.tools.includes('chat'))ctInit(j)}
/* lesson study notes: key idea, a worked walkthrough, exam tips and key terms */
function ntInit(j){const s=j.study||{},b=BP[j.track],d=b.doms[j.dom-1],lab=j.tools.find(t=>t!=='notes');
 let h=`<div class="notes"><div class="lhead"><b>Study notes</b><span>${esc(b.exam)} objective ${esc(j.obj)} · Domain ${j.dom}: ${esc(d[0])} · ${d[1]}% of the exam</span></div>`;
 if(s.key)h+=`<section><h5>Key idea</h5>${s.key.map(p=>`<p>${esc(p)}</p>`).join('')}</section>`;
 if(s.walk)h+=`<section><h5>${esc(s.walk.t||'Walkthrough')}</h5><ol class="walk">${s.walk.steps.map(st=>`<li><p>${esc(st[0])}</p>${st[1]?`<pre class="wc">${esc(st[1])}</pre>`:''}${st[2]?`<pre class="wo">${esc(st[2])}</pre>`:''}</li>`).join('')}</ol></section>`;
 if(s.tips)h+=`<section><h5>Exam tips</h5><ul>${s.tips.map(t=>`<li>${esc(t)}</li>`).join('')}</ul></section>`;
 if(s.terms)h+=`<section><h5>Key terms</h5><dl>${s.terms.map(([t,x])=>`<dt>${esc(t)}</dt><dd>${esc(x)}</dd>`).join('')}</dl></section>`;
 h+=`<div class="nlab">${lab?`<button type="button" class="btn" data-nt="lab">Start the lab${esc(labIn(j,lab))}</button>`:''}<span>Then log your answers in Findings. You need ${LES_PASS}% right on the first try to pass.</span></div></div>`;
 $('pNotes').innerHTML=h;$('pNotes').scrollTop=0}
$('pNotes').addEventListener('click',e=>{const b=e.target.closest('[data-nt]');if(!b||!job)return;const lab=job.tools.find(t=>t!=='notes');if(lab)setTool(lab)});
function closeJob(){$('job').classList.remove('on');for(const el of $('job').querySelectorAll('input'))el.blur();CT.tok++;overlay=false}

$('tform').addEventListener('submit',e=>{e.preventDefault();const v=$('tin').value;$('tin').value='';runLine(v)});
$('tin').addEventListener('focus',()=>{lastIn=$('tin')});
$('tin').addEventListener('keydown',e=>{if(e.key!=='Tab')return;e.preventDefault();
 const v=$('tin').value,m=v.match(/^(.*\s)?(\S*)$/);if(!m)return;const pre=m[1]||'',word=m[2],k=word.lastIndexOf('/'),dirPart=k>=0?word.slice(0,k+1):'',stem=k>=0?word.slice(k+1):word;
 if(!pre&&!dirPart){const names=[...new Set([...Object.keys(CMDS),...Object.keys(SH.job.cmds||{})])].filter(x=>x.startsWith(stem)).sort();if(names.length===1)$('tin').value=names[0]+' ';else if(names.length>1)print(names.join('   '),'d');return}
 const base=shNode(shResolve(dirPart||'.'));if(!base||!base.d)return;const c=Object.keys(base.c).filter(x=>x.startsWith(stem));
 if(c.length===1)$('tin').value=pre+dirPart+c[0]+(base.c[c[0]].d?'/':'');else if(c.length>1)print(c.join('   '),'d')});
$('chips').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;const c=b.dataset.c;if(c.endsWith(' ')){$('tin').value=c;$('tin').focus()}else runLine(c)});
$('jHint').onclick=giveHint;$('jExit').onclick=closeJob;
$('jBrief').onclick=()=>{const s=$('jSide');s.classList.toggle('open');$('jBrief').textContent=s.classList.contains('open')?'Tools':'Brief'};
