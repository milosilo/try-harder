'use strict';
/* Lessons: shared lab builders, exam-domain tags for the built contracts and cert days,
   and the cert day draw that follows each exam's domain weights.
   A lesson = study notes (key idea, worked walkthrough, exam tips, key terms) + a lab in the game's tools
   + exam-style checks. Everything is fictional and simulated. */

/* ---------- SHA-256 (real digests, so the hashing labs behave like the real tool) ---------- */
function sha256hex(str){const s=unescape(encodeURIComponent(str)),rr=(v,a)=>(v>>>a)|(v<<(32-a)),H=[],K=[],W=[],comp={};
 for(let c=2,n=0;n<64;c++){if(comp[c])continue;for(let i=0;i<313;i+=c)comp[i]=1;H[n]=(Math.pow(c,.5)*4294967296)|0;K[n++]=(Math.pow(c,1/3)*4294967296)|0}
 let m=s+'\x80';while(m.length%64-56)m+='\x00';
 for(let i=0;i<m.length;i++)W[i>>2]|=m.charCodeAt(i)<<((3-i)%4)*8;
 W[W.length]=(s.length*8/4294967296)|0;W[W.length]=s.length*8;
 let h=H.slice(0,8);
 for(let j=0;j<W.length;){const w=W.slice(j,j+=16),old=h;h=h.slice(0,8);
  for(let i=0;i<64;i++){const w15=w[i-15],w2=w[i-2],a=h[0],e=h[4];
   const t1=h[7]+(rr(e,6)^rr(e,11)^rr(e,25))+((e&h[5])^(~e&h[6]))+K[i]+(w[i]=i<16?w[i]:(w[i-16]+(rr(w15,7)^rr(w15,18)^(w15>>>3))+w[i-7]+(rr(w2,17)^rr(w2,19)^(w2>>>10)))|0);
   const t2=(rr(a,2)^rr(a,13)^rr(a,22))+((a&h[1])^(a&h[2])^(h[1]&h[2]));
   h=[(t1+t2)|0].concat(h);h[4]=(h[4]+t1)|0}
  for(let i=0;i<8;i++)h[i]=(h[i]+old[i])|0}
 let out='';for(let i=0;i<8;i++)for(let k=3;k>=0;k--){const b=(h[i]>>(k*8))&255;out+=(b<16?'0':'')+b.toString(16)}return out}
/* sha256sum for lesson shells: a file may carry .sha to stand in for binary content */
const shaCmd=a=>{const fs=a.filter(x=>!x.startsWith('-'));if(!fs.length)return{out:'usage: sha256sum FILE...',err:true};
 return{out:fs.map(f=>{const {n}=shGet(f);if(!n)return `sha256sum: ${f}: No such file or directory`;if(n.d)return `sha256sum: ${f}: Is a directory`;return `${n.sha||sha256hex(shText(n))}  ${f}`}).join('\n')}};

/* ---------- lab builders ---------- */
/* sorting lab: each item gets a select with its group's options; one task per group checks them all */
function sortLab(o){const gs=o.groups||[{t:o.group||'Items',opts:o.opts,items:o.items,task:o.task}];
 const groups=gs.map((g,gi)=>({t:g.t,f:g.items.map((it,i)=>({k:`g${gi}s${i}`,l:it[0],type:'sel',o:['Pick one'].concat(g.opts),v:0,h:it[2]}))}));
 const ok=(CF,gi)=>gs[gi].items.filter((it,i)=>CF.v[`g${gi}s${i}`]===it[1]+1).length;
 return{cfg:{tab:o.tab||'Lab',title:o.title,sub:o.sub,groups,applyLabel:'Check answers',applyHint:'Pick an answer for every item, then press Check answers.',
  validate:CF=>gs.every((g,gi)=>ok(CF,gi)===g.items.length)?'':gs.map((g,gi)=>`${g.t}: ${ok(CF,gi)} of ${g.items.length} right`).join(' · ')+'. Check the study notes and fix the rest.'},
  tasks:gs.map((g,gi)=>({label:g.task||`${g.t}: all ${g.items.length} right`,flag:'sort'+gi,how:'Pick an answer for each one, then press Check answers.',test:CF=>ok(CF,gi)===g.items.length,done:'All right'}))}}
/* lesson prep: a sorting lab, terminal files, and the checks (chk) that also feed the cert day bank */
function prepLesson(o){if(o.sort){const L=sortLab(o.sort);o.cfg=L.cfg;o.tools=['cfg'];o.q=L.tasks.concat(o.q||[])}
 if(o.files){o.fs=D(o.files);o.tools=o.tools||['term']}
 if(o.tools&&o.tools.includes('term')){o.cmds=Object.assign({sha256sum:shaCmd},o.cmds||{});o.user=o.user||'student';o.host=o.host||'academy-lab'}
 o.q=(o.q||[]).concat((o.chk||[]).map(c=>Object.assign({chk:1},c)));return o}
const addLessonSet=list=>addLessons(list.map(prepLesson));

/* ---------- exam domains for the built contracts and cert days ---------- */
const UNIT_DOM={'fnd-hd1':2,'fnd-hd2':2,'fnd-hd3':2,'fnd-hd5':2,'fnd-net1':3,'fnd-net2':3,'fnd-hd4':3,'fnd-net3':4,'fnd-net4':4,'fnd-net5':4,
 'soc-tri1':1,'soc-tri2':1,'soc-tri3':1,'soc-tri4':1,'soc-tri5':1,'soc-ir1':3,'soc-ir2':3,'soc-ir3':3,'soc-ir4':3,'soc-ir5':3};
for(const [id,d] of Object.entries(UNIT_DOM)){const j=jobById(id);if(j)j.dom=d}
const CERT_DOM={
 'fnd-cert':{'Ransomware and the CIA triad':1,'True MFA':4,'Least privilege':4,'Replace Telnet':3,'Hashing':1,'Symmetric encryption':1,'3-2-1 backups':3,'Incident response order':4,'Physical controls':1,'Compensating control':1,'Lab: count failed logins':4,'Lab: report the phish':2},
 'soc-cert':{'Sign-in log source':1,'Approved pentest alert':1,'False negative':2,'Spraying in ATT&CK':3,'Ransomware first step':3,'KQL failed sign-ins':1,'SOAR playbooks':1,'Beaconing':1,'Why preserve evidence':3,'Pyramid of Pain':1,'Lab: triage C-01':1,'Lab: triage C-02':1,'Lab: count failures':1}};
const CERT_N=20;
/* a cert day: tag its questions with exam domains, write its brief, and draw a fresh mix on every try */
function setupCert(id,map){const j=jobById(id);if(!j)return;for(const q of j.q)q.dom=map[q.short]||1;
 const labs=j.q.filter(q=>!q.exam).length,b=BP[j.track];
 j.brief=`A practice day in the style of ${b.exam}: ${CERT_N} questions drawn by the exam's domain weights, ${labs} of them hands-on lab tasks. Your score is the share you get right on the first try, and the pass mark is ${j.pass||75}%. Every try draws a new mix, and the result shows your score per domain. Practice only: it is not linked to any real exam.`;
 j.reset=jj=>{jj.q0=certDraw(jj)}}
for(const [id,map] of Object.entries(CERT_DOM))setupCert(id,map);
/* the cert day: lab tasks always, then exam questions per domain by weight, from the day's own questions and the course's lesson checks */
function certDraw(j){const own=j.qAll||(j.qAll=j.q.slice()),b=BP[j.track],labs=own.filter(q=>!q.exam);
 const pool=own.filter(q=>q.exam).concat(LESSONS.filter(l=>l.track===j.track).flatMap(l=>(l.q0||l.q).filter(q=>q.chk).map(q=>Object.assign({},q,{exam:1,short:q.s||l.name,dom:l.dom}))));
 const N=Math.max(CERT_N,labs.length),raw=b.doms.map(d=>N*d[1]/100),cnt=raw.map(Math.floor);
 raw.map((r,i)=>[r-cnt[i],i]).sort((x,y)=>y[0]-x[0]).slice(0,N-cnt.reduce((a,c)=>a+c,0)).forEach(([,i])=>cnt[i]++);
 const ex=[],lb=[];b.doms.forEach((d,i)=>{const L=labs.filter(q=>q.dom===i+1);lb.push(...L);ex.push(...shuffle(pool.filter(q=>q.dom===i+1)).slice(0,Math.max(0,cnt[i]-L.length)))});
 const rest=shuffle(pool.filter(q=>!ex.includes(q)));while(ex.length+lb.length<N&&rest.length)ex.push(rest.pop());
 return ex.concat(lb)}
