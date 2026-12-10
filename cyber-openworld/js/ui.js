'use strict';
/* HUD, input, overlays (intro, contract brief, report, termination), city map and minimap drawing */
const keys={};let joy={x:0,y:0},overlay=true,actQueued=false,route=null,scene=null;
const isOn=id=>$(id).classList.contains('on');
const typing=e=>e.target&&/^(INPUT|SELECT|TEXTAREA)$/.test(e.target.tagName);
$('ver').textContent=VERSION;$('ver2').textContent=VERSION;

/* ---------- HUD ---------- */
const hud=()=>{$('cash').textContent='$'+S.cash.toLocaleString();const lv=level();$('lvl').textContent='LVL '+String(lv).padStart(2,'0');
 $('xpt').textContent=(S.xp%100)+'/100 XP';$('xpb').style.width=(S.xp%100)+'%';$('rep').textContent='REP '+S.rep;
 const n=nextJob(),o=$('obj');
 if(coRunning())coDraw(true);else{o.classList.remove('co','hot','late');coShown='';
  o.innerHTML=n?`<span class="t">${S.active===n.id?'ACTIVE':'NEXT'}</span><b>${esc(n.name)}</b> · ${esc(distAt(n.tx*T,n.ty*T).name)}`:'<span class="t">ALL CLEAR</span>Every open contract is closed.'}
 if(typeof phBadge==='function')phBadge()};
const showUI=on=>{for(const id of['hud','obj','phoneBtn','mmf'])$(id).style.display=on?(id==='phoneBtn'?'flex':'block'):'none';
 const t=on&&document.body.classList.contains('touch');pad.style.display=t?'block':'none';$('act').style.display=t?'block':'none'};
let bannerT=0;const banner=d=>{const here=JOBS.filter(j=>distAt(j.tx*T,j.ty*T)===d),open=here.filter(isOpen).length,left=here.filter(j=>!isDone(j)).length,soon=SOON.some(s=>distAt(s.tx*T,s.ty*T)===d);
 $('bName').textContent=d.name;$('bSub').textContent=d===BAY?'Open water. Kestrel Island lies to the south.':distTrackLabel(d)+(open?` · ${open} contract${open>1?'s':''} open`:left?` · ${left} contract${left>1?'s':''} locked for now`:soon?' · contracts in a later build':' · all contracts closed');
 $('banner').classList.add('on');clearTimeout(bannerT);bannerT=setTimeout(()=>$('banner').classList.remove('on'),2800)};
let toastT=0;function toast(html,onTap){const t=$('toast');t.innerHTML=html;t.style.display='block';t.classList.add('on');t.onclick=onTap||null;clearTimeout(toastT);toastT=setTimeout(()=>{t.classList.remove('on');setTimeout(()=>{if(!t.classList.contains('on'))t.style.display='none'},400)},4200)}

/* ---------- timed incident callouts ----------
   Respond now (phone) starts a clock sized to the distance. Reach the site before it runs out for a response bonus.
   Being late costs only the bonus. The clock pauses while the phone, the map or a card is open. */
const CO={id:null,t:0,lim:0,arr:-1};let coShown='';
const fmtT=s=>{s=Math.max(0,Math.round(s));return Math.floor(s/60)+':'+String(s%60).padStart(2,'0')};
const coBonus=j=>Math.round(j.cash*.25);
const coRunning=()=>!!CO.id&&CO.arr<0;
function startCallout(j){const me=scene?scene.me():{x:j.tx*T,y:j.ty*T},d=Math.abs(me.x-j.tx*T)+Math.abs(me.y-j.ty*T),walk=scene&&!scene.riding;
 CO.id=j.id;CO.t=0;CO.arr=-1;CO.lim=Math.max(20,Math.ceil(d/380+12));S.active=j.id;save();
 if(scene){if(walk){scene.useVehicle(scene.vt);scene.mount()}scene.refreshMarkers();scene.routeT=0;scene.autoFor=null}hud();
 toast(`<b>Callout accepted · ${fmtT(CO.lim)} on the clock</b><span>${esc(j.site)}. Beat the clock for a +$${coBonus(j)} response bonus.${walk?` You are on your ${esc(VEH[scene.vt].short)}.`:''}</span>`)}
function coDraw(force){const j=jobById(CO.id);if(!j)return;const left=CO.lim-CO.t,late=left<0,o=$('obj');
 const h=`<span class="t">${late?'LATE':'CALLOUT'}</span><b>${late?'+'+fmtT(-left):fmtT(left)}</b> · ${esc(j.site)}`;
 if(force||h!==coShown){coShown=h;o.innerHTML=h;o.classList.add('co');o.classList.toggle('hot',!late&&left<=10);o.classList.toggle('late',late)}}
function coTick(sec){if(!coRunning())return;const j=jobById(CO.id);if(!j||isDone(j)){CO.id=null;hud();return}if(!overlay)CO.t+=Math.min(sec,.25);coDraw()}
/* the brief opening at the site counts as arriving */
function coArrive(j){if(CO.id===j.id&&CO.arr<0){CO.arr=CO.t;hud()}}
function coNote(j){if(!j.callout||isDone(j))return '';
 if(CO.id===j.id&&CO.arr>=0){const sp=CO.lim-CO.arr;return sp>=0?`<div class="cob ok"><b>On scene · ${fmtT(sp)} to spare</b>Close the incident for a +$${coBonus(j)} response bonus and +2 REP.</div>`
  :`<div class="cob late"><b>On scene · ${fmtT(-sp)} late</b>No response bonus this time.${S.veh.includes('moto')?'':' A faster vehicle from the Garage helps on the next callout.'}</div>`}
 return `<div class="cob"><b>Timed callout</b>Start it from your phone (Contracts, then Respond now) and arrive before the clock runs out for a +$${coBonus(j)} response bonus.</div>`}
/* settle the clock when the contract closes; returns a line for the report */
function coSettle(j,pay){if(CO.id!==j.id)return '';const sp=CO.lim-CO.arr,arrived=CO.arr>=0;CO.id=null;coShown='';
 if(!pay||!arrived)return '';
 if(sp>=0){S.cash+=coBonus(j);S.rep+=2;return `<div class="cob ok"><b>Response bonus +$${coBonus(j)} · +2 REP</b>You were on scene with ${fmtT(sp)} to spare.</div>`}
 return `<div class="cob late"><b>No response bonus</b>You reached the site ${fmtT(-sp)} after the clock ran out.</div>`}

/* ---------- input ---------- */
addEventListener('keydown',e=>{const k=e.code;
 if(isOn('intro')){if((k==='Enter'||k==='Space')&&!e.repeat){e.preventDefault();$('startBtn').click()}return}
 if(isOn('phone')){if((k==='Escape'||k==='KeyP'||k==='Backspace')&&!e.repeat){e.preventDefault();k==='Escape'||k==='KeyP'?closePhone():phBack()}return}
 if(isOn('job')){if(k==='Escape'){closeJob();return}if(typing(e))return;
  if(curTool==='term'&&!e.ctrlKey&&!e.metaKey&&!e.altKey&&(e.key.length===1||k==='Backspace')&&!(e.target&&e.target.tagName==='BUTTON'&&(k==='Space'||k==='Enter'))){try{(lastIn&&lastIn.offsetParent?lastIn:$('tin')).focus()}catch(_){}}return}
 if(typing(e))return;
 if(isOn('modal')){if(e.repeat)return;if(['KeyE','Enter','Space'].includes(k)){e.preventDefault();const b=$('mcard').querySelector('.btn:not(.alt)');b&&b.click()}else if(k==='Escape')closeModal();return}
 if(isOn('mapv')){if(['KeyM','Escape','KeyE','Enter','Space'].includes(k)&&!e.repeat){e.preventDefault();closeMap()}return}
 keys[k]=true;if(['KeyE','Space','Enter'].includes(k)){e.preventDefault();if(!e.repeat)actQueued=true}
 if(k==='KeyP'&&!e.repeat){openPhone();return}
 if(k==='KeyM'&&!e.repeat)openMap();if(k.startsWith('Arrow'))e.preventDefault()});
addEventListener('keyup',e=>{keys[e.code]=false});
addEventListener('blur',()=>{for(const k in keys)keys[k]=false});
const pad=$('pad'),knob=pad.firstElementChild;let pid=null;
const padMove=e=>{const r=pad.getBoundingClientRect();let x=e.clientX-r.left-70,y=e.clientY-r.top-70;const m=Math.hypot(x,y),mx=50;if(m>mx){x*=mx/m;y*=mx/m}knob.style.transform=`translate(${x}px,${y}px)`;joy={x:x/mx,y:y/mx}};
pad.addEventListener('pointerdown',e=>{pid=e.pointerId;try{pad.setPointerCapture(pid)}catch(_){}padMove(e)});
pad.addEventListener('pointermove',e=>{if(e.pointerId===pid)padMove(e)});
const padEnd=e=>{if(e.pointerId!==pid)return;pid=null;joy={x:0,y:0};knob.style.transform=''};
pad.addEventListener('pointerup',padEnd);pad.addEventListener('pointercancel',padEnd);
$('act').addEventListener('pointerdown',e=>{e.preventDefault();actQueued=true});
$('prompt').addEventListener('pointerdown',e=>{e.preventDefault();actQueued=true});
$('obj').addEventListener('pointerdown',e=>{e.preventDefault();if(!overlay)openPhone('jobs')});
const goTouch=()=>{document.body.classList.add('touch');if(!isOn('intro')){pad.style.display='block';$('act').style.display='block'}};
if(matchMedia('(pointer:coarse)').matches)document.body.classList.add('touch');
addEventListener('touchstart',goTouch,{once:true,passive:true});

/* ---------- cards ---------- */
const keyHint=t=>`<div class="keyhint">${t}</div>`;
const openModal=html=>{overlay=true;$('mcard').innerHTML=html;$('modal').classList.add('on')};
const closeModal=()=>{$('modal').classList.remove('on');overlay=false};
const payRow=j=>`<div class="pay"><span class="c">+$${j.cash}</span><span class="x">+${j.xp} XP</span><span class="r">+${j.rep||0} REP</span></div>`;
const jobKind=j=>j.intro?'Orientation':j.cert?TRACKS[j.track].cert+' · practice only':`${TRACKS[j.track].types[j.type]} · ${j.v} of 5`;
const briefJob=j=>{const tr=TRACKS[j.track],done=isDone(j);coArrive(j);
 openModal(`<div class="kicker" style="color:${tr.color}">Contract · ${esc(j.code)} · ${esc(tr.name)}</div><h2>${esc(j.name)}</h2><div class="sub">${esc(jobKind(j))} · ${esc(j.site)}</div><div class="sub">Client: ${esc(j.client)}</div><p>${esc(j.brief)}</p><div class="scope"><b>SIGNED SCOPE</b>${esc(j.scope)}</div>${coNote(j)}<p><b>Objective:</b> ${esc(j.objective)}</p><div class="tools"><span>Tools</span>${j.tools.map(t=>`<em>${esc(toolName(j,t))}</em>`).join('')}</div>${done?'<p class="dim">Already closed. Replay it for practice: no new payout.</p>':payRow(j)}<div class="row"><button class="btn" id="mGo">${done?'Replay':'Accept and start'}</button><button class="btn alt" id="mNo">Not now</button></div>${keyHint('Enter or E accepts. Esc closes.')}`);
 $('mGo').onclick=()=>{$('modal').classList.remove('on');openJob(j)};$('mNo').onclick=closeModal};
const gradeOf=r=>r.strikes?'C':(r.wrong===0&&r.hints<=1)?'A':(r.wrong<=2&&r.hints<=3)?'B':'C';
function finishJob(j,r){closeJob();const first=!isDone(j);let pass=true,score=0;
 if(j.cert){score=Math.round(100*r.first/r.total);pass=score>=(j.pass||75)}
 const g=j.cert?(score>=90?'A':score>=80?'B':'C'):gradeOf(r);
 if(pass){if(first){S.done.push(j.id);S.cash+=j.cash;S.xp+=j.xp;S.rep+=j.rep||0;S.txp[j.track]=(S.txp[j.track]||0)+j.xp}
  const b=S.best[j.id];if(!b||g<b)S.best[j.id]=g;if(j.cert){S.flags['cert_'+j.track]=Math.max(score,S.flags['cert_'+j.track]||0);if(!S.flags['certd_'+j.track])S.flags['certd_'+j.track]=new Date().toISOString().slice(0,10)}}
 const co=coSettle(j,pass&&first);
 if(S.active&&!isOpen(jobById(S.active)||{id:'',track:'foundations'}))S.active=null;
 save();hud();if(scene){scene.refreshMarkers();scene.routeT=0}
 const n=nextJob(),dn=n&&distAt(n.tx*T,n.ty*T).name;
 openModal(`<div class="kicker"${pass?'':' style="color:var(--amber)"'}>${pass?'Contract closed':'Practice result'} · ${esc(j.code)}</div><div class="rh"><h2>${pass?'Report delivered':'Not passed yet'}</h2><span class="grade g${g}">${j.cert?score+'%':g}</span></div><div class="sub">${esc(j.name)} · ${esc(j.client)}</div>`+
  (pass?(first?payRow(j)+co:'<p class="dim">Replayed: no new payout.</p>'):`<p>You scored ${score}% on first tries. The practice pass mark is ${j.pass||75}%. Read the explanations, then take the day again from your phone.</p>`)+
  `<p class="stats">Wrong tries ${r.wrong} · Hints ${r.hints}${r.strikes?' · Scope strikes '+r.strikes:''}${j.cert?` · Right first time ${r.first} of ${r.total}`:''}</p>${j.cert?certDomains(j):''}<p><b>What you practised:</b> ${esc(j.learn)}</p>`+
  `<p>${n?`Next: <b>${esc(n.name)}</b> in ${esc(dn)}. Follow the route, or pick another contract on your phone.`:'Every contract in this build is closed. More tracks arrive in the next builds.'}</p><div class="row"><button class="btn" id="mOk">Back to the street</button>${j.cert&&pass?`<button class="btn alt" data-cert="${j.track}">View certificate</button>`:''}</div>${keyHint('Enter or E to continue.')}`);
 $('mOk').onclick=()=>{closeModal();if(pass&&first)story(j)}}
/* cert day: first-try score per exam domain */
function certDomains(j){const b=BP[j.track];if(!b)return '';const per=b.doms.map(([d,w],i)=>{const qs=j.q.filter(q=>q.dom===i+1);return{d,w,n:qs.length,f:qs.filter(q=>q.first).length}}).filter(x=>x.n);
 return per.length?`<div class="pdom"><h6>Score by ${esc(b.exam)} domain</h6>${per.map(x=>`<div class="pd"><span>${esc(x.d)} <em>${x.w}%</em></span><i><u style="width:${Math.round(100*x.f/x.n)}%"></u></i><b>${x.f}/${x.n}</b></div>`).join('')}</div>`:''}

/* ---------- lessons ---------- */
const lesKind=l=>{const b=BP[l.track],d=b.doms[l.dom-1];return `${b.exam} objective ${l.obj} · Domain ${l.dom}: ${d[0]} (${d[1]}% of the exam)`};
function nextLesson(t,after){const ls=LESSONS.filter(l=>l.track===t),i=after?ls.indexOf(after):-1;return ls.slice(i+1).find(l=>!lesDone(l))||ls.find(l=>!lesDone(l)&&l!==after)||null}
function briefLesson(l){const tr=TRACKS[l.track],sc=lesScore(l),done=lesDone(l),n=(l.chk||[]).length,lab=l.tools.find(t=>t!=='notes');
 openModal(`<div class="kicker" style="color:${tr.color}">Lesson · ${esc(l.code)} · ${esc(tr.name)}</div><h2>${esc(l.name)}</h2><div class="sub">${esc(lesKind(l))}</div><p>${esc(l.objective)}</p><div class="tools"><span>Steps</span><em>Study notes</em>${lab?`<em>Hands-on lab${esc(labIn(l,lab))}</em>`:''}<em>${n} checks</em></div>`+
  (sc?`<p class="dim">Best score so far: ${sc}%. ${done?'Passed. Retake it any time; XP is paid once.':`You need ${LES_PASS}% to pass.`}</p>`:`<div class="pay"><span class="x">+${l.xp} XP</span><span class="c">Raises ${esc(BP[l.track].exam)} readiness</span></div>`)+
  `<div class="row"><button class="btn" id="mGo">${sc?'Retake lesson':'Start lesson'}</button><button class="btn alt" id="mNo">Not now</button></div>${keyHint('Enter or E starts. Esc closes.')}`);
 $('mGo').onclick=()=>{$('modal').classList.remove('on');openJob(l)};$('mNo').onclick=closeModal}
function finishLesson(l,r){closeJob();const t=l.track,b=BP[t],before=readiness(t),prev=lesScore(l),score=Math.round(100*r.first/r.total),pass=score>=LES_PASS,firstPass=pass&&prev<LES_PASS;
 S.les[l.id]=Math.max(prev,score);if(firstPass){S.xp+=l.xp;S.txp[t]=(S.txp[t]||0)+l.xp}
 save();hud();if(scene){scene.refreshMarkers();scene.routeT=0}
 const after=readiness(t),cert=JOBS.find(j=>j.track===t&&j.cert),certNow=cert&&!isDone(cert)&&isOpen(cert)&&before<READY_MIN&&after>=READY_MIN,nx=nextLesson(t,l);
 const later=()=>{if(firstPass)storyLes(l,before,after)};
 openModal(`<div class="kicker"${pass?'':' style="color:var(--amber)"'}>${pass?'Lesson passed':'Not passed yet'} · ${esc(l.code)}</div><div class="rh"><h2>${esc(l.name)}</h2><span class="grade g${score>=90?'A':pass?'B':'C'}">${score}%</span></div><div class="sub">${esc(lesKind(l))}</div>`+
  (pass?(firstPass?`<div class="pay"><span class="x">+${l.xp} XP</span></div>`:'<p class="dim">Retake: no new XP. Your best score is kept.</p>'):`<p>You got ${r.first} of ${r.total} right on the first try. The pass mark is ${LES_PASS}%. Reread the notes, then retake it from Training on your phone.</p>`)+
  `<div class="rdy"><div class="r1"><b>${esc(b.exam)} readiness</b><span>${before===after?after+'%':before+'% &rarr; '+after+'%'}</span></div><i><u style="width:${after}%"></u><s style="left:${READY_MIN}%"></s></i><small>Cert day needs ${READY_MIN}% and every ${esc(TRACKS[t].name)} contract closed.</small></div>`+
  (certNow?`<p class="okl"><b>Cert day is open.</b> ${esc(cert.name)} waits at the ${esc(cert.site)}.</p>`:'')+
  `<p><b>What you practised:</b> ${esc(l.learn)}</p><div class="row">${nx?`<button class="btn" id="mNx">Next lesson: ${esc(nx.name)}</button>`:''}<button class="btn${nx?' alt':''}" id="mOk">Back to the street</button></div>${keyHint('Enter or E to continue.')}`);
 $('mOk').onclick=()=>{closeModal();later()};if(nx)$('mNx').onclick=()=>{closeModal();later();briefLesson(nx)}}

function failJob(j,why){closeJob();S.rep=Math.max(0,S.rep-5);if(CO.id===j.id)CO.id=null;save();hud();
 openModal(`<div class="kicker" style="color:var(--red)">Contract terminated · ${esc(j.code)}</div><h2>Out of scope</h2><div class="sub">${esc(j.name)} · ${esc(j.client)}</div><p>${esc(why)}</p><p>Reputation -5. Take the contract again from your phone or at the client site.</p><p class="dim">Real engagements end the same way: touching systems outside the signed scope breaks the client's trust and can break the law.</p><div class="row"><button class="btn" id="mOk">Back to the street</button></div>`);$('mOk').onclick=closeModal}

/* ---------- maps ---------- */
const MM=$('mm'),MMX=MM.getContext('2d'),BIG=$('bigmap'),BIGX=BIG.getContext('2d');let DPR=Math.min(2,window.devicePixelRatio||1),BIGP=[];
function blitOv(g,wx,wy,ww,wh,dx,dy,dw,dh){const sx=wx*OVS,sy=wy*OVS,sw=ww*OVS,sh=wh*OVS,kx=dw/sw,ky=dh/sh;const x0=Math.max(0,sx),y0=Math.max(0,sy),x1=Math.min(OV.width,sx+sw),y1=Math.min(OV.height,sy+sh);if(x1<=x0||y1<=y0)return;g.drawImage(OV,x0,y0,x1-x0,y1-y0,dx+(x0-sx)*kx,dy+(y0-sy)*ky,(x1-x0)*kx,(y1-y0)*ky)}
function drawRoute(g,pts,tx,w){if(!pts||pts.length<2)return;g.lineJoin='round';g.lineCap='round';g.beginPath();pts.forEach((p,i)=>{const x=tx(p,0),y=tx(p,1);i?g.lineTo(x,y):g.moveTo(x,y)});
 g.strokeStyle='rgba(0,0,0,.85)';g.lineWidth=w*2.2;g.stroke();g.strokeStyle='rgba(0,229,255,.28)';g.lineWidth=w*3.2;g.stroke();g.strokeStyle='#00e5ff';g.lineWidth=w;g.stroke();g.strokeStyle='rgba(255,255,255,.85)';g.lineWidth=Math.max(1,w*.3);g.stroke()}
function pin(g,x,y,r,col,hot){if(hot){g.beginPath();g.arc(x,y,r*2,0,6.2832);g.fillStyle=col+'33';g.fill()}g.beginPath();g.moveTo(x,y-r*1.25);g.lineTo(x+r,y);g.lineTo(x,y+r*1.25);g.lineTo(x-r,y);g.closePath();g.fillStyle=col;g.fill();g.lineWidth=Math.max(1.5,r*.3);g.strokeStyle='#04070b';g.stroke()}
function arrow(g,x,y,rot,s){g.save();g.translate(x,y);g.rotate(rot);g.beginPath();g.moveTo(0,-s);g.lineTo(s*.75,s*.8);g.lineTo(0,s*.4);g.lineTo(-s*.75,s*.8);g.closePath();g.shadowColor='#00e5ff';g.shadowBlur=s;g.fillStyle='#fff';g.fill();g.shadowBlur=0;g.lineWidth=Math.max(1.5,s*.2);g.strokeStyle='#04070b';g.stroke();g.restore()}
/* a site holds one or more contracts; its marker shows the first open one */
function siteState(m){if(m.soon)return{s:'soon'};const open=m.jobs.find(isOpen);if(open)return{s:'open',j:open};if(m.jobs.every(isDone))return{s:'done',j:m.jobs[m.jobs.length-1]};return{s:'locked',j:m.jobs.find(x=>!isDone(x))}}
const markerCol=m=>{const st=siteState(m);return st.s==='open'?TRACKS[st.j.track].color:st.s==='done'?'#2f9e6e':st.s==='locked'?'#4a5868':'#33414f'};
const isHot=m=>{const st=siteState(m),n=nextJob();return st.s==='open'&&n&&m.jobs.includes(n)};
function openMap(){if(overlay)return;overlay=true;$('mapv').classList.add('on');drawBig()}
function closeMap(){$('mapv').classList.remove('on');overlay=false}
function drawBig(){const aw=Math.min(innerWidth-56,1096),ah=innerHeight-150,k0=Math.min(aw/WW,ah/WH);const cw=Math.max(200,Math.floor(WW*k0)),ch=Math.floor(WH*cw/WW);
 BIG.style.width=cw+'px';BIG.style.height=ch+'px';BIG.width=cw*DPR;BIG.height=ch*DPR;const g=BIGX,k=BIG.width/WW;
 g.drawImage(OV,0,0,BIG.width,BIG.height);
 g.strokeStyle='rgba(0,229,255,.35)';g.lineWidth=1.2*DPR;g.setLineDash([5*DPR,5*DPR]);for(const d of DIST)g.strokeRect(d.x0*T*k,d.y0*T*k,(d.x1-d.x0)*T*k,(Math.min(d.y1,WATER)-d.y0)*T*k);g.setLineDash([]);
 drawRoute(g,route,(p,i)=>p[i]*k,3.4*DPR);
 g.textAlign='center';g.textBaseline='middle';const fs=Math.round(Math.max(12,cw/56)*DPR);
 const label=(d,x,y,f)=>{g.font=`700 ${f}px "Chakra Petch", sans-serif`;g.lineWidth=5*DPR;g.strokeStyle='rgba(4,7,11,.92)';const nm=d.name.toUpperCase();g.strokeText(nm,x,y);g.shadowColor='#00e5ff';g.shadowBlur=10*DPR;g.fillStyle='#e9f8ff';g.fillText(nm,x,y);g.shadowBlur=0;
  if(!d.tracks.length)return;g.font=`600 ${Math.round(f*.55)}px "JetBrains Mono", monospace`;const tl=d.tracks.map(t=>TRACKS[t].short).join(' + ');g.strokeText(tl,x,y+f*.9);g.fillStyle=TRACKS[d.tracks[0]].color;g.fillText(tl,x,y+f*.9)};
 for(const d of DIST)label(d,(d.x0+d.x1)/2*T*k,(d.y0+Math.min(d.y1,WATER))/2*T*k,fs);
 label(ISLE,(ISLE.x0+ISLE.x1)/2*T*k,(ISLE.y0+ISLE.y1)/2*T*k,Math.round(fs*.8));g.globalAlpha=.7;label(BAY,60*T*k,146*T*k,Math.round(fs*.7));g.globalAlpha=1;
 BIGP=[];if(scene)for(const m of scene.mk){const hot=isHot(m),st=siteState(m);pin(g,m.x*k,m.y*k,(hot?7.5:st.s==='open'?5.5:4.5)*DPR,markerCol(m),hot);BIGP.push({x:m.x*k/DPR,y:m.y*k/DPR,m})}
 if(scene){const me=scene.me();arrow(g,me.x*k,me.y*k,me.rotation,9*DPR)}}
BIG.addEventListener('pointerdown',e=>{const r=BIG.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;let best=null,bd=22;
 for(const p of BIGP){const d=Math.hypot(p.x-x,p.y-y);if(d<bd){bd=d;best=p}}if(!best)return;const st=siteState(best.m);
 if(st.s==='open'){S.active=st.j.id;save();hud();if(scene){scene.refreshMarkers();scene.routeT=0;scene.updRoute()}drawBig();toast(`<b>GPS set</b><span>${esc(st.j.name)} · ${esc(distAt(best.m.x,best.m.y).name)}</span>`)}
 else if(st.s==='locked')toast(`<b>${esc(st.j.name)}</b><span>${esc(lockReason(st.j))}</span>`);
 else if(st.s==='done')toast(`<b>${esc(st.j.name)}</b><span>Closed. Replay it at the site for practice.</span>`);
 else toast(`<b>${esc(best.m.soon.name)}</b><span>${esc(TRACKS[best.m.soon.track].name)} contracts arrive in ${esc(best.m.soon.later||'a later build')}.</span>`)});
$('mapX').onclick=closeMap;$('mapv').addEventListener('pointerdown',e=>{if(e.target.id==='mapv')closeMap()});
$('mmf').addEventListener('pointerdown',e=>{e.preventDefault();openMap()});
$('phoneBtn').onclick=()=>{if(isOn('phone'))closePhone();else openPhone()};
$('startBtn').onclick=()=>{$('intro').classList.remove('on');overlay=false;showUI(true);hud();if(scene){scene.layout();scene.lastDist=null}story(null)};
