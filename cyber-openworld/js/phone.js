'use strict';
/* The in-game phone is the main menu: Contracts, Messages, Garage, Skills, Map and Settings.
   Opening it pauses the street. Messages from Dee (the mentor) carry the story between contracts. */
const PH=$('phone'),PHS=$('phScreen');let phApp='home',phTrack=null,phOpenJob=null,phResetArm=0;const phHist=[];
const ICON={
 jobs:'<svg viewBox="0 0 24 24"><rect x="5" y="4" width="14" height="17" rx="1.5"/><path d="M9 4V2.8h6V4M8.5 10h7M8.5 14h7M8.5 18h4"/></svg>',
 msgs:'<svg viewBox="0 0 24 24"><path d="M4 5h16v11H9l-5 4z"/><path d="M8 9.5h8M8 12.5h5"/></svg>',
 garage:'<svg viewBox="0 0 24 24"><path d="M5 16V11l2.2-4.5h9.6L19 11v5"/><path d="M3.5 16h17v3h-17z"/><circle cx="7.5" cy="16" r="1.3"/><circle cx="16.5" cy="16" r="1.3"/></svg>',
 learn:'<svg viewBox="0 0 24 24"><path d="M2.5 9L12 4.5 21.5 9 12 13.5z"/><path d="M6.5 11v5c1.6 1.6 3.4 2.3 5.5 2.3s3.9-.7 5.5-2.3v-5M21.5 9v6"/></svg>',
 map:'<svg viewBox="0 0 24 24"><path d="M3 6l6-2 6 2 6-2v14l-6 2-6-2-6 2z"/><path d="M9 4v14M15 6v14"/></svg>',
 settings:'<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3.2"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/></svg>'};
/* where the patrol boat is moored, for the Garage */
const boatWhere=()=>{if(!scene)return 'At the Harbor Marina jetty';if(scene.boating)return 'You are on board';const b=scene.bt,at=p=>Math.hypot(b.x-p.x,b.y-p.y)<4*T;return at(BERTH.isle)?'At the Kestrel Island jetty':at(BERTH.main)?'At the Harbor Marina jetty':'Moored in the bay'};
const APPS=[['jobs','Contracts'],['learn','Training'],['msgs','Messages'],['garage','Garage'],['map','Map'],['settings','Settings']];
const initials=n=>n.split(/\s+/).map(x=>x[0]).join('').slice(0,2).toUpperCase();
const ago=t=>{const s=(Date.now()-t)/1000;return s<60?'now':s<3600?Math.floor(s/60)+' min ago':s<86400?Math.floor(s/3600)+' h ago':Math.floor(s/86400)+' d ago'};
const phBadge=()=>{const b=$('phBadge');b.hidden=!S.unread;b.textContent=S.unread};
const phClock=()=>{$('phTime').textContent=new Date().toTimeString().slice(0,5)};
function openPhone(app){if(isOn('phone'))return phGo(app||'home');if(overlay)return;overlay=true;PH.classList.add('on');phHist.length=0;phApp=app||'home';phOpenJob=null;phDraw();phClock()}
function closePhone(){PH.classList.remove('on');overlay=false;phResetArm=0}
function phBack(){if(phHist.length){phApp=phHist.pop();phDraw()}else if(phApp!=='home'){phApp='home';phDraw()}else closePhone()}
function phGo(app){if(app!==phApp)phHist.push(phApp);phApp=app;phOpenJob=null;phDraw()}
function phDraw(keep){const st=PHS.scrollTop;PHS.innerHTML=(PHA[phApp]||PHA.home)();PHS.scrollTop=keep?st:0;if(phApp==='msgs'&&S.unread){S.unread=0;save();phBadge()}}
const phRow=j=>{const st=isDone(j)?'done':isOpen(j)?'open':'locked',act=nextJob()===j,ex=phOpenJob===j.id,tr=TRACKS[j.track];
 return `<div class="jr ${st}${act?' act':''}${ex?' ex':''}" style="--tc:${tr.color}"><button type="button" class="jrh" data-a="row" data-v="${j.id}"><i></i><span class="tx"><b>${esc(j.name)}</b><small>${esc(jobKind(j))}</small></span><em>${st==='done'?'GRADE '+(S.best[j.id]||'-'):st==='open'?'$'+j.cash:'LOCKED'}</em></button>`+
  (ex?`<div class="jd"><p>${esc(j.site)} · ${esc(distAt(j.tx*T,j.ty*T).name)}<br>Client: ${esc(j.client)}</p><p>${esc(j.objective)}</p>${st==='locked'?`<p class="lk">${esc(lockReason(j))}</p>`:j.callout&&st==='open'?`<p class="lk">Timed callout: reach the site before the clock runs out for a +$${coBonus(j)} response bonus.</p><div class="r"><button type="button" class="btn sm warn" data-a="callout" data-v="${j.id}">Respond now</button></div>`:`<div class="r"><button type="button" class="btn sm" data-a="gps" data-v="${j.id}">${st==='done'?'Route here to replay':'Route here'}</button></div>`}</div>`:'')+'</div>'};
const lesRow=l=>{const sc=lesScore(l),dn=lesDone(l),ex=phOpenJob===l.id;
 return `<div class="ur les ${dn?'done':sc?'tried':'open'}${ex?' ex':''}"><button type="button" class="urh" data-a="lrow" data-v="${l.id}"><i></i><span class="tx"><b>${esc(l.name)}</b><small>Lesson · objective ${esc(l.obj)}</small></span><em>${dn?sc+'%':sc?sc+'% RETAKE':'+'+l.xp+' XP'}</em></button>`+
  (ex?`<div class="jd"><p>${esc(l.objective)}</p><div class="r"><button type="button" class="btn sm" data-a="les" data-v="${l.id}">${sc?'Retake lesson':'Start lesson'}</button></div></div>`:'')+'</div>'};
const ctRow=j=>{const st=isDone(j)?'done':isOpen(j)?'open':'locked';
 return `<div class="ur ct ${st}"><button type="button" class="urh"${st==='locked'?'':` data-a="gps" data-v="${j.id}"`}><i></i><span class="tx"><b>${esc(j.name)}</b><small>Contract · ${esc(j.site)}</small></span><em>${st==='done'?'DONE':st==='open'?'ROUTE':'LOCKED'}</em></button></div>`};
const PHA={
 home:()=>{const n=nextJob(),me=scene&&scene.me(),d=n&&me?Math.round(Math.hypot(me.x-n.tx*T,me.y-n.ty*T)/T*3):0;
  return `<div class="phh"><small>HALVERN BAY SECURITY</small><b>Operator · LVL ${level()}</b><span>$${S.cash.toLocaleString()} · REP ${S.rep} · tier ${repTier()} · ${clientJobs()} jobs closed</span></div>`+
   (n?`<div class="phact" style="--tc:${TRACKS[n.track].color}"><small>${S.active===n.id?'ACTIVE CONTRACT':'SUGGESTED NEXT'}</small><b>${esc(n.name)}</b><span>${esc(n.site)} · ${esc(distAt(n.tx*T,n.ty*T).name)}${d?' · '+d+' m':''}</span><div class="r">${n.callout&&isOpen(n)?(coRunning()&&CO.id===n.id?`<button type="button" class="btn sm" data-a="gps" data-v="${n.id}">Route here</button>`:`<button type="button" class="btn sm warn" data-a="callout" data-v="${n.id}">Respond now</button>`):`<button type="button" class="btn sm" data-a="gps" data-v="${n.id}">Route here</button>`}<button type="button" class="btn alt sm" data-a="go" data-v="jobs">All contracts</button></div></div>`
     :`<div class="phact"><small>ALL CLEAR</small><b>Every open contract is closed</b><span>New tracks arrive in the next builds.</span></div>`)+
   `<div class="apps">${APPS.map(([id,nm])=>`<button type="button" class="app" data-a="go" data-v="${id}"><i class="ic">${ICON[id]}</i><span>${nm}</span>${id==='msgs'&&S.unread?`<em>${S.unread}</em>`:''}</button>`).join('')}</div>`},
 jobs:()=>{const t=phTrack||((nextJob()||{}).track)||'foundations';phTrack=t;
  const tabs=TRACK_ORDER.map(id=>{const tr=TRACKS[id],js=JOBS.filter(j=>j.track===id&&!j.intro),dn=js.filter(isDone).length;return `<button type="button" data-a="trk" data-v="${id}" class="${id===t?'on':''}" style="--tc:${tr.color}"><b>${tr.short}</b><small>${js.length?dn+'/'+js.length:'soon'}</small></button>`}).join('');
  const js=JOBS.filter(j=>j.track===t),P=PLAN[t];let list;
  if(js.length)list=js.map(phRow).join('');
  else list=`<p class="phnote">${esc(TRACKS[t].name)} contracts arrive in ${esc(P.later)}. Here is what is coming to ${esc(DIST.find(d=>d.id===TRACKS[t].dist).name)}:</p>`+Object.entries(TRACKS[t].types).map(([k,name])=>`<h6>${esc(name)}</h6>`+P[k].map((x,i)=>`<div class="jr soon"><div class="jrh"><i></i><span class="tx"><b>${i+1}. ${esc(x)}</b></span></div></div>`).join('')).join('')+`<h6>Certification day</h6><div class="jr soon"><div class="jrh"><i></i><span class="tx"><b>${esc(TRACKS[t].cert)}</b></span></div></div>`;
  return `<div class="phtitle">Contracts</div><div class="trk">${tabs}</div><div class="jl">${list}</div>`},
 msgs:()=>`<div class="phtitle">Messages</div>`+(S.msgs.length?S.msgs.slice().reverse().map(m=>`<div class="msg"><i>${esc(initials(m.from))}</i><div><b>${esc(m.from)}</b><time>${ago(m.t)}</time><p>${esc(m.text)}</p></div></div>`).join(''):'<p class="phnote">No messages yet.</p>'),
 garage:()=>`<div class="phtitle">Garage</div><p class="phnote">Cash $${S.cash.toLocaleString()}. A vehicle you buy or pick is parked on the street next to you. The boat stays on the water.</p>`+VEH_ORDER.map(id=>{const v=VEH[id],own=S.veh.includes(id),cur=S.cur===id,need=own?'':v.need?v.need():'',sp=Math.round(v.max/VEH.moto.max*100);let act;
  if(own&&v.water)act=`<span class="tagc">MOORED</span><span class="lk">${esc(boatWhere())}</span>`;
  else if(cur)act=`<span class="tagc">IN USE</span><button type="button" class="btn alt sm" data-a="bring" data-v="${id}">Bring it here</button>`;
  else if(own)act=`<button type="button" class="btn sm" data-a="use" data-v="${id}">Use</button>`;
  else if(need)act=`<span class="lk">${esc(need)}</span>`;
  else act=`<button type="button" class="btn sm" data-a="buy" data-v="${id}"${S.cash<v.price?' disabled':''}>Buy $${v.price.toLocaleString()}</button>${S.cash<v.price?`<span class="lk">Need $${(v.price-S.cash).toLocaleString()} more</span>`:''}`;
  return `<div class="veh${cur?' cur':''}${need?' locked':''}"><div class="vt"><b>${esc(v.name)}</b><span>${esc(v.desc)}</span></div><div class="sp"><span>Top speed</span><i><u style="width:${sp}%"></u></i></div><div class="r">${act}</div></div>`}).join(''),
 learn:()=>{const passed=LESSONS.filter(lesDone).length;
  return `<div class="phtitle">Training</div><div class="phh sm"><b>LVL ${level()} · ${S.xp} XP</b><span>${passed} of ${LESSONS.length} lessons passed · REP ${S.rep} (tier ${repTier()})</span></div><p class="phnote">Each course follows one exam. Its bar is your readiness: every exam domain counts by its weight. Cert day needs ${READY_MIN}% and every contract closed.</p>`+
  TRACK_ORDER.map(id=>{const tr=TRACKS[id],b=BP[id],r=readiness(id),ls=LESSONS.filter(l=>l.track===id),ld=ls.filter(lesDone).length,cs=S.flags['cert_'+id];
   return `<button type="button" class="crs${r===null?' soon':''}" data-a="crs" data-v="${id}" style="--tc:${tr.color}"><div class="r1"><b>${esc(tr.name)}</b><span>${r===null?'SOON':r+'%'}</span></div><small>${esc(b.exam)}${ls.length?` · ${ld}/${ls.length} lessons`:` · arrives in ${esc(PLAN[id]?PLAN[id].later:'a later build')}`}${cs?` · cert day ${cs}%`:''}</small><i><u style="width:${r||0}%"></u><s style="left:${READY_MIN}%"></s></i></button>`}).join('')+
  `<div class="crs soon"><div class="r1"><b>Security leadership</b><span>v1.1</span></div><small>CISSP, April 2027 outline · the top of the ladder</small></div>`},
 course:()=>{const t=phTrack||'foundations',tr=TRACKS[t],b=BP[t],r=readiness(t),cert=JOBS.find(j=>j.track===t&&j.cert);
  let h=`<div class="phtitle">${esc(tr.name)}</div><div class="phh sm"><b>${esc(b.exam)} · ${r===null?'soon':r+'% ready'}</b><span>Ladder: ${esc(b.ladder)}</span></div>`;
  if(r===null)return h+`<p class="phnote">${esc(tr.name)} arrives in ${esc(PLAN[t]?PLAN[t].later:'a later build')}. Its 30 units (10 contracts, 20 lessons) will follow these exam domains:</p>`+b.doms.map(([n,w],i)=>`<div class="dm soon" style="--tc:${tr.color}"><div class="r1"><b>${i+1}. ${esc(n)}</b><span>${w}%</span></div></div>`).join('');
  if(cert)h+=`<p class="phnote">${isDone(cert)?`Cert day passed with ${S.flags['cert_'+t]||'-'}%. <button type="button" class="btn sm" data-cert="${t}">View certificate</button>`:isOpen(cert)?`Cert day is open at the ${esc(cert.site)}.`:esc(lockReason(cert))+'.'}</p>`;
  for(const d of domStats(t))h+=`<div class="dm" style="--tc:${tr.color}"><div class="r1"><b>${d.i}. ${esc(d.name)}</b><span>${d.w}% · ${d.dn}/${d.n}</span></div><i><u style="width:${d.n?Math.round(d.dn/d.n*100):0}%"></u></i>`+d.us.map(u=>u.les?lesRow(u):ctRow(u)).join('')+'</div>';
  return h},
 settings:()=>`<div class="phtitle">Settings</div>
  <label class="set"><span>Larger text</span><input type="checkbox" data-s="big"${S.set.big?' checked':''}><i></i></label>
  <label class="set"><span>Calm screen (no scanlines)</span><input type="checkbox" data-s="calm"${S.set.calm?' checked':''}><i></i></label>
  <div class="ctl"><b>Controls</b><p>Move: WASD or arrows, or the touch pad. Act: E, Space or ACT. Phone: P. Map: M. On a vehicle, up is throttle and left or right steers.</p></div>
  <button type="button" class="btn ${phResetArm?'warn':'alt'} sm" data-a="reset">${phResetArm?'Tap again to erase all progress':'Reset progress'}</button>
  <p class="phnote">cyber:openworld v${VERSION}. Halvern Bay is fictional. Every contract is authorized, scoped and simulated.</p>`};
const applySettings=()=>{document.body.classList.toggle('big',!!S.set.big);document.body.classList.toggle('calm',!!S.set.calm)};applySettings();
PH.addEventListener('change',e=>{const k=e.target.dataset.s;if(!k)return;S.set[k]=e.target.checked?1:0;save();applySettings()});
PH.addEventListener('pointerdown',e=>{if(e.target===PH)closePhone()});
PH.addEventListener('click',e=>{const b=e.target.closest('[data-a]');if(!b||b.disabled)return;const a=b.dataset.a,v=b.dataset.v;
 if(a==='close')return closePhone();if(a==='back')return phBack();if(a==='home'){phHist.length=0;phApp='home';return phDraw()}
 if(a==='go'){if(v==='map'){closePhone();openMap();return}return phGo(v)}
 if(a==='trk'){phTrack=v;phOpenJob=null;return phDraw()}
 if(a==='row'||a==='lrow'){phOpenJob=phOpenJob===v?null:v;return phDraw(true)}
 if(a==='crs'){phTrack=v;return phGo('course')}
 if(a==='les'){const l=lesById(v);if(!l)return;closePhone();briefLesson(l);return}
 if(a==='callout'){const j=jobById(v);if(!j||!isOpen(j))return;closePhone();startCallout(j);return}
 if(a==='gps'){const j=jobById(v);S.active=v;save();hud();if(scene){scene.refreshMarkers();scene.routeT=0}closePhone();toast(`<b>GPS set</b><span>${esc(j.name)} · ${esc(distAt(j.tx*T,j.ty*T).name)}</span>`);return}
 if(a==='buy'&&VEH[v]&&VEH[v].water){const x=VEH[v];if(S.cash<x.price||S.veh.includes(v))return;S.cash-=x.price;S.veh.push(v);save();hud();if(scene){scene.showBoat(true);scene.routeT=0}closePhone();toast(`<b>${esc(x.name)} bought</b><span>Moored at the Harbor Marina jetty, south of the Port Authority. Walk onto the jetty and ${document.body.classList.contains('touch')?'tap the prompt':'press E'} by the boat to pilot it.</span>`);return}
 if(a==='buy'){const x=VEH[v];if(S.cash<x.price||S.veh.includes(v))return;S.cash-=x.price;S.veh.push(v);S.cur=v;save();hud();if(scene)scene.useVehicle(v);closePhone();toast(`<b>${esc(x.name)} bought</b><span>Parked next to you. ${document.body.classList.contains('touch')?'Tap the prompt':'Press E'} by it to ${x.verb.toLowerCase()} it.</span>`);return}
 if((a==='use'||a==='bring')&&scene&&scene.boating){closePhone();toast('<b>You are on the boat</b><span>Step onto a jetty first, then call a vehicle.</span>');return}
 if(a==='use'||a==='bring'){S.cur=v;save();if(scene)scene.useVehicle(v);closePhone();toast(`<b>${esc(VEH[v].name)}</b><span>Parked next to you.</span>`);return}
 if(a==='reset'){if(!phResetArm){phResetArm=1;return phDraw(true)}phResetArm=0;const keep=S.set;S=fresh();S.set=keep;save();hud();if(scene){scene.useVehicle('scooter');scene.refreshMarkers();scene.routeT=0}phApp='home';phDraw();story(null)}});

/* ---------- messages and story ---------- */
function msg(from,text,key){if(key){if(S.flags[key])return false;S.flags[key]=1}S.msgs.push({from,text,t:Date.now()});if(S.msgs.length>40)S.msgs.shift();S.unread++;save();phBadge();
 toast(`<b>${esc(from)}</b><span>${esc(text)}</span>`,()=>{if(!overlay)openPhone('msgs')});return true}
const PEN_INTRO='Tamsin Rook, pentest lead at the Port Authority in the Harbor. Dee lent you to me. Every job here is authorized and scoped: rules of engagement first, then recon, findings, the report and the cleanup. Ten contracts are under Pentest in your Contracts, and two of them are on Kestrel Island, across the bay.';
const SOC_INTRO='Rhea Castellanos here, SOC lead at Beacon Tower in Downtown. Dee says you are good. I have night-shift alert triage for you at the tower, and timed incident callouts when a client gets hit. Find them under SOC in your Contracts.';
function storyLes(l,before,after){const D='Dee Okafor',t=l.track,b=BP[t],who=t==='soc'?'Rhea Castellanos':t==='pentest'?'Tamsin Rook':D,cert=JOBS.find(j=>j.track===t&&j.cert);
 if(LESSONS.filter(lesDone).length===1)msg(D,`First lesson passed. Lessons pay XP and raise your ${b.exam} readiness. The bar weights each domain like the real exam, so the heavy domains count most.`,'m_les1');
 if(before<READY_MIN&&after>=READY_MIN&&cert&&!isDone(cert))msg(who,isOpen(cert)?`${b.exam} readiness is ${after}%. ${TRACKS[t].name} certification day is open at the ${cert.site}.`:`${b.exam} readiness passed ${READY_MIN}%. Close the rest of the ${TRACKS[t].name} contracts and cert day opens.`,'m_rdy_'+t)}
function story(j){const D='Dee Okafor',R='Rhea Castellanos',P='Tamsin Rook',c=clientJobs(),intro=jobById('intro'),soc=trackDone('soc'),pen=trackDone('pentest');
 if(!j){if(intro&&!isDone(intro))msg(D,'Welcome to Halvern Bay Security. I am Dee, I run the place. First up is orientation at our office: follow the route to the marker by the door.','m_start');
  else if(S.flags.migrated&&!S.flags.m_v05)msg(D,'We rebuilt the contract board. Foundations now has ten client jobs across Old Town and a certification day. Your cash and XP carried over.','m_v05');
  else if(c>=7&&!soc)msg(R,SOC_INTRO,'m_soc_intro');
  if(!c)S.flags.m_v08=1;
  else if(c>=12&&!pen){if(msg(P,PEN_INTRO,'m_pen_intro'))S.flags.m_v08=1}
  else if(!S.flags.m_v08&&!S.flags.m_pen_intro)msg(D,'New: the Harbor is open. Tamsin Rook runs pentest contracts from the Port Authority: ten of them, plus 20 Pentest lessons in Training and a cert day at the Cyber Range. Two jobs are on Kestrel Island, so you will need a boat.','m_v08');
  if(c>0&&!S.flags.m_tip_train)msg(D,'New at the office: Training, on your phone. Foundations and SOC now have 20 lessons each on top of their contracts, weighted like the real exams. Each lesson raises your readiness bar, and cert day needs 70%.','m_v07');return}
 if(j.id==='intro')msg(D,'Good work. Your first client: Mara at Gull & Crumb Bakery got a strange email this morning. The bakery is just east of the office.','m_intro');
 if(c===2)msg(D,'Tip: your phone (P, or the phone button) lists every contract. Pick one and the GPS routes you there.','m_tip_phone');
 if(c===3&&!S.flags.m_v07)msg(D,'Between contracts, open Training on your phone. Each Foundations lesson takes 10 to 15 minutes and raises your Security+ readiness. Cert day needs 70%.','m_tip_train');
 if(c>=5)msg(D,'Five client jobs closed. I put a used hatchback up for sale in the Garage app. It is about 1.5x faster than the scooter.','m_hatch');
 if(c>=7&&!soc)msg(R,SOC_INTRO,'m_soc_intro');
 if(j.track==='soc'&&j.type==='tri'&&j.v===1)msg(R,'Good first shift. Every alert gets one of three verdicts, and the context decides which: an approved change makes it benign, a misfiring rule makes it false. Callouts are on your phone: Respond now starts the clock.','m_soc_tri1');
 if(j.track==='soc'&&j.type==='ir'&&j.v===1)msg(R,'Contain first, investigate second. That order is the whole job on a callout: every minute you wait, it spreads further.','m_soc_ir1');
 if(c>=12&&!pen)msg(P,PEN_INTRO,'m_pen_intro');
 if(j.track==='pentest'&&pen===1)msg(P,'First pentest contract closed. Scope is the whole job: a name under the client\'s domain can still be someone else\'s server, and fragile systems stay out. On strict jobs, three scope strikes and the client ends the contract.','m_pen_scope');
 if(pen>=3)msg(P,'Three pentest contracts closed. A harbor patrol boat is for sale in the Garage. The Kestrel Island jobs are across the bay, and the boat moors at the Harbor Marina jetty.','m_boat');
 if(soc>=3)msg(D,'Three SOC contracts closed. There is a motorbike in the Garage now, the fastest way through Downtown traffic to a callout.','m_moto');
 const fnd=JOBS.filter(x=>x.track==='foundations'&&!x.cert&&!x.intro);
 if(fnd.length&&fnd.every(isDone)){const r=readiness('foundations');if(r>=READY_MIN)msg(D,`All ten Foundations contracts are closed and your Security+ readiness is ${r}%. Certification day is open at the Testing Center: a Security+ style practice exam, pass mark 75%.`,'m_fnd_cert');
  else msg(D,`All ten Foundations contracts are closed. Certification day opens when your Security+ readiness reaches ${READY_MIN}% (now ${r}%). Take lessons in Training on your phone.`,'m_fnd_ready')}
 if(j.cert&&j.track==='foundations')msg(D,'You passed the Foundations practice day. Beacon SOC in Downtown takes contractors: alert triage at Beacon Tower and timed incident callouts. Tamsin Rook also runs pentest contracts from the Port Authority in the Harbor.','m_fnd_done');
 const socAll=JOBS.filter(x=>x.track==='soc'&&!x.cert);
 if(socAll.length&&socAll.every(isDone)){const r=readiness('soc');if(r>=READY_MIN)msg(R,`All ten SOC contracts closed and your CySA+ readiness is ${r}%. Certification day is open at the Cyber Range: a CySA+ and SC-200 style practice shift, pass mark 75%.`,'m_soc_cert');
  else msg(R,`All ten SOC contracts closed. The practice shift opens when your CySA+ readiness reaches ${READY_MIN}% (now ${r}%). The SOC lessons in Training get you there.`,'m_soc_ready')}
 if(j.cert&&j.track==='soc')msg(D,'You passed the SOC practice shift. Rhea wants you back for nights whenever you like. Tamsin Rook runs pentest contracts from the Port Authority in the Harbor if you want a change.','m_soc_done');
 const penAll=JOBS.filter(x=>x.track==='pentest'&&!x.cert);
 if(penAll.length&&penAll.every(isDone)){const r=readiness('pentest');if(r>=READY_MIN)msg(P,`All ten pentest contracts closed and your PenTest+ readiness is ${r}%. Certification day is open at the Cyber Range: a PenTest+ style practice engagement, pass mark 75%.`,'m_pen_cert');
  else msg(P,`All ten pentest contracts closed. The practice engagement opens when your PenTest+ readiness reaches ${READY_MIN}% (now ${r}%). The Pentest lessons in Training get you there.`,'m_pen_ready')}
 if(j.cert&&j.track==='pentest')msg(D,'You passed the Pentest practice engagement. Tamsin says you can lead the next harbor job. Sysadmin work in the Suburbs opens in the next build.','m_pen_done')}
