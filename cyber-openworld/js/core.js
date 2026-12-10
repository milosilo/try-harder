'use strict';
/* cyber:openworld — core constants, map layout, tracks, vehicles, contracts registry and save state.
   Classic scripts share one global scope:
   core -> world -> shell -> tools -> console -> jobs-fnd/soc -> learn -> pen -> jobs-pen -> les-* -> jobs-soon -> ui -> phone -> scene. */
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const VERSION='0.8';

/* ---------- map layout (tiles) ---------- */
const T=32,COLS=192,ROWS=172,WW=COLS*T,WH=ROWS*T,WATER=120,CH=512;
const HR=[3,21,39,57,75,93,111],VR=[3,25,47,69,91,113,135,157,179];
const HSEG=HR.map(r=>({o:'h',r,a:0,b:COLS-1,xs:[]}));
const VSEG=VR.map(c=>({o:'v',c,a:c===157?21:0,b:112,xs:[]}));
const XS=[];for(const h of HSEG)for(const v of VSEG)if(v.a<=h.r&&v.b>=h.r+1&&h.a<=v.c&&h.b>=v.c+1){const x={h,v,r:h.r,c:v.c};XS.push(x);h.xs.push(x);v.xs.push(x)}
const BX=[[6,23],[28,45],[50,67],[72,89],[94,111],[116,133],[138,155],[160,177],[182,191]];
const BY=[[6,19],[24,37],[42,55],[60,73],[78,91],[96,109]];

/* ---------- tracks and districts ---------- */
const TRACKS={
 foundations:{id:'foundations',name:'Foundations',short:'FND',color:'#00e5ff',dist:'oldtown',types:{hd:'Help desk callout',net:'Network setup'},cert:'Security+ style practice day'},
 soc:{id:'soc',name:'SOC analyst',short:'SOC',color:'#ffb020',dist:'downtown',types:{tri:'Night shift alert triage',ir:'Incident response callout'},cert:'CySA+ / SC-200 style shift'},
 pentest:{id:'pentest',name:'Pentest',short:'PEN',color:'#ff2e88',dist:'harbor',types:{ext:'Scoped external pentest',int:'Internal and physical assessment'},cert:'PenTest+ / OSCP+ style engagement'},
 sysadmin:{id:'sysadmin',name:'Sysadmin to security',short:'SYS',color:'#3dff9a',dist:'suburbs',types:{hard:'Server hardening',patch:'Patch night and outage fix'},cert:'Linux+ style migration night'},
 cloud:{id:'cloud',name:'Cloud security',short:'CLD',color:'#4da3ff',dist:'tech',types:{mis:'Cloud misconfiguration audit',inc:'Cloud incident'},cert:'SCS-C03 / SC-500 style audit'},
 ai:{id:'ai',name:'AI security',short:'AI',color:'#b07bff',dist:'tech',types:{red:'AI red team',rev:'AI deployment review'},cert:'SecAI+ style review'}};
const TRACK_ORDER=['foundations','soc','pentest','sysadmin','cloud','ai'];
/* exam blueprints: each course's 30 units (10 contracts + 20 lessons) are spread across these domains by weight (%) */
const BP={
 foundations:{exam:'Security+ SY0-801',ladder:'CC, Network+, Security+',doms:[['General Security Concepts',16],['Threats, Vulnerabilities, and Attacks',24],['Security Architecture',19],['Security Operations',27],['Security Program Management and Oversight',14]]},
 soc:{exam:'CySA+ CS0-004',ladder:'Security+, CySA+, SC-200',doms:[['Security Operations',34],['Vulnerability Management',26],['Incident Response and Management',24],['Reporting and Communication',16]]},
 pentest:{exam:'PenTest+ PT0-003',ladder:'Security+, eJPT, PenTest+, OSCP+',doms:[['Engagement Management',13],['Reconnaissance and Enumeration',21],['Vulnerability Discovery and Analysis',17],['Attacks and Exploits',35],['Post-exploitation and Lateral Movement',14]]},
 sysadmin:{exam:'Linux+ XK0-006',ladder:'Linux+, Security+, AZ-900, SC-900',doms:[['System Management',23],['Services and User Management',20],['Security',18],['Automation, Orchestration, and Scripting',17],['Troubleshooting',22]]},
 cloud:{exam:'AWS Security Specialty SCS-C03',ladder:'AZ-900, CLF-C02, Cloud Digital Leader, SC-900, SC-500, SCS-C03, PCSE',doms:[['Detection',16],['Incident Response',14],['Infrastructure Security',18],['Identity and Access Management',20],['Data Protection',18],['Security Foundations and Governance',14]]},
 ai:{exam:'SecAI+ CY0-001',ladder:'AI-901, AIF-C01, Generative AI Leader, SecAI+',doms:[['Basic AI concepts related to cybersecurity',17],['Securing AI systems',40],['AI-assisted security',24],['AI governance, risk, and compliance',19]]}};
const READY_MIN=70,LES_PASS=75;
const DIST=[
 {id:'suburbs',name:'Suburbs',tracks:['sysadmin'],x0:0,y0:0,x1:70,y1:58},
 {id:'oldtown',name:'Old Town',tracks:['foundations'],x0:0,y0:58,x1:70,y1:136},
 {id:'downtown',name:'Downtown',tracks:['soc'],x0:70,y0:0,x1:114,y1:136},
 {id:'tech',name:'Tech Park',tracks:['cloud','ai'],x0:114,y0:0,x1:192,y1:58},
 {id:'harbor',name:'Harbor',tracks:['pentest'],x0:114,y0:58,x1:192,y1:136}];
/* Halvern Bay: open water south of the piers, and Kestrel Island, reached by boat (its box starts at the island jetty, y 141) */
const ISLE={id:'kestrel',name:'Kestrel Island',tracks:['pentest'],x0:118,y0:140,x1:180,y1:171},BAY={id:'bay',name:'Halvern Bay',tracks:[]};
const onIsle=(px,py)=>{const tx=px/T,ty=py/T;return tx>=ISLE.x0&&tx<ISLE.x1&&ty>=ISLE.y0&&ty<ISLE.y1};
const distAt=(px,py)=>{const tx=px/T,ty=py/T;if(onIsle(px,py))return ISLE;if(ty>=132)return BAY;return DIST.find(d=>tx>=d.x0&&tx<d.x1&&ty>=d.y0&&ty<d.y1)||DIST[1]};
const distTrackLabel=d=>d.tracks.length?d.tracks.map(t=>TRACKS[t].name).join(' + '):'Open water';

/* ---------- random ---------- */
let seed=20261209;const rnd=()=>(seed=(seed*16807)%2147483647)/2147483647;
const ri=(a,b)=>a+Math.floor(rnd()*(b-a+1)),pick=a=>a[Math.floor(rnd()*a.length)];
const MR=Math.random;
const hex2n=h=>parseInt(h.slice(1),16);

/* ---------- vehicles ---------- */
const VEH={
 scooter:{id:'scooter',name:'E-scooter',price:0,max:360,acc:380,steer:2.8,r:13,tex:'sc',w:26,h:46,verb:'Ride',short:'scooter',desc:'Slow but nimble. Squeezes through traffic.'},
 hatch:{id:'hatch',name:'Used hatchback',price:600,max:540,acc:430,steer:2.5,r:17,tex:'hatch',w:34,h:60,verb:'Drive',short:'hatchback',desc:'About 1.5x faster than the scooter.',need:()=>S.done.filter(id=>id!=='intro').length>=5?'':'Finish 5 client contracts'},
 moto:{id:'moto',name:'Motorbike',price:1800,max:680,acc:520,steer:2.9,r:14,tex:'moto',w:28,h:52,verb:'Ride',short:'motorbike',desc:'Fastest through traffic. Built for timed incident callouts.',need:()=>trackDone('soc')>=3?'':'Close 3 SOC contracts'},
 van:{id:'van',name:'Ops Van',price:3500,max:460,acc:330,steer:2.1,r:19,tex:'van',w:38,h:70,verb:'Drive',short:'van',desc:'Mobile lab. Work remote jobs from the van.',later:'v1.1',need:()=>'Reputation tier 2 (arrives in a later build)'},
 boat:{id:'boat',name:'Harbor patrol boat',price:2400,max:400,acc:250,steer:1.7,r:20,tex:'boatp',w:40,h:80,verb:'Pilot',short:'boat',water:1,desc:'Crosses the bay to Kestrel Island. Moors at the Harbor Marina jetty.',need:()=>trackDone('pentest')>=3?'':'Close 3 Pentest contracts'}};
const VEH_ORDER=['scooter','hatch','moto','van','boat'];

/* ---------- contracts registry and unlocks ---------- */
const JOBS=[],SOON=[];
const jobById=id=>JOBS.find(j=>j.id===id);
const isDone=j=>S.done.includes(j.id);
const clientJobs=()=>S.done.filter(id=>id!=='intro').length;
const trackDone=t=>JOBS.filter(j=>j.track===t&&!j.intro&&!j.cert&&isDone(j)).length;
function addJobs(list){for(const j of list){const ti=TRACK_ORDER.indexOf(j.track),types=Object.keys(TRACKS[j.track].types);
 j.ord=j.intro?-1:ti*1000+(j.cert?900:j.v*10+Math.max(0,types.indexOf(j.type)));j.tools=j.tools||['term'];JOBS.push(j)}
 JOBS.sort((a,b)=>a.ord-b.ord)}
function lockReason(j){
 if(j.cert){const left=JOBS.filter(x=>x.track===j.track&&!x.cert&&!x.intro&&!isDone(x)).length;if(left)return `Finish the other ${left} ${TRACKS[j.track].name} contract${left>1?'s':''} first`;
  const r=readiness(j.track);return r!==null&&r<READY_MIN?`Reach ${READY_MIN}% ${BP[j.track].exam} readiness in Training first (now ${r}%)`:''}
 if(j.v>1){const prev=JOBS.find(x=>x.track===j.track&&x.type===j.type&&x.v===j.v-1);if(prev&&!isDone(prev))return `Finish ${prev.name} first`}
 if(j.needBoat&&!S.veh.includes('boat'))return 'Buy the Harbor patrol boat in the Garage first: this site is on Kestrel Island';
 return ''}
const isOpen=j=>!isDone(j)&&!lockReason(j);

/* ---------- lessons and exam readiness ---------- */
const LESSONS=[];
const lesById=id=>LESSONS.find(l=>l.id===id);
function addLessons(list){for(const l of list){l.les=1;l.tools=['notes'].concat(l.tools||['term']);l.xp=l.xp||30;l.cash=0;l.rep=0;
 l.client=l.client||'HBS Academy';l.code=l.code||`${BP[l.track].exam.split(' ')[0]} ${l.obj}`;l.scope=l.scope||'Training lab on fictional data. Nothing here touches a real system.';LESSONS.push(l)}}
const lesScore=l=>S.les[l.id]||0;
const lesDone=l=>lesScore(l)>=LES_PASS;
const unitsOf=t=>JOBS.filter(j=>j.track===t&&j.dom&&!j.cert&&!j.intro).concat(LESSONS.filter(l=>l.track===t));
const unitDone=u=>u.les?lesDone(u):isDone(u);
function domStats(t){const b=BP[t],us=unitsOf(t);return b?b.doms.map(([name,w],i)=>{const d=us.filter(u=>u.dom===i+1);return{i:i+1,name,w,n:d.length,dn:d.filter(unitDone).length,us:d}}):[]}
/* readiness = sum over domains of weight x share of that domain's units done, in % */
function readiness(t){const ds=domStats(t);if(!ds.some(d=>d.n))return null;return Math.round(ds.reduce((s,d)=>s+(d.n?d.w*d.dn/d.n:0),0))}
const recommended=()=>JOBS.find(isOpen)||null;
/* the contract the GPS points at: the one the player picked, or the recommended next one */
function nextJob(){const a=S.active&&jobById(S.active);return a&&(isOpen(a)||isDone(a))?a:recommended()}
const repTier=()=>S.rep<30?1:S.rep<80?2:S.rep<150?3:4;

/* ---------- save ---------- */
const SAVE='cow-save-v3';
const fresh=()=>({v:3,cash:50,xp:0,rep:0,done:[],best:{},txp:{},les:{},active:null,veh:['scooter'],cur:'scooter',msgs:[],unread:0,flags:{},set:{big:0,calm:0}});
let S=fresh();
(()=>{try{const s=JSON.parse(localStorage.getItem(SAVE));if(s&&Array.isArray(s.done)){S=Object.assign(fresh(),s);S.set=Object.assign(fresh().set,s.set||{});S.flags=s.flags||{};S.les=s.les||{};return}
 for(const k of['cow-save-v2','cow-save-v1']){const o=JSON.parse(localStorage.getItem(k));
  if(o&&Array.isArray(o.done)){S.cash=o.cash|0;S.xp=o.xp|0;S.rep=o.rep|0;S.txp=Object.assign({},o.txp);if(o.done.includes('bakery'))S.done.push('intro');S.flags.migrated=1;return}}}catch(e){}})();
const save=()=>{try{localStorage.setItem(SAVE,JSON.stringify(S))}catch(e){}};
const level=()=>Math.floor(S.xp/100)+1;
