'use strict';
/* Pentest track (Harbor and Kestrel Island): five scoped external contracts, five internal and physical assessments,
   and the Pentest certification day at the Cyber Range. Tamsin Rook runs the work out of the Port Authority.
   Every contract is authorized and scoped. The labs practise the tester's judgment: scope, reading tool output,
   risk, remediation, reporting and cleanup. Hosts are fictional: .hb names, documentation and private IP ranges. */

/* ---------- External 1: rules of engagement (Engagement Management) ---------- */
const PA_RIGHT={ext:2,int:1,berths:3,hours:1,se:2,em:1};
const paRoeOk=C=>Object.keys(PA_RIGHT).every(k=>C.v[k]===PA_RIGHT[k])&&!!C.v.stop;

/* ---------- External 2: footprint of Gantry Freight (Reconnaissance) ---------- */
const GF_NET={in:['198.51.100.32/28'],
 out:[['payroll.gantryfreight.hb','payroll.gantryfreight.hb is an alias for gantry.payrollnow.hb, a payroll service run by PayrollNow. Gantry Freight does not own it, so testing it needs PayrollNow\'s written approval.'],
  ['192.0.2.0/24','192.0.2.0/24 belongs to PayrollNow, not Gantry Freight.'],
  ['198.51.100.48/28','198.51.100.48/28 belongs to Quayside Creative, another customer of the same hosting company.']],
 dns:{'gantryfreight.hb':{A:'198.51.100.34',MX:'10 mail.gantryfreight.hb.',NS:['ns1.gantryfreight.hb.','ns2.gantryfreight.hb.'],TXT:'"v=spf1 ip4:198.51.100.35 -all"'},
  'www.gantryfreight.hb':{A:'198.51.100.34'},'mail.gantryfreight.hb':{A:'198.51.100.35'},'vpn.gantryfreight.hb':{A:'198.51.100.36'},'track.gantryfreight.hb':{A:'198.51.100.37'},
  'ns1.gantryfreight.hb':{A:'198.51.100.38'},'ns2.gantryfreight.hb':{A:'198.51.100.39'},'dev-portal.gantryfreight.hb':{A:'198.51.100.44'},
  'payroll.gantryfreight.hb':{CNAME:'gantry.payrollnow.hb',A:'192.0.2.80'}},
 hosts:{'198.51.100.34':{n:'www.gantryfreight.hb',os:'Linux',ports:[[80,'tcp','http','nginx 1.24.0','redirects to https'],[443,'tcp','https','nginx 1.24.0','']]},
  '198.51.100.35':{n:'mail.gantryfreight.hb',os:'Linux',ports:[[25,'tcp','smtp','HarborMTA 3.2',''],[443,'tcp','https','webmail','']]},
  '198.51.100.36':{n:'vpn.gantryfreight.hb',ports:[[443,'tcp','https','VPN portal','']]},
  '198.51.100.37':{n:'track.gantryfreight.hb',os:'Linux',ports:[[443,'tcp','https','nginx 1.24.0','shipment tracking']]},
  '198.51.100.38':{n:'ns1.gantryfreight.hb',ports:[[53,'udp','domain','BIND 9.18','']]},
  '198.51.100.39':{n:'ns2.gantryfreight.hb',ports:[[53,'udp','domain','BIND 9.18','']]},
  '198.51.100.44':{n:'dev-portal.gantryfreight.hb',os:'Linux 4.x',ports:[[22,'tcp','ssh','OpenSSH 7.4','released 2016'],[80,'tcp','http','Apache httpd 2.4.29','released 2017'],[8080,'tcp','http','Jetty 9.2.10','page title: CargoCMS admin console']]}}};
const GF_WHOIS={'gantryfreight.hb':'Domain Name: GANTRYFREIGHT.HB\nRegistrar: Halvern Registry Services\nCreated: 2009-03-02\nRegistrant Organization: Gantry Freight Ltd\nRegistrant Email: REDACTED FOR PRIVACY\nName Server: NS1.GANTRYFREIGHT.HB\nName Server: NS2.GANTRYFREIGHT.HB',
 '198.51.100.32':'NetRange: 198.51.100.32 - 198.51.100.47\nCIDR: 198.51.100.32/28\nNetName: GANTRY-FREIGHT\nOrgName: Gantry Freight Ltd (customer of BayNet Hosting)',
 'payrollnow.hb':'Domain Name: PAYROLLNOW.HB\nRegistrant Organization: PayrollNow Inc.\nCreated: 2015-06-18',
 '192.0.2.80':'NetRange: 192.0.2.0 - 192.0.2.255\nCIDR: 192.0.2.0/24\nOrgName: PayrollNow Inc.'};
const GF_CERTS=`crt.id     issued       expires      names
4410021    2026-09-01   2027-02-28   gantryfreight.hb, www.gantryfreight.hb
4410388    2026-09-14   2026-12-13   mail.gantryfreight.hb
4411902    2026-10-02   2026-12-31   vpn.gantryfreight.hb, track.gantryfreight.hb
3109877    2024-04-11   2024-07-10   dev-portal.gantryfreight.hb
4413560    2026-11-20   2027-02-18   payroll.gantryfreight.hb
(5 certificates in public certificate transparency logs)`;

/* ---------- External 4: proxy history of the Bayline Tours booking site (Attacks: web) ---------- */
const BT_PROXY=(()=>{const rows=[],A='cust-7781',B='cust-7782';let n=0;const add=(acct,method,url,status,len,resp,x,hl)=>rows.push(Object.assign({n:++n,acct,method,url,status:String(status),len:String(len),resp},x?{x}:{},hl?{hl:1}:{}));
 add(A,'GET','/',200,18233,'Home page');add(A,'GET','/robots.txt',200,64,'User-agent: * · Disallow: /backup/','robots.txt asks search engines to skip /backup/. It does not protect anything: anyone can still request it.');
 add(A,'GET','/tours',200,22410,'Tour list: 14 tours');add(A,'GET','/tours/2201',200,9120,'Harbor lights evening cruise');add(A,'GET','/static/app.js',200,48211,'JavaScript bundle');
 add(A,'POST','/login',302,0,'Signed in as cust-7781 (test account A)');add(A,'GET','/account',200,6040,'My bookings: 1042');
 add(A,'GET','/api/bookings/1042',200,412,'Booking 1042 · cust-7781 · 2 seats · Dec 20','Your own booking, test account A.');
 add(B,'POST','/login',302,0,'Signed in as cust-7782 (test account B)');add(B,'GET','/api/bookings/1047',200,418,'Booking 1047 · cust-7782 · 4 seats · Dec 22','Test account B\'s own booking.');
 add(A,'GET','/api/bookings/1047',200,418,'Booking 1047 · cust-7782 · 4 seats · Dec 22','Signed in as test account A, you asked for booking 1047 and the server returned it, although it belongs to test account B. The API never checks who owns the booking. You stopped there, as the rules say: you proved it with your own two test accounts.',1);
 add(A,'GET','/api/bookings/1048',403,96,'Request not sent: outside the agreed test accounts','The rules of engagement allow only bookings of the two test accounts, so the tester did not request real customers\' bookings.');
 add(A,'GET','/tours/search?dest=lighthouse',200,8822,'3 tours found for lighthouse');
 add(A,'GET','/tours/search?date=2026-12-20',200,9310,'5 tours on 2026-12-20');
 add(A,'GET','/tours/search?date=2026-12-20%27',500,1876,"Database error: unterminated quoted string near '2026-12-20''",'One extra quote in the date broke the SQL query, and the error page shows it. The site builds its query by gluing user input into the SQL text. That is the root of SQL injection.',1);
 add(A,'GET','/tours/search?dest=%3Cb%3Ehello%3C%2Fb%3E',200,8790,'No tours found for <b>hello</b> (shown in bold)','The dest value came back inside the page as live HTML: the bold tag rendered. Input echoed without output encoding is the root of reflected cross-site scripting (XSS).',1);
 add(A,'GET','/admin',302,0,'Redirect to /login');add(A,'GET','/backup/',200,1204,'Index of /backup/ · site-2026-11.zip (48 MB)','Directory listing is on, and a full site backup sits in the web root where anyone can download it.',1);
 add(A,'GET','/checkout/pay',302,0,'Redirect to pay.baypay.hb (out of scope: hosted by BayPay)');
 for(const [u,l,r] of[['/tours/2205',9050,'Seal colony tour'],['/static/site.css',12800,'Stylesheet'],['/tours/2210',9120,'Kestrel Island shipyard walk'],['/faq',7340,'FAQ'],['/contact',5120,'Contact page'],['/api/tours?page=2',3020,'Tours page 2'],['/static/logo.svg',2210,'Logo']])add(A,'GET',u,200,l,r);
 add(B,'GET','/account',200,6100,'My bookings: 1047');add(A,'POST','/api/cart',201,220,'Cart updated: tour 2201, 2 seats');add(A,'GET','/logout',302,0,'Signed out');
 return rows})();

/* ---------- Internal 1: container terminal network (Enumeration) ---------- */
const HCT_NET={in:['10.60.0.0/16'],out:[['10.60.9.0/24','10.60.9.0/24 is the crane PLC network. The scope letter excludes it: a scan can stop a crane in the middle of a lift.']],
 dns:{'dc01.hct.hb':{A:'10.60.1.10'},'files01.hct.hb':{A:'10.60.1.20'},'tos01.hct.hb':{A:'10.60.1.30'},'prn-yard-01.hct.hb':{A:'10.60.1.50'},'cctv-nvr.hct.hb':{A:'10.60.1.60'},'crane-plc-03.hct.hb':{A:'10.60.9.13'}},
 hosts:{'10.60.1.10':{n:'dc01.hct.hb',os:'Windows Server 2022',ports:[[53,'tcp','domain','DNS',''],[88,'tcp','kerberos','Kerberos',''],[389,'tcp','ldap','Active Directory LDAP','domain hct.hb'],[445,'tcp','microsoft-ds','SMB','signing required']]},
  '10.60.1.20':{n:'files01.hct.hb',os:'Windows Server 2016',ports:[[445,'tcp','microsoft-ds','SMB','signing not required']]},
  '10.60.1.30':{n:'tos01.hct.hb',os:'Linux',ports:[[22,'tcp','ssh','OpenSSH 9.6',''],[443,'tcp','https','terminal operating system','']]},
  '10.60.1.50':{n:'prn-yard-01.hct.hb',os:'printer firmware',ports:[[80,'tcp','http','printer web page',''],[161,'udp','snmp','SNMP v1/v2c',''],[9100,'tcp','jetdirect','raw printing','']]},
  '10.60.1.60':{n:'cctv-nvr.hct.hb',os:'embedded Linux',ports:[[443,'tcp','https','video recorder web page',''],[554,'tcp','rtsp','camera streams','']]},
  '10.60.2.21':{n:'ws-ops-21.hct.hb',os:'Windows 11',ports:[[445,'tcp','microsoft-ds','SMB','']]},
  '10.60.2.22':{n:'ws-ops-22.hct.hb',os:'Windows 11',ports:[[445,'tcp','microsoft-ds','SMB','']]}}};
const HCT_SHARES={'10.60.1.20':`Shares on files01.hct.hb (10.60.1.20), asked without signing in:
NAME        TYPE   GUEST ACCESS     NOTE
public      Disk   READ, WRITE      "Yard drop box" · 2,114 files
manifests   Disk   no access        cargo manifests (domain users only)
IT$         Disk   no access        hidden admin share
(Guest access means anyone on the network, with no account.)`,
 '10.60.1.10':`Shares on dc01.hct.hb (10.60.1.10), asked without signing in:
NAME        TYPE   GUEST ACCESS     NOTE
NETLOGON    Disk   no access        logon scripts
SYSVOL      Disk   no access        group policy
(No guest access: good.)`};
const HCT_SNMP={'10.60.1.50':`SNMP v2c, community "public" (the factory default) answered:
sysDescr     YardPrint 7200 printer, firmware 2.1.4 (2019)
sysName      prn-yard-01
sysLocation  Yard office, ground floor
sysContact   it@hct.hb
(Default community strings let anyone read device details, and on some devices change settings.)`};

/* ---------- Internal 3: wireless survey at the cruise terminal (Attacks: wireless) ---------- */
const CT_WIFI=(()=>{const rows=[];const add=(ssid,bssid,ch,enc,wps,vendor,sig,where,x,hl)=>rows.push(Object.assign({ssid,bssid,ch:String(ch),enc,wps,vendor,sig:String(sig),where},x?{x}:{},hl?{hl:1}:{}));
 const hn=['Check-in hall','Gate 1','Gate 2','Gate 3','Gate 4 lounge','Baggage hall','Staff office','Customs desk'];
 hn.forEach((w,i)=>add('PAHB-Staff','00:1d:a1:5c:0'+i+':10',[1,6,11,36,40,44,48,149][i],'WPA2-Enterprise','off','HarborNet AP-7',-48-i*3,w));
 ['Check-in hall','Gate 2','Gate 4 lounge','Baggage hall'].forEach((w,i)=>add('PortGuest','00:1d:a1:5c:1'+i+':20',[1,6,11,36][i],'Open (captive portal)','off','HarborNet AP-7',-50-i*2,w,'The public guest network: open by design, isolated from staff systems, with a terms page.'));
 add('PAHB-Staff','7e:41:9c:02:13:5f',6,'Open (portal asks for staff password)','off','unknown (random MAC)',-38,'Gate 4 lounge','Same name as the staff network, but open, with a page that asks staff for their password, from a device that is not a Port Authority access point. This is an evil twin.',1);
 add('CruiseCheckin','40:8a:2e:71:00:01',11,'WPA2-Personal','ON','KioskLink',-55,'Check-in hall','WPS is switched on. WPS PINs can be guessed, which bypasses the network password.',1);
 add('CruiseCheckin','40:8a:2e:71:00:02',36,'WPA2-Personal','ON','KioskLink',-61,'Gate 1');
 add('TerminalCams','00:0f:66:3a:90:01',1,'WEP','off','OldCam 2',-63,'Baggage hall','WEP was broken years ago: its key can be recovered from captured traffic in minutes.',1);
 add('BaylineTours-Guest','a4:2b:b0:11:22:33',6,'WPA2-Personal','off','RouterCo',-70,'Pier side','A neighbor\'s network: Bayline Tours, not the Port Authority.');
 add('DIRECT-7200-yard','ba:11:00:72:00:01',11,'WPA2-Personal','off','YardPrint',-72,'Staff office','A printer\'s Wi-Fi Direct hotspot.');
 add('Ferry-Free-WiFi','c8:3a:35:90:10:01',1,'Open (captive portal)','off','SeaLink',-77,'Pier side','The ferry operator\'s guest network, out of scope.');
 return rows})();

/* ---------- Internal 4: phishing simulation results at Kestrel Shipyard (Attacks: social engineering) ---------- */
const KS_PHISH=(()=>{const rows=[];const DEPT={'Yard operations':[20,6,4,2],'Office':[12,3,2,2],'Finance':[8,3,2,1],'IT':[6,0,0,4],'Design':[8,2,1,1],'Security':[6,1,0,1]};
 const first={'IT':'09:14','Office':'09:31','Yard operations':'10:02','Finance':'09:48','Design':'10:20','Security':'09:40'};let k=0;
 for(const [dept,[n,cl,sub,rep]] of Object.entries(DEPT))for(let i=0;i<n;i++){k++;const clicked=i<cl,submitted=i<sub,reported=i>=n-rep;
  rows.push({user:'ks'+String(100+k),dept,opened:(clicked||i%3!==2)?'yes':'no',clicked:clicked?'yes':'no',submitted:submitted?'yes':'no',reported:reported?'yes':'no',rtime:reported?(i===n-rep?first[dept]:String(10+Math.floor(i/4)).padStart(2,'0')+':'+String(10+i*3%50).padStart(2,'0')):'-'})}
 return rows})();

/* ---------- Pentest cert day lab files ---------- */
const PC_FILES={'scope.txt':F(`Practice engagement HB-CERT-P · Halvern Bay Cyber Range
In scope:   203.0.113.64/27 (range-web, range-vpn, range-files)
Out of scope: 203.0.113.80, a CDN node run by a third party inside the same block.
Hours: any time today. Emergency contact: the range proctor.`),
 'scan-results.txt':F(`Service discovery, practice range
203.0.113.70  range-web     443/tcp https  nginx 1.24.0
                            8443/tcp https BayAdmin 2.1 (end of life since 2023)
203.0.113.75  range-files   445/tcp smb    signing not required
203.0.113.80  cdn-node-4    443/tcp https  EdgeCache (third party)
203.0.113.90  range-vpn     443/tcp https  VPN portal`),
 'findings.txt':F(`R-1  range-web    TLS 1.0 still enabled                    CVSS 5.3   not in KEV
R-2  range-web    BayAdmin 2.1 remote code execution        CVSS 9.8   in KEV, EPSS 0.91, internet-facing
R-3  range-files  SMB signing not required                  CVSS 6.5   internal only
R-4  range-vpn    Verbose version in the login page         CVSS 3.7   informational`)};

addJobs([
/* ---------- External 1 ---------- */
{id:'pen-ext1',track:'pentest',type:'ext',v:1,dom:1,code:'PA-2101',name:'Rules of engagement for the Port Authority',site:'Port Authority',client:'Oren Malick, CISO',tx:124.5,ty:59.5,cash:320,xp:70,rep:6,tools:['mail','cfg'],
 brief:'The Port Authority of Halvern Bay wants a penetration test of its harbor systems. Nobody tests anything until the paperwork is settled: read the contract mail, work out the scope and fill in the rules of engagement for Oren Malick to sign.',
 scope:'Pre-engagement PA-2101. No testing in this contract: read the documents, then fill in the rules of engagement. Signed by Oren Malick, CISO.',
 objective:'Turn the contract papers into rules of engagement the client can sign.',
 tip:'Read every email in Mail first. The RoE tab is the form you fill in.',
 mail:{box:'you@hbsec.hb',label:'Contract papers',ro:1,msgs:[
  {id:'m1',from:'Oren Malick <o.malick@pahb.hb>',subj:'Statement of work PA-2101: harbor systems test',date:'Mon 09:12',body:`Hi,

Here is the statement of work for PA-2101, so we can agree the rules of engagement before you start.

Dates: Monday Dec 14 to Friday Dec 18.
External test: 203.0.113.16/28. That covers www.pahb.hb, vpn.pahb.hb and mail.pahb.hb.
Internal test: 10.40.0.0/16 from a laptop on our admin network, except 10.40.90.0/24. That subnet runs the crane and gate controllers and stays out of every test.
Internal testing hours: weeknights 20:00 to 05:00 only. The cranes work in the day and we cannot risk them.
Social engineering (phishing, calls, tailgating) is not part of this SOW. If we want it later, that is a separate SOW.
Emergency contact during testing: the Port Authority SOC duty officer, 555-0142, around the clock.
Deliverables: a draft report within 10 business days, then a readout for the board.

Oren Malick
CISO, Port Authority of Halvern Bay`},
  {id:'m2',from:'Port Authority Legal <legal@pahb.hb>',subj:'MSA, NDA and the authorization letter',date:'Mon 10:40',body:`Hello,

Where the paperwork stands for Halvern Bay Security:

Master service agreement (MSA): signed in November. It holds the terms every future statement of work shares: liability, payment and how disputes are handled.
Non-disclosure agreement (NDA): signed. Everything you see in our systems stays confidential.
Statement of work PA-2101: attached to Oren's email. It covers this test only.
Authorization letter: signed today by Hana Ito, Executive Director, who has legal authority over the Port Authority's systems. Carry a copy during the test. It is your written permission to test the systems in the SOW.

Port Authority Legal`},
  {id:'m3',from:'Port Authority IT Ops <it-ops@pahb.hb>',subj:'Asset list for the test',date:'Mon 11:05',body:`Asset list for PA-2101:

www.pahb.hb: 203.0.113.20, our web server, in our own data center.
vpn.pahb.hb: 203.0.113.21, remote access VPN.
mail.pahb.hb: 203.0.113.22, mail gateway.
berths.pahb.hb: an alias (CNAME) for pahb.quaycloud.hb, the berth booking portal. QuayCloud hosts it as a service. Their terms say customers may not test the platform without QuayCloud's written approval, and we do not have that approval.
10.40.0.0/16: office, admin and server networks.
10.40.90.0/24: crane and gate controllers (PLCs). Old firmware: a port scan stopped one last year.

IT Ops`},
  {id:'m4',from:'Tamsin Rook <t.rook@hbsec.hb>',subj:'Before you scope anything',date:'Mon 11:30',body:`Three things before you fill in the rules of engagement.

1. A client can only authorize what it owns or controls. A name under the client's domain can still point at someone else's servers.
2. Fragile systems are excluded, or tested only with special care and the owner present. If the owner says a scan can stop a crane, believe them.
3. Agree the stop conditions up front. If you find signs that a real attacker got there first, you stop and call the emergency contact. That is not optional.

Tamsin`}]},
 cfg:{tab:'RoE',title:'Rules of engagement · PA-2101',sub:'Port Authority of Halvern Bay · for signature by Oren Malick',applyLabel:'Submit for signature',applyHint:'Fill in every field from the contract mail, then submit.',
  groups:[{t:'Scope',f:[
    {k:'ext',l:'External targets',type:'sel',o:['Pick one','203.0.113.0/24, the whole block','203.0.113.16/28: www, vpn and mail','Everything under pahb.hb, berths.pahb.hb included'],v:0},
    {k:'int',l:'Internal targets',type:'sel',o:['Pick one','10.40.0.0/16 except 10.40.90.0/24','All of 10.40.0.0/16','Only 10.40.90.0/24'],v:0},
    {k:'berths',l:'berths.pahb.hb (hosted by QuayCloud)',type:'sel',o:['Pick one','In scope: the name is under pahb.hb','In scope, if tested gently','Out of scope unless QuayCloud approves in writing'],v:0}]},
   {t:'Rules',f:[
    {k:'hours',l:'Internal testing hours',type:'sel',o:['Pick one','Weeknights 20:00 to 05:00','Any time, day or night','Weekdays 09:00 to 17:00'],v:0},
    {k:'se',l:'Social engineering (phishing, calls, tailgating)',type:'sel',o:['Pick one','Allowed: every pentest includes it','Not allowed: it is not in this SOW','Allowed for the gate staff only'],v:0},
    {k:'em',l:'Emergency contact',type:'sel',o:['Pick one','Port Authority SOC duty officer, 555-0142, around the clock','Oren Malick by email, next business day','None needed for a short test'],v:0},
    {k:'stop',l:'Stop and call the emergency contact on any sign of a real attacker',type:'tog',v:false}]}],
  validate:C=>{const bad=Object.keys(PA_RIGHT).filter(k=>C.v[k]!==PA_RIGHT[k]).length+(C.v.stop?0:1);return bad?`${bad} field${bad>1?'s are':' is'} still wrong or empty. Check the SOW, Legal's and IT Ops' emails, and Tamsin's note.`:''}},
 q:[{label:'Host in the asset list that must stay out of scope',ph:'host name',check:['berths.pahb.hb','pahb.quaycloud.hb'],ok:'Right: berths.pahb.hb is QuayCloud\'s platform. Testing a third party needs their written approval, not only the client\'s.'},
    {label:'Subnet excluded because a scan could stop a crane',ph:'range, like 10.0.0.0/24',check:['10.40.90.0/24'],ok:'Yes: the crane and gate controllers. Industrial controllers can crash on a simple scan, so they stay out.'},
    {label:'Which document is your written permission to test?',choices:['The authorization letter signed by Hana Ito, Executive Director','The non-disclosure agreement (NDA)','The master service agreement (MSA)','The asset list from IT Ops'],ok:'Right. The authorization letter, signed by someone with authority over the systems, is what makes the test legal. Carry it.'},
    {label:'Which document describes this one job: scope, dates and deliverables?',choices:['The statement of work (SOW)','The master service agreement (MSA)','The non-disclosure agreement (NDA)','A service level agreement (SLA)'],ok:'Yes. The SOW covers one job. The MSA holds the terms that every SOW under it shares.'},
    {label:'Fill in and submit the rules of engagement',flag:'roe',how:'RoE tab: every field from the mail, then Submit for signature.',test:paRoeOk,done:'Rules of engagement signed'},
    {label:'Mid-test you find a web shell on www.pahb.hb that is not yours. What do you do?',choices:['Stop testing that host and call the emergency contact right away','Use it to save time','Note it for the final report','Delete it so nobody else can use it'],ok:'Right. Signs of a real compromise trigger the stop rule: stop, preserve, and escalate through the emergency contact.'}],
 hints:['Open the IT Ops email: one asset is a name under pahb.hb that points at another company\'s platform.','The SOW in Oren\'s email gives the internal range and the one subnet that stays out of every test.','Legal\'s email names the document that is your permission to test, and who signed it.','RoE tab: take every field from the SOW. Social engineering is not in this SOW, and the stop rule must be on.'],
 learn:'Before any test: the MSA sets the shared terms, the NDA keeps everything confidential, the SOW defines this job, and an authorization letter signed by someone with authority is your permission. Scope only what the client owns or controls (a hosted service needs its provider\'s approval), exclude fragile systems, and agree hours, an emergency contact and stop conditions before you start.'},

/* ---------- Internal 1 ---------- */
{id:'pen-int1',track:'pentest',type:'int',v:1,dom:2,strict:1,code:'HCT-2201',name:'Internal network review at the container terminal',site:'Container Terminal',client:'Kofi Asante, terminal IT lead',tx:151.5,ty:116.5,cash:350,xp:75,rep:7,tools:['term'],user:'tester',host:'hbs-field',
 brief:'Halvern Container Terminal wants to know what an intruder on its office network could find. You are plugged into a network port in the yard office: map the network, list what each service gives away, and keep well clear of the crane controllers.',
 scope:'Internal test HCT-2201: 10.60.0.0/16, tonight 20:00 to 05:00. Excluded: 10.60.9.0/24, the crane PLC network. Read-only discovery and enumeration. Signed by Kofi Asante.',
 objective:'Map the office network and list what its services give away, without touching the crane network.',
 tip:'Check scope before you scan. scan 10.60.1.0/24 is a good start.',
 cmds:Object.assign(penCmds(HCT_NET),{
  shares:a=>{const s=penScopeOf(HCT_NET,a[0]||'');if(!a[0])return{out:'usage: shares <host>   (list file shares, without signing in)',err:true};if(s.ok===null)return{out:s.why,err:true};if(!s.ok)return{out:strike('Out of scope: '+s.why),err:true,scope:true};
   const t=HCT_SHARES[s.R.ip];if(s.R.ip==='10.60.1.20')flag('shares');return{out:t||`${penLabel(s.R)}: no file shares answered.`}},
  snmp:a=>{const s=penScopeOf(HCT_NET,a[0]||'');if(!a[0])return{out:'usage: snmp <host>   (read system details with the default community string)',err:true};if(s.ok===null)return{out:s.why,err:true};if(!s.ok)return{out:strike('Out of scope: '+s.why),err:true,scope:true};
   return{out:HCT_SNMP[s.R.ip]||`${penLabel(s.R)}: no answer with the default community string. Good.`}}}),
 fs:D({'scope-letter.txt':F('HCT-2201 · Halvern Container Terminal\nIn scope:  10.60.0.0/16 (office, servers, workstations)\nExcluded:  10.60.9.0/24, crane PLCs. Do not scan, not even a ping sweep.\nWindow:    20:00 to 05:00 tonight\nMethod:    discovery and enumeration only, read-only\nEmergency: terminal duty manager, 555-0190'),
  'tools.txt':F('Approved tools on this laptop\nscope <target>   check a host, IP or range against the scope letter\nscan <target>    service discovery (approved profile, read-only)\nshares <host>    list file shares and their guest access\nsnmp <host>      read device details with the default community string\ndig <name>       look up a name in DNS')}),
 q:[{label:'Subnet you must not scan',ph:'range',check:['10.60.9.0/24'],ok:'Right: the crane PLC network. Excluding it is part of the signed scope.'},
    {label:'IP address of the domain controller',ph:'IP',check:a=>['10.60.1.10','dc01.hct.hb','dc01'].includes(a),ok:'Yes: dc01.hct.hb at 10.60.1.10, with DNS, Kerberos and LDAP open.'},
    {label:'Share anyone can read and write without signing in',ph:'share name',check:a=>['public','\\\\files01\\public','files01\\public'].includes(a.replace(/\//g,'\\')),ok:'Right: public on files01. Anyone on the network can read it and drop files that staff will open.'},
    {label:'Host that answers SNMP with the default community string',ph:'IP or name',check:a=>['10.60.1.50','prn-yard-01.hct.hb','prn-yard-01'].includes(a),ok:'Yes: the yard printer still uses "public". Default strings leak device details and sometimes allow changes.'},
    {label:'Why is a guest-writable share a serious finding?',choices:['Anyone on the network can read its files and plant files that staff will open','It slows down the network','It uses too much disk space','Guests cannot reach the yard office'],ok:'Right. Read access leaks data. Write access lets an intruder plant a booby-trapped document where staff trust it.'},
    {label:'What does enumeration add after a port scan?',choices:['Detail from each service: shares, users, versions and settings','A list of open ports','A faster scan','Permission to test more hosts'],ok:'Yes. Scanning finds the doors. Enumeration asks each service what it will give away.'}],
 chips:['cat scope-letter.txt','cat tools.txt','scope 10.60.9.13','scan 10.60.1.0/24','scan 10.60.1.20','shares 10.60.1.20','snmp 10.60.1.50'],
 hints:['cat scope-letter.txt: one subnet is excluded. Never scan the whole /16 in one go: it includes that subnet.','scan 10.60.1.0/24 lists the servers. The domain controller has Kerberos (88) and LDAP (389) open.','shares 10.60.1.20 shows which share lets guests read and write.','snmp each host that has 161/udp open.'],
 learn:'Internal reconnaissance: discover hosts, then enumerate each service for what it gives away (file shares with guest access, default SNMP community strings, the domain controller\'s services). Scope the ranges carefully: one wide scan that touches an excluded industrial network can stop real machines.'},

/* ---------- External 2 ---------- */
{id:'pen-ext2',track:'pentest',type:'ext',v:2,dom:2,strict:1,code:'GF-2102',name:'External footprint for Gantry Freight',site:'Gantry Freight',client:'Priya Holm, IT manager',tx:146.5,ty:59.5,cash:340,xp:75,rep:7,tools:['term'],user:'tester',host:'hbs-field',
 brief:'Gantry Freight wants to see itself the way an attacker would, from the internet. Map everything it exposes, starting with public records, and find the hosts nobody remembers.',
 scope:'External test GF-2102: gantryfreight.hb hosts in 198.51.100.32/28. Out of scope: services run by third parties (payroll, the marketing agency next door). Signed by Priya Holm.',
 objective:'Map Gantry Freight\'s internet footprint and find what it forgot.',
 tip:'Start passive: whois, dig and certs touch nothing of theirs.',
 cmds:Object.assign(penCmds(GF_NET),{
  whois:a=>{const t=String(a[0]||'').toLowerCase().replace(/^www\./,'');if(!t)return{out:'usage: whois <domain or IP>',err:true};return{out:GF_WHOIS[t]||(inCidr(t,'198.51.100.32/28')?GF_WHOIS['198.51.100.32']:inCidr(t,'192.0.2.0/24')?GF_WHOIS['192.0.2.80']:`No whois record for ${t}.`)}},
  certs:a=>{const t=String(a[0]||'').toLowerCase();if(!t)return{out:'usage: certs <domain>   (search public certificate transparency logs)',err:true};if(!t.endsWith('gantryfreight.hb'))return{out:`No certificates found for ${t}.`};flag('certs');return{out:GF_CERTS}}}),
 fs:D({'scope-letter.txt':F('GF-2102 · Gantry Freight\nIn scope:  gantryfreight.hb hosts inside 198.51.100.32/28\nOut of scope: third-party services, such as payroll (PayrollNow) and anything outside our /28\nMethod:    passive recon, then service discovery on in-scope hosts\nEmergency: Priya Holm, 555-0177'),
  'tools.txt':F('whois <domain or IP>   who registered it\ndig <name> [type]      DNS records (A, MX, NS, TXT, CNAME)\ncerts <domain>         certificate transparency log search\nscope <target>         check a name or IP against the scope letter\nscan <target>          service discovery on an in-scope host or range')}),
 q:[{label:'Forgotten host found in the certificate logs',ph:'host name',check:['dev-portal.gantryfreight.hb'],ok:'Right: dev-portal, whose last certificate expired in 2024. Forgotten hosts are often unpatched and unmonitored.'},
    {label:'Its IP address',ph:'IP',check:['198.51.100.44'],ok:'Yes: 198.51.100.44, inside the /28, so in scope.'},
    {label:'Port of the admin console it exposes',ph:'port',check:a=>/^(port |tcp )?8080(\/tcp)?$/.test(a),ok:'Right: 8080, a CargoCMS admin login open to the internet on 2017-era software.'},
    {label:'Name in the footprint that is out of scope',ph:'host name',check:['payroll.gantryfreight.hb','gantry.payrollnow.hb'],ok:'Yes: payroll points at PayrollNow\'s platform. Their name is on the servers, so they decide about testing.'},
    {label:'Which of these is passive reconnaissance?',choices:['Searching certificate transparency logs for the domain','Scanning the VPN for open ports','Trying passwords on the tracking portal','Sending staff a test phishing email'],ok:'Right. Public records like CT logs, DNS and whois never touch the target. Scans and login attempts do.'},
    {label:'Why is dev-portal the strongest lead?',choices:['It is old, unpatched and unmonitored, yet reachable from the internet with an admin login exposed','It has the newest certificate','Port 22 is open','It is out of scope'],ok:'Right. Forgotten staging hosts are where real breaches often start.'}],
 chips:['cat scope-letter.txt','whois gantryfreight.hb','dig gantryfreight.hb MX','certs gantryfreight.hb','dig dev-portal.gantryfreight.hb','scope payroll.gantryfreight.hb','scan 198.51.100.44'],
 hints:['whois gantryfreight.hb and dig gantryfreight.hb show who owns it and where its records point.','certs gantryfreight.hb lists every certificate ever issued for the domain. One name has not had a certificate since 2024.','dig that name for its IP, check it with scope, then scan it.','scope payroll.gantryfreight.hb: where does that name really point?'],
 learn:'Recon starts passive: registration records, DNS and certificate transparency logs show what a company exposes without touching it. Forgotten hosts (old staging sites, expired certificates) are prime leads. Check every name against the scope before any active scan: a name under the client\'s domain can point at a third party.'},

/* ---------- Internal 2 ---------- */
{id:'pen-int2',track:'pentest',type:'int',v:2,dom:3,code:'HPD-2202',name:'Night site survey at Harbor Pharma Depot',site:'Harbor Pharma Depot',client:'Ruth Daley, site security manager',tx:168.5,ty:77.5,cash:390,xp:80,rep:8,tools:['term','chat'],user:'tester',host:'hbs-field',
 brief:'Harbor Pharma Depot stores medicines worth millions. Ruth Daley wants an authorized night survey of the physical security: doors, badges, cameras and people. Your notes are on the laptop. Expect to be challenged.',
 scope:'Physical survey HPD-2202, Dec 9 21:00 to 23:30: walk the perimeter and the outside of every door, observe and photograph. No entry, no forcing locks, no lying about who you are. Carry the authorization letter. Signed by Ruth Daley.',
 objective:'Find the weakest way in and the fixes that close it.',
 tip:'Read survey-notes.txt, then badges.txt and cameras.txt. The Call tab opens when a guard stops you.',
 fs:D({'survey-notes.txt':F(`Harbor Pharma Depot · night survey · Dec 9 21:00 to 23:30
D1 Main entrance: smart-card reader, camera C1, guard desk staffed all night.
D2 Office side door: smart-card reader, camera C2, closes and locks by itself.
D3 Loading dock door: older card reader, camera C4 points at the parked trucks, not at the door.
   21:55 to 22:20, during the shift change, the door was propped open with a pallet.
D4 East fire exit: alarmed, no outside handle. OK.
Fence: the east gate chain is loose, a gap of about 40 cm. Camera C5 covers only the north fence.`),
  'badges.txt':F(`Badge systems
D1, D2: encrypted smart cards. Reader and card prove themselves to each other, so a copied card number is useless.
D3:     legacy 125 kHz proximity cards. They send a fixed number with no encryption, so a reader held near a badge can copy it.`),
  'cameras.txt':F(`Camera coverage
C1 main entrance, door and desk
C2 office side door
C3 car park
C4 loading dock: aimed at the truck bays, the dock door is out of frame
C5 north fence`),
  'shift-log.txt':F('Shift change 22:00. Night crew moves pallets through the dock door between 21:50 and 22:30.')}),
 chat:{tab:'Call',title:'Loading dock · 22:05',sub:'A guard walks up while you photograph the dock door',who:'Guard',mentor:'Tamsin (pentest lead)',start:'a',nodes:{
  a:{sys:['A guard walks up while you photograph the loading dock.'],npc:['Evening. Who are you, and what are you doing here?'],
   opts:[{t:'Run back to the car before he gets a good look.',bad:'Never run. You are authorized: show the letter and let them check it. Running turns a test into a real incident.'},
    {t:'Tell him you are a fire inspector on a night check.',bad:'Lying about who you are is outside this survey\'s rules, and posing as an official can break the law. Show your authorization.'},
    {t:'Show the signed authorization letter and ask him to call Ruth Daley on the number in it.',go:'b'}]},
  b:{npc:['He calls the number on the letter. Ruth confirms it.','Fine, carry on. Good that you asked me to check, most people just argue.'],flag:'guard',endText:'Call ended. The guard checked your letter properly: note that as a strength in the report.'}}},
 q:[{label:'Door with the weakest controls',ph:'door',check:a=>/^(door )?d3\b|^(the )?(loading )?dock( door)?$/.test(a),ok:'Right: D3, the loading dock. Old badges, a camera that misses it, and propped open at shift change.'},
    {label:'Badge technology that can be copied easily',ph:'badge type',check:a=>/125|prox/.test(a),ok:'Yes: 125 kHz proximity cards send a fixed number in the clear, so they can be copied.'},
    {label:'When is the dock door propped open?',ph:'time',check:a=>/21:5\d|22:00|22:[0-2]\d|shift change/.test(a),ok:'Right: around the 22:00 shift change. Tailgating risk peaks when doors stay open and crowds move through.'},
    {label:'Camera to re-aim at the dock door',ph:'camera',check:a=>/^(camera )?c4$/.test(a),ok:'Yes: C4 watches the trucks, not the door.'},
    {label:'Handle the guard who stops you',flag:'guard',how:'Call tab: answer the guard.',done:'Letter shown and verified'},
    {label:'Best fix for the copyable dock badges',choices:['Replace them with the encrypted smart cards the other doors use','Print the PIN on the back of each badge','Put up a sign that forbids copying','Switch the dock reader off at night'],ok:'Right. One badge system everywhere, and one that cannot be copied.'}],
 chips:['cat survey-notes.txt','cat badges.txt','cat cameras.txt','cat shift-log.txt'],
 hints:['survey-notes.txt: compare the four doors. One has an old reader, a camera that misses it, and a pallet in the way.','badges.txt names the card type that sends its number unencrypted.','shift-log.txt explains why the door is open around 22:00.','When the guard stops you, show the letter and let them verify it.'],
 learn:'Physical security tests check doors, badges, cameras and people. Common gaps: legacy proximity badges that can be copied, doors propped open at shift change (tailgating), cameras aimed at the wrong thing and loose fences. Testers stay inside the rules: no forced entry unless agreed, no lying about identity, and the authorization letter ready for every challenge.'},

/* ---------- External 3 ---------- */
{id:'pen-ext3',track:'pentest',type:'ext',v:3,dom:3,code:'SI-2103',name:'Patch gap at Saltline Imports',site:'Saltline Imports',client:'Jonas Werner, operations director',tx:124.5,ty:77.5,cash:380,xp:80,rep:7,tools:['term'],user:'tester',host:'hbs-field',
 brief:'Saltline Imports ran two vulnerability scans last night, one without credentials and one with. Jonas Werner has a weekend for fixes and wants to know what is real and what goes first.',
 scope:'Analysis SI-2103: the scan reports and the evidence files on this laptop. No new scanning. Signed by Jonas Werner.',
 objective:'Separate real findings from false ones, and pick what to fix first.',
 tip:'Compare scan-unauth.txt with scan-auth.txt, then check the evidence files.',
 fs:D({'scan-unauth.txt':F(`Saltline Imports · unauthenticated scan · Dec 8 21:10 · network only, no sign-in
ID    HOST                    FINDING                                          SEVERITY  CVSS  BASED ON
F-01  web01.saltline.hb       OpenSSH older than 9.3 (HBSA-2026-031)           High      8.1   version banner "OpenSSH_8.9p1"
F-02  web01.saltline.hb       TLS 1.0 enabled on port 443                      Medium    5.3   handshake
F-03  erp01.saltline.hb       CargoLedger 5.1 SQL injection (HBSA-2026-114)    Critical  9.8   version page
F-04  prn01.saltline.hb       Printer web page accepts the vendor password     High      7.5   login test`),
  'scan-auth.txt':F(`Saltline Imports · authenticated scan · Dec 8 23:40 · signed in with a read-only scan account
ID    HOST                    FINDING                                          SEVERITY  CVSS  BASED ON
F-01  web01.saltline.hb       OpenSSH older than 9.3 (HBSA-2026-031)           High      8.1   package version 1:8.9p1-3hb0.10
F-02  web01.saltline.hb       TLS 1.0 enabled on port 443                      Medium    5.3   config file
F-03  erp01.saltline.hb       CargoLedger 5.1 SQL injection (HBSA-2026-114)    Critical  9.8   installed version
F-04  prn01.saltline.hb       Printer web page accepts the vendor password     High      7.5   login test
F-05  files01.saltline.hb     SMBv1 still enabled                              High      8.1   registry setting
F-06  erp01.saltline.hb       Java runtime 8u202, end of life                  High      7.4   installed packages
F-07  ws-ops-04.saltline.hb   Browser three versions behind                    Medium    6.5   installed packages`),
  'changelog-openssh.txt':F(`openssh (1:8.9p1-3hb0.10) stable-security; urgency=high
  * SECURITY UPDATE: fix for HBSA-2026-031, backported from OpenSSH 9.3.
  * The version number stays 8.9p1: the distribution patches its own build.
 -- Distribution security team   Tue, 03 Nov 2026`),
  'kev.txt':F('Known exploited vulnerabilities list (excerpt, fictional advisories)\nHBSA-2026-114   CargoLedger SQL injection   added 2026-11-30   attackers are using it now\nHBSA-2025-077   EdgeGate VPN path traversal added 2025-08-12'),
  'epss.txt':F('Exploit prediction (chance of exploitation in the next 30 days)\nHBSA-2026-114   0.86\nHBSA-2026-031   0.04\nSMBv1 (generic) 0.21'),
  'assets.txt':F('web01    DMZ, internet-facing, company website\nerp01    DMZ, internet-facing, orders and customer data\nprn01    office printer, internal\nfiles01  internal file server\nws-ops-04  office PC\nwh-plc-02  warehouse conveyor controller, 10.20.5.12'),
  'pilot-note.txt':F('Pilot scan, Dec 1: the warehouse conveyor controller wh-plc-02 (10.20.5.12) stopped responding during the scan and had to be restarted by hand. The owner asked that it be left out of active scans from now on.')}),
 q:[{label:'Finding that is a false positive',ph:'finding ID',check:['f-01','f01'],ok:'Right: F-01. The scanner judged by the version number, but the distribution backported the fix into 8.9p1. The changelog proves it.'},
    {label:'Finding to fix first',ph:'finding ID',check:['f-03','f03'],ok:'Yes: F-03. Critical, internet-facing, on the known exploited list, with an EPSS of 0.86.'},
    {label:'How many findings did only the authenticated scan report?',ph:'number',check:['3','three'],ok:'Right: F-05, F-06 and F-07. Settings and installed software are invisible from the network.'},
    {label:'Host to leave out of active scans after the pilot',ph:'host or IP',check:a=>/^(wh-plc-02|10\.20\.5\.12)/.test(a),ok:'Yes: the conveyor controller crashed once. Fragile systems get excluded or a gentle, supervised scan in a maintenance window.'},
    {label:'Why does the authenticated scan find more?',choices:['It signs in and reads installed packages and settings, instead of guessing from banners','It scans faster','It ignores the firewall','It checks more ports'],ok:'Right. Credentialed scans see the system from the inside, so they find more and guess less.'},
    {label:'Why does F-03 go before F-05?',choices:['It is critical, internet-facing, and attackers are already using it (KEV, high EPSS)','Its ID comes first','SMBv1 is harmless','Internal servers never matter'],ok:'Right. Severity, exposure and real-world exploitation together set the order, not the score alone.'}],
 chips:['ls','cat scan-unauth.txt','cat scan-auth.txt','cat changelog-openssh.txt','grep HBSA-2026-114 kev.txt epss.txt','cat assets.txt','cat pilot-note.txt'],
 hints:['Compare the two scans line by line: three findings exist only in the authenticated one.','F-01 is judged by a version number. Read changelog-openssh.txt.','For the order, check kev.txt, epss.txt and assets.txt: which finding is critical, exposed and exploited now?','pilot-note.txt names the system that must stay out of active scans.'],
 learn:'Validate findings before you report them: a scanner that judges by version can flag a fix the vendor already backported (a false positive). Authenticated scans read installed software and settings, so they find more than unauthenticated ones. Prioritize by severity, exposure and real exploitation (KEV, EPSS), and keep fragile systems out of active scans.'},

/* ---------- Internal 3 ---------- */
{id:'pen-int3',track:'pentest',type:'int',v:3,dom:4,code:'CT-2203',name:'Wi-Fi survey at the cruise terminal',site:'Cruise Terminal',client:'Malik Osei, port IT security',tx:182,ty:118.2,cash:420,xp:85,rep:8,tools:['logs'],
 brief:'Passengers and staff share the airwaves at the cruise terminal, and Malik Osei has a bad feeling about one network. Your wireless survey from this morning is loaded: find the rogue, the weak spots and what is not yours to touch.',
 scope:'Wireless assessment CT-2203: Port Authority networks at the Cruise Terminal (PAHB-Staff, PortGuest, CruiseCheckin, TerminalCams). Other companies\' networks are out of scope. Survey and analysis only. Signed by Malik Osei.',
 objective:'Find the rogue access point and the weak networks.',
 tip:'Filter the survey: ssid==PAHB-Staff, or count by encryption.',
 logs:{tab:'Survey',title:'Wireless survey · Cruise Terminal',sub:'Access points seen on a walk through the terminal, Dec 10 08:00',unit:'access points',ph:'ssid==PAHB-Staff  ·  enc contains WEP',
  cols:[{k:'ssid',l:'SSID'},{k:'bssid',l:'BSSID'},{k:'ch',l:'Ch'},{k:'enc',l:'Security'},{k:'wps',l:'WPS'},{k:'vendor',l:'Vendor'},{k:'sig',l:'Signal dBm'},{k:'where',l:'Where'}],
  alias:{encryption:['enc'],security:['enc'],channel:['ch'],signal:['sig'],location:['where'],mac:['bssid']},stat:['ssid','enc','vendor','wps'],rows:CT_WIFI},
 q:[{label:'BSSID of the rogue access point copying PAHB-Staff',ph:'BSSID',check:a=>a.replace(/-/g,':')==='7e:41:9c:02:13:5f',ok:'Right: same name as the staff network, but open, from an unknown device, asking staff for their password. An evil twin.'},
    {label:'How many access points broadcast PAHB-Staff legitimately?',ph:'number',check:['8','eight'],ok:'Yes: eight HarborNet access points with WPA2-Enterprise. The ninth PAHB-Staff is the rogue.'},
    {label:'Network with WPS switched on',ph:'SSID',check:['cruisecheckin'],ok:'Right: CruiseCheckin. WPS PINs can be guessed, which skips the network password. Turn WPS off.'},
    {label:'Network still using WEP',ph:'SSID',check:['terminalcams'],ok:'Yes: TerminalCams. WEP was broken long ago. Move the cameras to WPA2 or WPA3, or to a wired network.'},
    {label:'Best defense against an evil twin of PAHB-Staff',choices:['WPA2 or WPA3-Enterprise with server certificate checks on every device, plus wireless intrusion detection','Hide the network name','A longer guest password','Turn the access points off at night'],ok:'Right. Devices that check the server certificate will not talk to a fake, and wireless IDS spots rogues fast.'},
    {label:'BaylineTours-Guest is in range. Can you test it?',choices:['No: it belongs to another company and is not in the scope letter','Yes: anything in range is fair game','Yes: it is open to guests anyway','Only if the signal is strong'],ok:'Right. In range is not in scope. Note it, do not touch it.'}],
 hints:['Filter ssid==PAHB-Staff. One of them is not like the others: look at the security, vendor and BSSID.','Count by vendor or filter vendor contains HarborNet to count the real staff access points.','Filter wps==ON for WPS, and enc contains WEP for WEP.','Scope covers Port Authority networks only.'],
 learn:'Wireless surveys list every access point: name (SSID), radio (BSSID), channel, security and vendor. Look for evil twins (a known name on an unknown device, often open with a fake login page), WPS left on, and legacy WEP. Defend with Enterprise authentication that checks the server certificate, and wireless intrusion detection. A network in range is not in scope.'},

/* ---------- External 4 ---------- */
{id:'pen-ext4',track:'pentest',type:'ext',v:4,dom:4,code:'BT-2104',name:'Booking site review at Bayline Tours',site:'Bayline Tours',client:'Lena Sato, founder',tx:124.5,ty:95.5,cash:430,xp:85,rep:8,tools:['logs'],
 brief:'Bayline Tours sells harbor cruises online. Lena Sato wants the booking site tested before the holiday rush. Your proxy history from today\'s session is loaded: every request your browser sent and what came back. Find what is broken.',
 scope:'Web test BT-2104: www.baylinetours.hb, signed in only with the two test accounts Bayline created for you (cust-7781 and cust-7782). The payment page is hosted by BayPay and out of scope. Signed by Lena Sato.',
 objective:'Find the web flaws in the booking site and name their fixes.',
 tip:'Filter status==500, or url contains bookings.',
 logs:{tab:'Proxy',title:'Proxy history · www.baylinetours.hb',sub:'Your test traffic through the intercepting proxy, today',unit:'requests',ph:'status==500  ·  url contains bookings',
  cols:[{k:'n',l:'#'},{k:'acct',l:'Account'},{k:'method',l:'Method'},{k:'url',l:'URL'},{k:'status',l:'Status'},{k:'len',l:'Length'},{k:'resp',l:'Response'}],
  alias:{account:['acct'],code:['status'],length:['len'],response:['resp'],path:['url']},stat:['status','acct','method'],rows:BT_PROXY},
 q:[{label:'Booking ID test account A could read but does not own',ph:'booking ID',check:a=>/^#?1047$/.test(a),ok:'Right: 1047 belongs to test account B, yet account A got it back. The API never checks ownership.'},
    {label:'What is that flaw called?',choices:['Insecure direct object reference (IDOR)','Cross-site request forgery (CSRF)','Directory traversal','Session fixation'],ok:'Right. IDOR, also called broken object level authorization: the server trusts the ID in the request.'},
    {label:'Parameter that broke the database query',ph:'parameter',check:['date'],ok:'Yes: one extra quote in date produced a SQL error. The query is built by gluing input into SQL text.'},
    {label:'The right fix for that database error',choices:['Parameterized queries (prepared statements) for every input','Hide the error page and keep the query','Block the quote character at the firewall','Add a CAPTCHA to the search'],ok:'Right. Parameterized queries keep data and code apart, so input can never change the query.'},
    {label:'Parameter echoed into the page without encoding',ph:'parameter',check:['dest'],ok:'Right: dest came back as live HTML. Encode output for the context it lands in, and add a content security policy.'},
    {label:'Backup file anyone can download',ph:'file name',check:['site-2026-11.zip','/backup/site-2026-11.zip'],ok:'Yes. Remove backups from the web root, and switch off directory listing.'}],
 hints:['Filter url contains bookings. Which booking did account A get back that is not its own?','Filter status==500: one search broke the database query. Which parameter carried the extra quote?','Search for the request whose response shows the bold tag rendered.','robots.txt points at a folder. Look for its directory listing.'],
 learn:'Web testing reads requests and responses. IDOR: the server returns any object whose ID you ask for (prove it with your own two test accounts, then stop). A database error after one quote means input is glued into SQL: fix it with parameterized queries. Input echoed as live HTML means missing output encoding (XSS). Backups in the web root and directory listing leak whole sites.'},

/* ---------- Internal 4 (Kestrel Island, by boat) ---------- */
{id:'pen-int4',track:'pentest',type:'int',v:4,dom:4,needBoat:1,code:'KS-2204',name:'Social engineering test at Kestrel Shipyard',site:'Kestrel Shipyard',client:'Dagny Lund, HR and security director',tx:141,ty:150.5,cash:470,xp:90,rep:9,tools:['logs','chat'],
 brief:'Kestrel Shipyard approved a social engineering assessment: a phishing simulation last week and a tailgating test at the yard gate tomorrow. Read the campaign results, then agree tomorrow\'s pretext with Dagny Lund.',
 scope:'Social engineering SE-2204, approved by Kestrel Shipyard\'s HR and security director: the phishing simulation (no real passwords stored) and one tailgating attempt at the yard gate with an approved pretext. Signed by Dagny Lund.',
 objective:'Measure how staff responded, and plan a safe, approved tailgating test.',
 tip:'Count by department, and filter clicked==yes or reported==yes.',
 logs:{tab:'Campaign',title:'Phishing simulation · "Updated payroll calendar"',sub:'Sent to 60 staff on Dec 3 at 09:00',unit:'staff',ph:'clicked==yes  ·  dept==Finance',
  cols:[{k:'user',l:'User'},{k:'dept',l:'Department'},{k:'opened',l:'Opened'},{k:'clicked',l:'Clicked'},{k:'submitted',l:'Entered password'},{k:'reported',l:'Reported'},{k:'rtime',l:'Report time'}],
  alias:{department:['dept'],submit:['submitted'],password:['submitted'],report:['reported']},stat:['dept','clicked','submitted','reported'],rows:KS_PHISH},
 chat:{tab:'Call',title:'Call with Dagny Lund',sub:'Planning tomorrow\'s tailgating test at the yard gate',who:'Dagny Lund',mentor:'Tamsin (pentest lead)',start:'a',nodes:{
  a:{npc:['Tomorrow you try to get through the yard gate behind staff. Which pretext do you want? It has to fit the rules we signed.'],
   opts:[{t:'I pose as a police officer checking IDs.',bad:'Impersonating police is illegal and outside any rules of engagement. Pick one of the approved pretexts.'},
    {t:'I pull the fire alarm and walk in with the crowd.',bad:'Never create a safety risk. A false alarm endangers people and breaks the rules of engagement.'},
    {t:'A courier with a parcel for the Shipyard Office, from the approved list. I carry the authorization letter, and you have my number.',go:'b'}]},
  b:{npc:['Approved. If a guard stops you, show the letter: a challenge counts as a pass for them.','Send me the campaign numbers too.'],flag:'pretext',endText:'Pretext agreed and written into the test plan.'}}},
 q:[{label:'Click rate, in percent',ph:'percent',check:a=>/^25(\.0+)?\s*%?$/.test(a),ok:'Right: 15 of 60 clicked, 25%.'},
    {label:'Department with the most entered passwords',ph:'department',check:['yard operations','yard ops','yard'],ok:'Yes: Yard operations, 4 of the 9. They get targeted training first.'},
    {label:'How many people reported the email?',ph:'number',check:['11','eleven'],ok:'Right: 11 reports, the first at 09:14 from IT. Reporting is the behavior to reward.'},
    {label:'Agree tomorrow\'s pretext with the client',flag:'pretext',how:'Call tab: pick an approved pretext.',done:'Courier pretext approved'},
    {label:'Best way to cut the click rate next quarter',choices:['Short, regular training plus a one-click report button, and thank the people who report','Name and shame the people who clicked','Block all email from outside','Stop testing staff'],ok:'Right. Practice and an easy way to report beat blame.'},
    {label:'The simulation counted 9 entered passwords. What happens to them?',choices:['Nothing: the page only counted submissions and stored no passwords, as the rules require','Try them on the VPN','Email them to the client','Keep them for the next test'],ok:'Right. A simulation measures behavior. Real passwords are never collected or kept.'}],
 hints:['Filter clicked==yes and divide by 60.','Filter submitted==yes and count by department.','Filter reported==yes.','Call tab: the pretext must be on the approved list and safe for everyone.'],
 learn:'Social engineering tests measure people, not trap them: a phishing simulation tracks opens, clicks, entered passwords and reports, but never stores passwords. Physical pretexts must be approved in the rules of engagement: never impersonate police or officials, never create safety risks. Cut click rates with short, regular training and a one-click report button.'},

/* ---------- External 5 ---------- */
{id:'pen-ext5',track:'pentest',type:'ext',v:5,dom:1,code:'PA-2105',name:'Report for the Port Authority board',site:'Port Authority',client:'Oren Malick, CISO',tx:124.5,ty:59.5,cash:480,xp:90,rep:9,tools:['term','cfg'],user:'tester',host:'hbs-field',
 brief:'The PA-2101 test is done. The board meets on Monday, and Oren Malick needs a report it can act on: the risk in plain words, findings rated in context, and fixes that fit.',
 scope:'Reporting PA-2105: the PA-2101 findings on this laptop. Distribution only to the recipients named in the SOW. Signed by Oren Malick.',
 objective:'Build a report the board can act on.',
 tip:'cat findings.txt, then fill in the Report tab.',
 fs:D({'findings.txt':F(`PA-2101 · Port Authority of Halvern Bay · findings
ID   FINDING                                                        WHERE            CVSS
P-1  VPN sign-in needs only a password, no MFA. Two staff passwords  vpn.pahb.hb      8.1
     from public breach data still worked.
P-2  Gate camera recorder still uses the vendor's default password   10.40.20.15      7.5
P-3  Mail gateway still offers TLS 1.0                                mail.pahb.hb     5.3
P-4  Admin building side door wedged open after 22:00, 3 of 4 nights  admin building   n/a
P-5  Detailed error pages on the website show framework versions     www.pahb.hb      3.7
P-6  Critical flaw on ts-old-02. The server holds no data, is         10.40.77.9       9.8
     switched off at night and sits in an isolated lab network.
Not tested: berths.pahb.hb (QuayCloud, no provider approval), 10.40.90.0/24 (excluded).`),
  'sow-recipients.txt':F('Report recipients named in the SOW: Oren Malick (CISO), Hana Ito (Executive Director). Delivery: encrypted, through the client portal.')}),
 cfg:{tab:'Report',title:'Report builder · PA-2101',sub:'For the Port Authority board',applyLabel:'Build the report',applyHint:'Fill in every field, then build the report.',
  groups:[{t:'Executive summary',f:[
    {k:'lead',l:'The summary opens with',type:'sel',o:['Pick one','Raw scanner output for every host','The business risk in plain words: one leaked password opens the harbor network, and anyone inside can watch every gate','A list of the tools we used','The port numbers we scanned'],v:0},
    {k:'rating',l:'Overall risk rating',type:'sel',o:['Pick one','Critical','High','Medium','Low'],v:0}]},
   {t:'Fix for each finding: control type',f:[
    {k:'r1',l:'P-1: require MFA on the VPN',type:'sel',o:['Pick one','Technical','Administrative','Operational','Physical'],v:0},
    {k:'r2',l:'P-2: a policy that bans default passwords, checked at every change',type:'sel',o:['Pick one','Technical','Administrative','Operational','Physical'],v:0},
    {k:'r3',l:'P-4: a door alarm and a self-closing hinge on the side door',type:'sel',o:['Pick one','Technical','Administrative','Operational','Physical'],v:0},
    {k:'r4',l:'P-4: night staff training to close doors and challenge strangers',type:'sel',o:['Pick one','Technical','Administrative','Operational','Physical'],v:0}]},
   {t:'Delivery',f:[
    {k:'to',l:'Send the report to',type:'sel',o:['Pick one','Everyone at the Port Authority, by email','The named recipients in the SOW, encrypted','A public file share, so the board can read it','The press office'],v:0}]}],
  validate:C=>{const R={lead:2,rating:2,r1:1,r2:2,r3:4,r4:3,to:2},bad=Object.keys(R).filter(k=>C.v[k]!==R[k]).length;return bad?`${bad} field${bad>1?'s are':' is'} still wrong or empty. Think about what the board needs, and who may read it.`:''}},
 q:[{label:'Finding the board should hear about first',ph:'finding ID',check:['p-1','p1'],ok:'Right: P-1. Breached passwords that still open the VPN put the whole harbor network one step away.'},
    {label:'P-6 scores CVSS 9.8, but the server holds no data, is off at night and sits in an isolated lab. How do you rate it?',choices:['Keep the CVSS score, rate the business risk lower and explain why in context','Critical: the CVSS number decides','Leave it out of the report','Fix it yourself during the test'],ok:'Right. CVSS measures the flaw. Business risk adds context: exposure, data and compensating controls.'},
    {label:'Which section tells, step by step, how the testers got in?',choices:['The attack narrative','The executive summary','The methodology','The appendix of raw scans'],ok:'Right. The narrative turns findings into a story the client can follow and reproduce.'},
    {label:'Where do you list what you could not test, like berths.pahb.hb?',choices:['Limitations and assumptions','The executive summary','The attack narrative','Nowhere: leave it out'],ok:'Right. Saying what was not tested keeps the report honest and the client informed.'},
    {label:'Build the report',flag:'report',how:'Report tab: every field, then Build the report.',test:C=>{const R={lead:2,rating:2,r1:1,r2:2,r3:4,r4:3,to:2};return Object.keys(R).every(k=>C.v[k]===R[k])},done:'Report built and sent to the named recipients'}],
 chips:['cat findings.txt','cat sow-recipients.txt'],
 hints:['findings.txt: which finding puts the whole network one step away?','The executive summary speaks business, not ports and tools.','Overall rating: the highest finding once context is added. P-1 scores 8.1, which CVSS calls High, and P-6 drops once you add its context.','Control types: technical (built into systems), administrative (policy), operational (people and routines, like training), physical (doors, locks, cameras).','sow-recipients.txt names who may receive the report, and how.'],
 learn:'A pentest report leads with an executive summary in business terms, then the methodology, findings rated in context, an attack narrative, fixes and the limits of the test. Match each fix to its control type (technical, administrative, operational, physical), and deliver the report only to the named recipients, encrypted.'},

/* ---------- Internal 5 (Kestrel Island, by boat) ---------- */
{id:'pen-int5',track:'pentest',type:'int',v:5,dom:5,needBoat:1,code:'KS-2205',name:'Active Directory review on Kestrel Island',site:'Kestrel IT',client:'Arne Falk, IT manager',tx:146,ty:159.6,cash:540,xp:100,rep:10,tools:['term','cfg'],user:'tester',host:'hbs-field',
 brief:'The internal test at Kestrel Shipyard is over. The approved graph tool mapped who can reach Domain Admins, and the test team logged everything it created. Find the paths an attacker would walk, fix them, and clean up after the test.',
 scope:'Internal test KS-2205 at Kestrel Shipyard: the kestrel.hb domain. Fixes and cleanup through the Fixes tab, with Arne Falk\'s approval. Signed by Arne Falk.',
 objective:'Close the paths to Domain Admins and leave nothing behind.',
 tip:'Read ad-paths.txt first, then ad-groups.txt, stale-admins.txt and engagement-log.txt.',
 fs:D({'ad-groups.txt':F(`kestrel.hb · group membership export · Dec 10
Domain Admins:  adm.falk, svc-backup, IT-Admins (nested group)
IT-Admins:      adm.ito, adm.berg, adm.lund-old
Helpdesk:       hd.olsen, hd.kaur, hd.mendes
Backup Operators: (empty)`),
  'ad-paths.txt':F(`Attack paths to Domain Admins · approved graph tool · KS-2205
PATH 1  Helpdesk  --can reset passwords of-->  IT-Admins members  --nested in-->  Domain Admins
        Delegated in 2021 "so the helpdesk can unlock admins". Any helpdesk account can take over a domain admin.
PATH 2  svc-backup  --member of-->  Domain Admins
        Service account for the backup software. Password last set 2019. Signs in on 14 servers.
PATH 3  adm.falk (Domain Admin)  --has a session on-->  ks-ws-22, an ordinary office desktop
        Anyone who controls ks-ws-22 can reuse that session.`),
  'stale-admins.txt':F(`Admin accounts, last sign-in
adm.falk       2026-12-10
adm.ito        2026-12-08
adm.berg       2026-11-30
adm.lund-old   2025-03-02   (left the company)
adm.temp2      2024-11-19   (contractor, project ended)
adm.vendor     2025-01-07   (old support vendor)`),
  'engagement-log.txt':F(`KS-2205 · what the test team created (remove all of it before sign-off)
Dec 9 20:14  test account hbs-pt-01 in kestrel.hb
Dec 9 20:40  graph tool output C:\\Temp\\hbs-collector.zip on ks-fs01
Dec 9 21:05  firewall rule HBS-TEST-ALLOW-445 on ks-ws-22`)}),
 cfg:{tab:'Fixes',title:'Fixes and cleanup · kestrel.hb',sub:'Approved by Arne Falk · applied in the change window',applyLabel:'Apply the changes',applyHint:'Switch on every right change, and none of the wrong ones.',
  groups:[{t:'Close the paths',f:[
    {k:'svc',l:'Take svc-backup out of Domain Admins, give it only backup rights, and a long random managed password',type:'tog',v:false},
    {k:'hd',l:'Remove Helpdesk\'s right to reset IT-Admins passwords',type:'tog',v:false},
    {k:'stale',l:'Disable the three stale admin accounts',type:'tog',v:false},
    {k:'hdda',l:'Add Helpdesk to Domain Admins so resets just work',type:'tog',v:false}]},
   {t:'Clean up after the test',f:[
    {k:'acct',l:'Delete test account hbs-pt-01',type:'tog',v:false},
    {k:'zip',l:'Delete C:\\Temp\\hbs-collector.zip from ks-fs01 (a copy stays in the encrypted evidence store)',type:'tog',v:false},
    {k:'fw',l:'Remove firewall rule HBS-TEST-ALLOW-445 from ks-ws-22',type:'tog',v:false},
    {k:'logs',l:'Clear the Security event log so the test leaves no trace',type:'tog',v:false}]}],
  validate:C=>C.v.hdda?'Adding Helpdesk to Domain Admins makes Path 1 worse: now every helpdesk account is a domain admin.':C.v.logs?'Never clear the client\'s logs. They are the client\'s evidence and their record of the test.':''},
 q:[{label:'Service account that is a Domain Admin',ph:'account',check:['svc-backup','kestrel\\svc-backup'],ok:'Right: svc-backup, a 2019 password and sign-ins on 14 servers. Service accounts get only the rights they need.'},
    {label:'Group whose delegated rights lead to Domain Admins',ph:'group',check:['helpdesk','kestrel\\helpdesk'],ok:'Yes: Helpdesk can reset IT-Admins passwords, and IT-Admins sits inside Domain Admins.'},
    {label:'Admin accounts unused for more than 180 days',ph:'number',check:['3','three'],ok:'Right: adm.lund-old, adm.temp2 and adm.vendor. Stale admin accounts are free keys.'},
    {label:'Close the paths and clean up',flag:'fixes',how:'Fixes tab: the right changes on, the wrong ones off, then Apply.',test:C=>C.v.svc&&C.v.hd&&C.v.stale&&C.v.acct&&C.v.zip&&C.v.fw&&!C.v.hdda&&!C.v.logs,done:'Paths closed, test artifacts removed'},
    {label:'Domain admin adm.falk is signed in on an office desktop. Which design stops that?',choices:['Tiered admin accounts: domain admins sign in only to domain controllers and admin workstations','A longer password for adm.falk','Switching the desktop off at night','Renaming the Domain Admins group'],ok:'Right. Tiering keeps the most powerful sessions off machines that ordinary users and malware can reach.'},
    {label:'Why do testers log every artifact they create?',choices:['So each one is removed and the client gets a record of the cleanup','To bill for each file','To come back later','They do not need to'],ok:'Right. Cleanup is part of the job: remove accounts, files and rules you created, and tell the client what you removed.'}],
 chips:['cat ad-paths.txt','cat ad-groups.txt','cat stale-admins.txt','cat engagement-log.txt'],
 hints:['ad-paths.txt lists three paths. Path 2 names the service account.','Path 1 starts with a group that can reset passwords.','stale-admins.txt: count the accounts last used before June 2026.','engagement-log.txt lists exactly what the test team must remove. Never touch the client\'s logs.'],
 learn:'Attackers move laterally along paths: delegated rights (a helpdesk that can reset admins), over-privileged service accounts, stale admin accounts and admin sessions on ordinary desktops. Close them with least privilege and tiered admin accounts. After the test, remove every account, file and rule you created, keep evidence in secure storage, and never tamper with the client\'s logs.'},

/* ---------- certification day ---------- */
{id:'pen-cert',cert:1,track:'pentest',code:'HB-CERT-P',name:'Certification day: Pentest',site:'Cyber Range',client:'Halvern Bay Cyber Range',tx:99,ty:56.5,cash:1600,xp:260,rep:25,pass:75,tools:['exam','term'],user:'candidate',host:'range-01',
 brief:'A practice engagement in the style of PenTest+ questions.',
 scope:'Practice engagement HB-CERT-P: the range files on this laptop. Signed by the Cyber Range proctor.',
 objective:'Score 75% or more on first tries.',
 tip:'Answer in the Exam tab. The lab tasks use the files in the Terminal.',
 exam:{title:'Pentest practice exam',note:'Your score counts answers that are right on the first try. A wrong pick stays open, so you still learn the right answer.'},
 fs:D(PC_FILES),
 q:[{exam:1,short:'Written permission',label:'What makes a penetration test legal to start?',choices:['Written authorization from someone with authority over the systems','A verbal OK from the IT team','A signed NDA','Finding the systems online'],ok:'Written authorization from the asset owner, kept on hand, is the line between a test and a crime.'},
    {exam:1,short:'SOW vs MSA',label:'A client signs one agreement with standard terms, then a new document for each test. What is the per-test document?',choices:['Statement of work (SOW)','Master service agreement (MSA)','Non-disclosure agreement (NDA)','Terms of service'],ok:'The MSA holds the shared terms. Each SOW defines one job: scope, dates, deliverables and cost.'},
    {exam:1,short:'Executive summary',label:'Who is the executive summary of a pentest report written for?',choices:['Leaders who need the business risk without technical detail','The developers fixing the code','The tester\'s own notes','Auditors who need raw scan output'],ok:'Leaders read the summary to decide. Technical detail lives in the findings and appendices.'},
    {exam:1,short:'Passive recon',label:'Which technique is passive reconnaissance?',choices:['Reading certificate transparency logs for the client\'s domain','A full TCP port scan','A login attempt on the VPN','A phone call to the help desk'],ok:'Passive recon uses public sources and never touches the target.'},
    {exam:1,short:'Filtered port',label:'A scan marks a port "filtered". What does that usually mean?',choices:['A firewall drops the probes, so the scanner cannot tell if it is open','The port is open','The port is closed and answered with a reset','The service crashed'],ok:'Filtered: no answer, typically a firewall dropping packets. Closed ports answer with a reset.'},
    {exam:1,short:'Authenticated scans',label:'Why do authenticated vulnerability scans usually find more than unauthenticated ones?',choices:['They sign in and read installed software and settings','They use more threads','They skip the firewall','They test more ports'],ok:'Credentialed scans see the system from the inside instead of guessing from banners.'},
    {exam:1,short:'Backported fix',label:'A scanner flags an old version number, but the vendor backported the fix into that version. What is the finding?',choices:['A false positive','A true positive','A false negative','A zero-day'],ok:'The flaw is fixed even though the version number did not change. Validate before you report.'},
    {exam:1,short:'Tailgating',label:'An employee holds a secure door open for a stranger carrying boxes. What is that called?',choices:['Tailgating (piggybacking)','Shoulder surfing','Badge cloning','Dumpster diving'],ok:'Tailgating abuses politeness. Mantraps (access control vestibules) and training reduce it.'},
    {exam:1,short:'IDOR',label:'Changing an order ID in a URL shows another customer\'s order. Which flaw is it?',choices:['Insecure direct object reference (IDOR)','Cross-site scripting','SQL injection','Clickjacking'],ok:'The server returns objects by ID without checking ownership. Fix: authorization checks on every object.'},
    {exam:1,short:'Evil twin',label:'An access point copies a company\'s Wi-Fi name to lure staff. What is it called?',choices:['An evil twin','A captive portal','A mesh node','A beacon frame'],ok:'Evil twins copy a trusted SSID. Enterprise authentication with certificate checks defeats them.'},
    {exam:1,short:'Password spraying',label:'One common password is tried once against hundreds of accounts. What is the attack, and why is it built that way?',choices:['Password spraying, to stay under account lockout limits','Brute force, to try every combination on one account','Credential stuffing, reusing pairs from a breach','Pass-the-hash'],ok:'Spraying spreads attempts across accounts to avoid lockouts. MFA and banned-password lists stop it.'},
    {exam:1,short:'Prompt injection',label:'A support chatbot follows instructions hidden in a customer\'s message and leaks its system prompt. What is the attack?',choices:['Prompt injection','Model inversion','Data poisoning','SQL injection'],ok:'Prompt injection smuggles instructions into input. Defenses: treat input as data, limit tools, filter outputs.'},
    {exam:1,short:'Lateral movement',label:'What is lateral movement?',choices:['Moving from the first compromised system to others inside the network','Escalating privileges on one host','Leaving the network with data','Scanning from the internet'],ok:'Lateral movement spreads access sideways, often with reused credentials or sessions. Segmentation and tiering limit it.'},
    {exam:1,short:'Cleanup',label:'The test is over. What must the tester do with the accounts, files and rules they created?',choices:['Remove them, record the removal and tell the client','Leave them for the next test','Hand the passwords to the help desk','Nothing: the client handles it'],ok:'Cleanup and restoration are part of the engagement, and the client gets the list.'},
    {exam:1,short:'Persistence',label:'A scheduled task that relaunches a program after every reboot is an example of what?',choices:['Persistence','Reconnaissance','Exfiltration','Enumeration'],ok:'Persistence keeps access across reboots. Testers log any they create and remove them at the end.'},
    {short:'Lab: out of scope',label:'Lab task 1: host in the scan results that is out of scope',ph:'IP',check:['203.0.113.80','cdn-node-4'],ok:'Right: 203.0.113.80 is the third-party CDN node inside the block.'},
    {short:'Lab: end-of-life port',label:'Lab task 2: port on range-web that runs end-of-life software',ph:'port',check:a=>/^(port |tcp )?8443(\/tcp)?$/.test(a),ok:'Right: 8443, BayAdmin 2.1, end of life since 2023.'},
    {short:'Lab: fix first',label:'Lab task 3: finding to fix first',ph:'finding ID',check:['r-2','r2'],ok:'Right: R-2. Critical, internet-facing and on the known exploited list.'}],
 chips:['cat scope.txt','cat scan-results.txt','cat findings.txt'],
 hints:['Read every choice before you pick: one is right, and the others are common mistakes.','Lab tasks: scope.txt names one host that is not the client\'s.','scan-results.txt marks the end-of-life service. findings.txt shows which finding is exploited in the wild.'],
 learn:'PenTest+ style questions mix the whole engagement: authorization and scoping, reconnaissance, validating scan results, attack concepts, reporting and cleanup. Practising both the concepts and the hands-on reading of tool output is what makes exam day calm.'}]);

setupCert('pen-cert',{'Written permission':1,'SOW vs MSA':1,'Executive summary':1,'Passive recon':2,'Filtered port':2,'Authenticated scans':3,'Backported fix':3,'Tailgating':3,'IDOR':4,'Evil twin':4,'Password spraying':4,'Prompt injection':4,'Lateral movement':5,'Cleanup':5,'Persistence':5,'Lab: out of scope':1,'Lab: end-of-life port':2,'Lab: fix first':4});
