'use strict';
/* SOC lessons, weighted by CySA+ CS0-004 (34/26/24/16).
   20 lessons + the 10 contracts = 30 units: domain 1: 10 (5 contracts + 5 lessons), domain 2: 8 lessons,
   domain 3: 7 (5 contracts + 2 lessons), domain 4: 5 lessons. Everything is fictional and simulated. */

/* ---------- lab data ---------- */
const SOC_CONN=(()=>{let s=7331;const r=()=>(s=(s*16807)%2147483647)/2147483647,ev=[],t0=9*3600;
 const fmt=t=>[Math.floor(t/3600),Math.floor(t%3600/60),Math.floor(t%60)].map(x=>String(x).padStart(2,'0')).join(':');
 for(let t=t0+12;t<t0+1800;t+=59.5+r())ev.push([t,'10.70.3.44','198.51.100.23',443,'tcp',312+Math.floor(r()*6),1120+Math.floor(r()*30)]);
 const web=[['10.70.3.21','192.0.2.80'],['10.70.3.21','203.0.113.15'],['10.70.3.30','192.0.2.80'],['10.70.3.30','198.51.100.120'],['10.70.3.52','203.0.113.15']];
 for(let i=0;i<40;i++){const [a,b]=web[Math.floor(r()*web.length)];ev.push([t0+r()*1800,a,b,443,'tcp',400+Math.floor(r()*4000),2000+Math.floor(r()*90000)])}
 for(const h of ['10.70.3.21','10.70.3.30','10.70.3.44','10.70.3.52'])for(let i=0;i<8;i++)ev.push([t0+r()*1800,h,'10.70.0.10',53,'udp',60+Math.floor(r()*20),90+Math.floor(r()*60)]);
 ev.push([t0+1310,'10.70.3.52','10.70.3.30',445,'tcp',1820,3400]);
 ev.sort((a,b)=>a[0]-b[0]);
 return '#ts       src          dst             dport proto bytes_out bytes_in\n'+ev.map(e=>`${fmt(e[0])}  ${e[1].padEnd(11)}  ${e[2].padEnd(14)}  ${String(e[3]).padEnd(5)} ${e[4]}   ${String(e[5]).padStart(6)}  ${String(e[6]).padStart(7)}`).join('\n')+'\n'})();
const SOC_XLSM='invoice_8812.xlsm (fictional sample)';
const SOC_WEB=(()=>{const R=[],N=(t,src,user,m,p,st,b)=>R.push({time:t,src,user,method:m,path:p,status:st,bytes:b});
 const pages=['/','/products/boots','/products/jackets','/cart','/search?q=wool+socks','/products/tents','/checkout','/account/orders'];let s=99;const r=()=>(s=(s*16807)%2147483647)/2147483647;
 for(let i=0;i<26;i++){const m=8*60+Math.floor(r()*120),p=pages[Math.floor(r()*pages.length)];N(`${String(Math.floor(m/60)).padStart(2,'0')}:${String(m%60).padStart(2,'0')}`,['192.0.2.31','198.51.100.75','192.0.2.58','203.0.113.20'][Math.floor(r()*4)],p.startsWith('/account')||p==='/checkout'?['j.ellis','p.ward','s.okoro'][Math.floor(r()*3)]:'-','GET',p,200,2000+Math.floor(r()*30000))}
 const A='203.0.113.66';
 N('09:12',A,'-','GET','/search?q=%27%20OR%20%271%27%3D%271',500,612);
 N('09:13',A,'-','GET','/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E',200,8410);
 N('09:15',A,'-','GET','/download?file=../../../../etc/passwd',200,1834);
 N('09:16',A,'-','GET','/fetch?url=http://169.254.169.254/latest/meta-data/',403,210);
 N('09:18',A,'-','GET','/tools/ping?host=127.0.0.1;cat%20/etc/passwd',400,188);
 for(let i=1041;i<=1049;i++)N(`09:${20+i-1041}`,'198.51.100.44','c.rowe','GET',`/api/orders/${i}`,200,1400+((i*37)%300));
 N('09:31','198.51.100.44','c.rowe','GET','/account/orders',200,5200);
 return R.sort((a,b)=>a.time.localeCompare(b.time))})();

addLessonSet([
/* ---------- Domain 1: Security Operations (34%) ---------- */
{id:'soc-l01',track:'soc',dom:1,obj:'1.1',name:'Logs, time sync and architecture',
 objective:'Line up a VPN log, a Windows log and a proxy log that use different clocks, and fix the one that is off.',
 tip:'Start with ntp-status.txt, then read the three logs in logs/.',
 study:{key:[
  `Log ingestion brings every source into one platform (a SIEM or log lake), parsed into fields. Set logging levels so security events are kept: a source that only logs errors will miss successful logins. Time synchronization (NTP) puts every source on one clock. Store and compare in UTC; convert only for display.`,
  `Architecture decides what you can see: on-premises, cloud and hybrid networks; segmentation; zero trust; SASE (networking and security delivered from the cloud); software-defined networking. Serverless, virtual machines and containers each log differently. IAM (MFA, SSO, federation, PAM, CASB) and encryption (PKI, TLS inspection) set which events and content you can inspect, and DLP watches sensitive data such as PII and cardholder data.`,
  `Windows basics for analysts: in the Security log, event 4624 is a successful logon, 4625 a failed logon, 4688 a new process and 1102 the audit log being cleared. Logon type 2 is at the keyboard, 3 is over the network (such as a file share) and 10 is Remote Desktop.`],
  walk:{t:'Walkthrough: line up two clocks',steps:[
   ['The firewall logs in UTC. The Windows server logs local time, UTC-6.','grep 10.70.9.4 fw.log','2026-12-09T03:05:10Z allow 10.70.9.4 -> 192.0.2.80:443'],
   ['Convert to local time: 03:05 UTC minus 6 hours, which crosses midnight.','calc 3-6+24','21'],
   ['So the firewall line is 21:05 local on Dec 8. The server event logged at 21:05 is the same moment.','',''],
   ['A host without NTP needs its known offset added back before you compare it.','','']]},
  tips:['Compare in UTC. Halvern Bay local time in December is UTC-6.','4624 success, 4625 failure, 4688 new process, 1102 log cleared.','Logon type 10 = Remote Desktop. Type 3 = network.','"Errors only" logging is a visibility gap.'],
  terms:[['NTP','Network Time Protocol: keeps clocks in sync.'],['SASE','Secure access service edge: networking and security delivered from the cloud.'],['CASB','Cloud access security broker: visibility and control over cloud app use.'],['Log ingestion','Collecting and parsing logs into a central platform.']]},
 files:{'ntp-status.txt':F(`host        time source    status             offset
vpn-gw01    ntp.hbs.hb     synchronized       +0.002 s
fs-01       ntp.hbs.hb     synchronized       -0.010 s
proxy-01    (none)         NOT synchronized   clock is 7 min 0 s behind
`),logs:D({'vpn.log':F(`# vpn-gw01 · times in UTC (ISO 8601)
2026-12-09T01:58:40Z login ok   user=j.amari   src=198.51.100.17 mfa=app
2026-12-09T02:14:07Z login ok   user=d.ferris  src=203.0.113.71  mfa=push-approved
2026-12-09T02:14:09Z assign     user=d.ferris  ip=10.70.8.3
2026-12-09T02:40:51Z logout     user=j.amari
`),'fs01-security.csv':F(`# FS-01 Security log export · local time (UTC-06:00)
TimeCreated,EventID,Account,LogonType,Source,Message
12/08/2026 19:59:02,4624,j.amari,3,10.70.8.2,An account was successfully logged on
12/08/2026 20:13:50,4625,d.ferris,10,10.70.8.3,An account failed to log on
12/08/2026 20:14:31,4624,d.ferris,10,10.70.8.3,An account was successfully logged on
12/08/2026 20:15:40,4688,d.ferris,,FS-01,A new process has been created: robocopy.exe D:\\finance C:\\tmp\\f /E
`),'proxy.log':F(`# proxy-01 · local time from its own clock
Dec 08 20:02:31 10.70.8.2 GET https://intranet.halvernmutual.hb/ 200
Dec 08 20:09:44 10.70.8.3 GET https://filedrop.hb/ 200
Dec 08 20:10:12 10.70.8.3 POST https://filedrop.hb/upload 200 bytes=48211337
Dec 08 20:31:05 10.70.8.2 GET https://intranet.halvernmutual.hb/news 200
`)})},
 chips:['cat ntp-status.txt','cat logs/vpn.log','cat logs/fs01-security.csv','grep 10.70.8.3 logs/proxy.log','calc '],
 q:[{label:'Local time (UTC-6) of the d.ferris VPN login',ph:'hh:mm',check:['20:14','20:14:07','8:14 pm','8:14pm','20:14 local'],ok:'Right: 02:14 UTC on Dec 9 is 20:14 local on Dec 8.'},
    {label:'Logon type of d.ferris\'s successful logon on FS-01',ph:'number',check:['10','type 10','logon type 10'],ok:'Right: type 10 is Remote Desktop, through the VPN address 10.70.8.3.'},
    {label:'Host whose clock is not synchronized',ph:'host',check:['proxy-01','proxy01'],ok:'Right. Its times look earlier than the VPN login, which is impossible until you correct them.'},
    {label:'Corrected local time of the upload in proxy.log',ph:'hh:mm:ss',check:['20:17:12','20:17'],ok:'Right: 20:10:12 plus 7 minutes is 20:17:12, after the robocopy at 20:15:40. Login, copy, upload: the order now makes sense.'}],
 chk:[
  {s:'Why NTP',label:'Why must every log source use NTP?',choices:['So events from different systems can be put in the right order','To encrypt the logs','To compress the logs','To stop log tampering'],ok:'Right. Without one clock, timelines across systems are guesswork.'},
  {s:'Event 4625',label:'Which Windows Security event ID records a failed logon?',choices:['4625','4624','4688','1102'],ok:'Right. 4624 is a success, 4688 a new process and 1102 the audit log being cleared.'},
  {s:'SASE',label:'Which architecture delivers networking and security (web gateway, CASB, zero trust access, firewall) as one cloud service?',choices:['SASE','SDN','VLAN','DMZ'],ok:'Right. Secure access service edge.'},
  {s:'Logging level',label:'A log source is set to record errors only. What is the risk?',choices:['Security events such as successful logins are not recorded','The logs become too large','The SIEM crashes','Time stamps are wrong'],ok:'Right. Set levels so the events you need for detection are kept.'}],
 hints:['UTC-6: subtract 6 hours from the VPN time. 02:14 becomes 20:14 the day before.','The LogonType column of the 4624 line for d.ferris.','ntp-status.txt names the host that is not synchronized and how far behind it is. Add 7 minutes to its times.'],
 learn:'Ingest logs centrally, keep the security events, and sync every clock with NTP. Compare in UTC and correct unsynced sources by their offset. Know the Windows events (4624, 4625, 4688, 1102) and logon types (2, 3, 10), and how architecture choices change what you can see.'},

{id:'soc-l02',track:'soc',dom:1,obj:'1.2',name:'Network and host indicators',
 objective:'Find the workstation beaconing out every minute, where it goes, and what keeps it running.',
 tip:'conn.log has 30 minutes of connections. awk, sort and uniq -c find the busiest pairs.',
 study:{key:[
  `Network indicators: beaconing (regular call-outs, often with the same size), unusual bandwidth use, traffic spikes, activity on unexpected ports, irregular peer-to-peer traffic between workstations, rogue devices, and scans or sweeps.`,
  `Host indicators: unexpected processor, memory or disk use; unauthorized software or scheduled tasks; malicious processes; unauthorized changes or privileges; file system and registry changes; and data leaving the host. Application indicators: new accounts, unexpected output or outbound connections, service interruptions and odd entries in application logs.`,
  `Indicators get stronger in combination. A regular call-out to a rare destination, plus a new scheduled task, plus a process running from a user's AppData folder, together make a confident case.`],
  walk:{t:'Walkthrough: find the busiest pair',steps:[
   ['Print source and destination, count each pair, and sort by count.',"awk '{print $2, $3}' sample.log | sort | uniq -c | sort -rn",'     22 10.70.6.12 192.0.2.200\n      6 10.70.6.15 203.0.113.15\n      5 10.70.6.12 10.70.0.10'],
   ['Look at the times for the top pair.','grep 192.0.2.200 sample.log','10:00:04  10.70.6.12 ...\n10:05:03  10.70.6.12 ...\n10:10:05  10.70.6.12 ...'],
   ['Every 5 minutes, same size each time. That regularity is what beaconing looks like.','','']]},
  tips:['Beaconing: regular timing and similar sizes to one destination.','Workstation-to-workstation SMB can mean lateral movement.','A scheduled task running from AppData is a classic persistence sign.','Combine indicators before you call it.'],
  terms:[['Beaconing','Malware checking in with its server on a schedule.'],['Lateral movement','Moving from one compromised host to others.'],['Persistence','How malware survives reboots, such as a scheduled task.'],['Rogue device','A device on the network that nobody approved.']]},
 files:{'conn.log':F(SOC_CONN),'hosts.txt':F('10.70.3.21  WS-21   m.ito\n10.70.3.30  WS-30   l.vance\n10.70.3.44  WS-44   d.park\n10.70.3.52  WS-52   s.hale\n10.70.0.10  DNS-01  (server)\n'),
  'schtasks-ws44.txt':F(`Folder: \\
TaskName                       Next Run Time   Status   Run As    Task To Run
HBS Patch Agent                12/09 10:00     Ready    SYSTEM    C:\\Program Files\\HBS\\patchagent.exe --check
SyncHelper                     12/09 09:31     Running  d.park    C:\\Users\\d.park\\AppData\\Roaming\\SyncHelper\\synchelper.exe -q
Folder: \\Microsoft\\Windows\\Defrag
ScheduledDefrag                12/14 01:00     Ready    SYSTEM    %windir%\\system32\\defrag.exe -c -h -o
`)},
 chips:['head conn.log',"awk '{print $2, $3}' conn.log | sort | uniq -c | sort -rn",'grep 198.51.100.23 conn.log','cat hosts.txt','cat schtasks-ws44.txt'],
 q:[{label:'Internal IP of the beaconing workstation',ph:'IP address',check:['10.70.3.44','ws-44'],ok:'Right: WS-44, d.park\'s PC.'},
    {label:'Server it beacons to',ph:'IP address',check:['198.51.100.23'],ok:'Right. Rare destination, regular timing, same size each time.'},
    {label:'Beacon interval, in seconds',ph:'seconds',check:a=>/^(60|60 ?s|60 seconds|1 ?min(ute)?|about 60|~60)$/.test(a),ok:'Right: about every 60 seconds.'},
    {label:'Scheduled task that keeps it running',ph:'task name',check:['synchelper','synchelper.exe','\\synchelper'],ok:'Right. It runs from d.park\'s AppData folder: a host indicator that matches the network one.'}],
 chk:[
  {s:'Beaconing',label:'Outbound connections leave a host every 60 seconds with nearly the same size. What does this suggest?',choices:['Command and control beaconing','A user browsing the web','A DNS misconfiguration','A port scan against the host'],ok:'Right. Humans are not that regular; malware is.'},
  {s:'Host indicator',label:'Which is a host-based indicator of compromise?',choices:["An unknown scheduled task running from a user's AppData folder",'High bandwidth on the internet link','A new device on the guest Wi-Fi','Many DNS queries from one subnet'],ok:'Right. The others are network-based indicators.'},
  {s:'Peer-to-peer',label:'Two workstations suddenly talk to each other over SMB, which they never did before. What might this be?',choices:['Lateral movement (irregular peer-to-peer traffic)','Beaconing','A rogue access point','Normal patching'],ok:'Right. Workstations rarely need to talk to each other directly.'},
  {s:'Exfiltration sign',label:'A workstation uploads 4 GB to an unknown cloud host at 3 AM. Which indicator is this?',choices:['Possible data exfiltration','Beaconing','Processor consumption','A false negative'],ok:'Right. Large, unusual-time uploads to new destinations need a look.'}],
 hints:["awk '{print $2, $3}' conn.log | sort | uniq -c | sort -rn shows the busiest source and destination pairs.",'grep the top destination and look at the time column.','hosts.txt maps the IP to WS-44. Its scheduled tasks are in schtasks-ws44.txt.'],
 learn:'Network indicators: beaconing, spikes, unexpected ports, peer-to-peer, rogue devices, scans. Host indicators: odd processes, scheduled tasks, file and registry changes, privilege changes. Count pairs to find beacons, then confirm on the host.'},

{id:'soc-l03',track:'soc',dom:1,obj:'1.3',name:'Analyst toolkit: captures, reputation, sandboxes, regex',
 objective:'Use a packet capture, a sandbox report and reputation lookups to work out what a phishing attachment did.',
 tip:'Read capture.txt, sandbox-report.txt and reputation.txt.',
 study:{key:[
  `Packet captures (tcpdump to record, Wireshark or tshark to read) show exactly what crossed the wire: DNS lookups, connections, and for clear-text protocols such as HTTP the requests themselves. Follow a stream to rebuild one conversation.`,
  `Reputation services score IPs, domains, URLs and file hashes. Treat a score as one data point: new infrastructure has little history, and shared hosting can make a clean site look bad. A sandbox runs a suspicious file in isolation and reports what it did: processes, files written, registry changes, network contacts.`,
  `Regular expressions let you search logs precisely. \\d matches a digit, {1,3} a count, . any character (so escape it as \\. when you mean a dot), ^ and $ anchor the start and end. File analysis tools add strings, hashes and metadata; email analysis checks headers, SPF, DKIM and DMARC, and embedded links.`],
  walk:{t:'Walkthrough: from capture to verdict',steps:[
   ['Find the HTTP requests in a capture.','grep HTTP lantern-capture.txt','14  2.31  10.50.0.21 -> 192.0.2.80  HTTP  GET /catalogue?page=2'],
   ['Check the destination\'s reputation and how new the domain is.','grep 192.0.2.80 reputation.txt','192.0.2.80  engines flagging: 0 of 70  first seen: 2019-03-02'],
   ['Clean, old and expected: the library\'s own catalogue site. Not every connection is an attack.','',''],
   ['A pattern for any IP in 192.0.2.0/24, with escaped dots (-E for extended regex):','grep -cE "192\\.0\\.2\\.[0-9]+" lantern-capture.txt','37']]},
  tips:['tcpdump captures; Wireshark analyzes.','Reputation is a clue, not proof.','Escape dots in regex: \\. means a real dot.','Sandboxes show behavior: processes, files, network.'],
  terms:[['Packet capture','A recording of network traffic, usually a .pcap file.'],['Sandbox','Isolated system for running suspicious files safely.'],['Reputation','A score for an IP, domain or hash from threat intel.'],['Regular expression','A pattern language for matching text.']]},
 files:{'capture.txt':F(`No.  Time      Source          Destination     Proto  Info
 1   0.000000  10.70.5.12      10.70.0.10      DNS    Standard query A files.dropvault.hb
 2   0.001820  10.70.0.10      10.70.5.12      DNS    Standard query response A files.dropvault.hb A 203.0.113.99
 3   0.004100  10.70.5.12      203.0.113.99    TCP    51544 -> 80 [SYN]
 4   0.031200  203.0.113.99    10.70.5.12      TCP    80 -> 51544 [SYN, ACK]
 5   0.031300  10.70.5.12      203.0.113.99    TCP    51544 -> 80 [ACK]
 6   0.031900  10.70.5.12      203.0.113.99    HTTP   POST /upload.php HTTP/1.1 (multipart/form-data: file="q4-ledger.zip", 4.2 MB)
 7   1.902000  203.0.113.99    10.70.5.12      HTTP   HTTP/1.1 200 OK
 8   2.100000  10.70.5.12      10.70.0.10      DNS    Standard query A cdn.syncpatch.hb
 9   2.101500  10.70.0.10      10.70.5.12      DNS    Standard query response A cdn.syncpatch.hb A 198.51.100.23
10   2.140000  10.70.5.12      198.51.100.23   TLSv1.3 Client Hello (SNI=cdn.syncpatch.hb)
`),'sandbox-report.txt':F(`HBS sandbox · detonation report · invoice_8812.xlsm
SHA-256: ${sha256hex(SOC_XLSM)}
Verdict: malicious (score 92 of 100)
Behavior:
  - EXCEL.EXE started powershell.exe -nop -w hidden -enc (encoded command)
  - powershell.exe resolved and connected to cdn.syncpatch.hb (198.51.100.23) on port 443
  - wrote C:\\Users\\Public\\svcupd.exe
  - created scheduled task "SyncHelper"
`),'reputation.txt':F(`Reputation lookups · Dec 9 10:05
203.0.113.99        engines flagging: 2 of 70    first seen: 2026-12-05   tags: file-sharing, newly-registered
cdn.syncpatch.hb    engines flagging: 41 of 70   first seen: 2026-11-28   tags: malware, command-and-control
files.dropvault.hb  domain registered 2026-12-04 (5 days ago)
`)},
 chips:['cat capture.txt','grep HTTP capture.txt','cat sandbox-report.txt','cat reputation.txt','grep -c "10\\.70\\.5\\.12" capture.txt'],
 q:[{label:'File name uploaded in the HTTP POST',ph:'file name',check:['q4-ledger.zip'],ok:'Right. HTTP is clear text, so the capture shows the upload itself.'},
    {label:'Domain the sandbox saw the attachment contact',ph:'domain',check:['cdn.syncpatch.hb'],ok:'Right. 41 of 70 engines flag it, and the capture shows the same host reaching it.'},
    {label:'Which pattern matches 203.0.113.99 but not 203x0y113z99?',choices:['203\\.0\\.113\\.[0-9]+','203.0.113.[0-9]+','203*0*113*99','.*'],ok:'Right. An unescaped dot matches any character, so only the escaped pattern is exact.'}],
 chk:[
  {s:'Why a sandbox',label:'Why detonate a suspicious attachment in a sandbox?',choices:['To watch what it does in isolation without risking real systems','To remove the malware from it','To make it run faster','To find the sender\'s home address'],ok:'Right. The report lists processes, files and network contacts.'},
  {s:'Read a capture',label:'Which tool reads a packet capture and can follow a TCP stream?',choices:['Wireshark','A vulnerability scanner','A password vault','A SOAR playbook'],ok:'Right. tcpdump records; Wireshark and tshark analyze.'},
  {s:'Reputation score',label:'An IP is flagged by 2 of 70 reputation engines. What should an analyst do?',choices:['Treat it as one clue and confirm with other evidence','Block the whole country','Ignore it, 2 is too few','Report it as confirmed malicious'],ok:'Right. New infrastructure often has few flags; look at behavior too.'},
  {s:'Regex digits',label:'In a regular expression, what does \\d{3} match?',choices:['Exactly three digits','Any three characters','The letter d three times','Three or more digits'],ok:'Right. \\d is a digit and {3} means exactly three.'}],
 hints:['grep HTTP capture.txt shows the POST and its file name.','sandbox-report.txt lists the network contacts.','An unescaped dot matches any character. Escape it as \\. to match a real dot.'],
 learn:'Captures show what crossed the wire, sandboxes show what a file does, and reputation adds context but not proof. Regex finds patterns precisely; escape dots when you mean dots.'},

{id:'soc-l04',track:'soc',dom:1,obj:'1.4',name:'Threat intelligence and hunting',
 objective:'Read an ISAC advisory, hunt for its indicators in the proxy log, and handle its TLP label correctly.',
 tip:'Read intel/hbsa-2026-071.txt, then grep the proxy log for each indicator.',
 study:{key:[
  `Threat intelligence sources are open (security blogs, government bulletins, CERTs, social media) or closed (paid feeds, industry ISACs, your own incident data). Judge intel on timeliness, relevancy and accuracy, and note the confidence the source gives each indicator.`,
  `Intel covers indicators of compromise (IPs, domains, hashes) and TTPs: the tactics, techniques and procedures attackers use, often mapped to MITRE ATT&CK. Indicators change fast; TTPs change slowly, so detections built on behavior last longer. Actors range from nation-state APTs and organized crime to hacktivists, unskilled attackers, insiders and supply chain compromises.`,
  `Threat hunting is proactive: start with a hypothesis ("if this campaign hit us, the proxy logs will show its domains"), search for evidence, and turn what you learn into new detections. Focus on business-critical assets and likely misconfigurations. The Traffic Light Protocol (TLP 2.0) says how far intel may be shared: RED (named recipients only), AMBER+STRICT (your organization only), AMBER (your organization and clients who need it), GREEN (your community), CLEAR (anyone).`],
  walk:{t:'Walkthrough: hunt one indicator',steps:[
   ['Hypothesis: a phishing campaign reported by the ISAC reached Lantern Library.','',''],
   ['Search the DNS log for the campaign domain.','grep bookclub-renewal.hb dns.log','(no matches)'],
   ['Search for the campaign IP too, since domains are easy to change.','grep 192.0.2.201 proxy.log','(no matches)'],
   ['No evidence found. Record the hunt, the data searched and the time range, then add a detection for the TTP.','','']]},
  tips:['IOCs are brittle; TTPs are durable.','ISACs share sector intel with members (closed source).','TLP:CLEAR is the only label for public sharing.','A hunt without a hypothesis is just browsing.'],
  terms:[['ISAC','Information sharing and analysis center for an industry.'],['TTP','Tactics, techniques and procedures: how an attacker operates.'],['TLP','Traffic Light Protocol: labels that limit how intel is shared.'],['Hypothesis','The testable idea that starts a threat hunt.']]},
 files:{intel:D({'hbsa-2026-071.txt':F(`TLP:AMBER+STRICT
HBS-ISAC advisory HBSA-2026-071 · Dec 8 2026
Campaign: "Tidal Ledger" (fictional) targeting logistics and finance firms
Confidence: high for domains, medium for IPs
TTPs (MITRE ATT&CK):
  T1566.001  Phishing: spearphishing attachment (.xlsm invoices)
  T1059.001  Command and scripting interpreter: PowerShell (-enc)
  T1053.005  Scheduled task/job: scheduled task ("SyncHelper")
  T1071.001  Application layer protocol: web protocols (HTTPS beacon about every 60 s)
Indicators:
  domain  cdn.syncpatch.hb
  domain  invoices-portal.hb
  ip      198.51.100.23
  ip      192.0.2.144
Suggested hunts: proxy and DNS logs for the domains and IPs; scheduled tasks named SyncHelper
`)}),'proxy.log':F(`# proxy-01 · Halvern Mutual · Dec 8 (UTC)
14:02:11 10.70.4.11 GET  https://intranet.halvernmutual.hb/ 200
14:05:40 10.70.4.18 GET  https://news.harbortimes.hb/markets 200
14:07:02 10.70.4.25 GET  https://www.portofhalvern.hb/schedules 200
14:09:58 10.70.4.18 GET  https://invoices-portal.hb/view?id=88213 200
14:10:01 10.70.4.18 GET  https://invoices-portal.hb/static/inv.js 200
14:12:30 10.70.4.11 POST https://mail.halvernmutual.hb/send 200
14:15:44 10.70.4.33 GET  https://weather.hb/halvern-bay 200
14:21:07 10.70.4.25 GET  https://supplier.tidelock.hb/orders 200
14:30:19 10.70.4.33 GET  https://intranet.halvernmutual.hb/hr 200
`)},
 chips:['cat intel/hbsa-2026-071.txt','grep syncpatch proxy.log','grep invoices-portal proxy.log','grep 198.51.100.23 proxy.log'],
 q:[{label:'Internal host that contacted an advisory indicator',ph:'IP address',check:['10.70.4.18'],ok:'Right. Next step: check that host for the TTPs too, such as a SyncHelper task.'},
    {label:'Indicator it contacted',ph:'domain',check:['invoices-portal.hb','https://invoices-portal.hb'],ok:'Right: a high-confidence domain from the advisory.'},
    {label:'May you forward the advisory to the client\'s outside IT vendor?',choices:['No: AMBER+STRICT stays inside your own organization','Yes: AMBER allows sharing with anyone','Yes: TLP only applies to email','No: only TLP:CLEAR may be stored'],ok:'Right. Share your findings in your own words, or ask the ISAC for a version you can pass on.'}],
 chk:[
  {s:'TLP:CLEAR',label:'Which TLP label allows unlimited public sharing?',choices:['TLP:CLEAR','TLP:GREEN','TLP:AMBER','TLP:RED'],ok:'Right. GREEN stays within the community; AMBER and RED are more limited.'},
  {s:'Closed-source intel',label:'Which is a closed-source intelligence source?',choices:['An industry ISAC feed for members','A government bulletin on a public website','A researcher\'s public blog','A public social media post'],ok:'Right. Membership or payment is what makes it closed.'},
  {s:'Hunting starts with',label:'A threat hunt should start with:',choices:['A hypothesis based on intel or known attacker behavior','Waiting for an alert','Reimaging every host','Turning off noisy logs'],ok:'Right. Hunting is proactive and hypothesis-driven.'},
  {s:'TTPs last longer',label:'Why are detections built on TTPs more durable than ones built on IP addresses?',choices:['Attackers change IPs easily but change techniques slowly','IPs are always encrypted','TTPs are shorter to type','IPs can not be logged'],ok:'Right. That is the idea behind the Pyramid of Pain.'}],
 hints:['The indicators are listed under "Indicators" in the advisory.','grep each domain and IP in proxy.log.','AMBER+STRICT means your organization only.'],
 learn:'Use open and closed intel sources, judged on timeliness, relevance, accuracy and confidence. Hunt from a hypothesis, search for IOCs and TTPs, and turn results into detections. Respect TLP labels when sharing.'},

{id:'soc-l05',track:'soc',dom:1,obj:'1.5, 1.6',name:'Automation, process improvement and AI in the SOC',
 objective:'Design the phishing playbook for the SOC: automate the repetitive steps, keep people on the decisions, and use AI safely.',
 tip:'Set each option in the Playbook tab, then press Apply config.',
 tools:['cfg'],
 study:{key:[
  `Good candidates for automation are repeatable tasks that need no human judgment: extracting indicators, enrichment lookups, sandboxing, ticket creation and evidence collection. Keep decisions with impact, such as deleting email from every mailbox or blocking a domain, behind an analyst's approval unless the playbook's confidence is very high.`,
  `SOAR tools orchestrate other tools through APIs, webhooks and plugins, and give analysts a single pane of glass. Standardize processes first: automating a messy process just makes mistakes faster. Measure the result, such as time saved per alert.`,
  `AI in the SOC can summarize cases, explain scripts and draft reports, but it can hallucinate and can be steered by prompt injection hidden in the data it reads, such as a phishing email. Keep a human in the loop for decisions, send it only data your policy allows (approved, in-tenant services, with customer data masked), and treat text inside evidence as data, never as instructions.`],
  walk:{t:'Worked example: one phishing report, end to end',steps:[
   ['A user presses Report phish. The playbook extracts the sender, links and attachments.','','Automated: no judgment needed'],
   ['It looks them up in threat intel and detonates the attachment in the sandbox.','','Automated: enrichment'],
   ['The analyst reads the enriched case and confirms it is malicious.','','Human decision'],
   ['With one approval, the playbook removes the email from all mailboxes and blocks the sender.','','Automated action, human approved']]},
  tips:['Automate the repeatable; keep humans on high-impact decisions.','Single pane of glass = one console over many tools.','AI output must be checked against the evidence.','Prompt injection can ride inside the emails you analyze.'],
  terms:[['SOAR','Security orchestration, automation and response.'],['Playbook','Defined steps for handling one type of event.'],['Enrichment','Adding context, such as reputation, to an alert.'],['Human in the loop','A person approves key decisions made with automation or AI.']]},
 cfg:{tab:'Playbook',title:'PB-PHISH-01 · reported phishing',sub:'Beacon Tower SOC · runs on every Report phish click',previewT:'Playbook',
  groups:[{t:'Automatic steps',f:[{k:'ext',l:'Extract sender, links, attachments and headers',type:'tog',v:false},{k:'enr',l:'Look them up in threat intel',type:'tog',v:false},{k:'sbx',l:'Detonate attachments in the sandbox',type:'tog',v:false},{k:'tkt',l:'Open a ticket with all results attached',type:'tog',v:false}]},
   {t:'Actions that change things',f:[{k:'purge',l:'Remove matching emails from all mailboxes',type:'sel',o:['Never','Automatically on every report','After an analyst confirms it is malicious'],v:1},{k:'block',l:'Block the sender domain',type:'sel',o:['Automatically on every report','After an analyst confirms it is malicious','Never'],v:0}]},
   {t:'AI assistant',f:[{k:'aisum',l:'Case summary',type:'sel',o:['Off','AI drafts it; the analyst checks it','AI writes it and closes the case'],v:2},{k:'aidata',l:'Data the AI may see',type:'sel',o:['Full emails and attachments, sent to a public chatbot','Approved in-tenant AI service, customer data masked'],v:0},
    {k:'aiinj',l:'Treat text inside reported emails as data, never as instructions',type:'tog',v:false}]}],
  preview:c=>`on report_phish:\n  ${c.v.ext?'extract iocs':'# extract: manual'}\n  ${c.v.enr?'enrich iocs':'# enrich: manual'}\n  ${c.v.sbx?'sandbox attachments':'# sandbox: manual'}\n  ${c.v.tkt?'create ticket':'# ticket: manual'}\n  purge: ${['never','auto','on analyst confirm'][c.v.purge]}\n  block sender: ${['auto','on analyst confirm','never'][c.v.block]}\n  ai summary: ${['off','draft for analyst','write and close'][c.v.aisum]}\n  ai data: ${c.v.aidata?'in-tenant, masked':'public chatbot, full content'}\n  ai treats email text as: ${c.v.aiinj?'data':'possible instructions'}`},
 q:[{label:'Repetitive steps automated: extract, enrich, sandbox, ticket',flag:'pauto',how:'Playbook: Automatic steps.',test:c=>c.v.ext&&c.v.enr&&c.v.sbx&&c.v.tkt,done:'Automated'},
    {label:'Mailbox purge and domain block only after an analyst confirms',flag:'pact',how:'Playbook: Actions that change things.',test:c=>c.v.purge===2&&c.v.block===1,done:'Human approved'},
    {label:'AI drafts the summary; a person decides',flag:'pai',how:'Playbook: AI assistant.',test:c=>c.v.aisum===1,done:'Human in the loop'},
    {label:'AI sees only approved, masked data and ignores instructions inside emails',flag:'paidata',how:'Playbook: AI assistant.',test:c=>c.v.aidata===1&&c.v.aiinj,done:'AI data safe'}],
 chk:[
  {s:'Automation candidate',label:'Which task is the best candidate for full automation?',choices:['Enriching every alert with threat intel lookups','Deciding whether to notify a regulator','Approving a production firewall change','Interviewing a suspected insider'],ok:'Right. Repeatable, no judgment, high volume.'},
  {s:'Single pane of glass',label:'What does "single pane of glass" mean in a SOC?',choices:['One console that shows data from many tools','A read-only SIEM','A dashboard for executives only','A hardware firewall'],ok:'Right. Fewer consoles means faster, more consistent triage.'},
  {s:'AI hallucination',label:'An AI assistant\'s incident summary names a host that is in none of the logs. What is this?',choices:['A hallucination: check AI output against the evidence','Proof of a hidden host','A false negative','A licensing error'],ok:'Right. AI drafts; the analyst verifies.'},
  {s:'SOAR integration',label:'How do SOAR platforms usually connect to other security tools?',choices:['APIs, webhooks and plugins','Manual copy and paste','USB drives','Printed reports'],ok:'Right. Integrations are what let a playbook act across tools.'}],
 hints:['Turn on all four automatic steps.','Purge and block: after an analyst confirms.','AI: drafts for the analyst, approved in-tenant service with masked data, and email text treated as data.'],
 learn:'Automate repeatable, judgment-free steps; keep high-impact actions behind human approval. SOAR connects tools through APIs and gives a single pane of glass. Use AI to draft and explain, verify its output, limit the data it sees, and guard against prompt injection in evidence.'},

/* ---------- Domain 2: Vulnerability Management (26%) ---------- */
{id:'soc-l06',track:'soc',dom:2,obj:'2.1',name:'Asset discovery and scan types',
 objective:'Pick the right kind of scan for each part of Copperline Outfitters, and name the scanning considerations.',
 tip:'Read the notes, then sort each item in the Lab tab.',
 study:{key:[
  `You can only scan what you know about. Asset discovery uses map scans and device fingerprinting to build the inventory, and it should run regularly because networks change.`,
  `Scan types: internal or external (inside the network, or as the internet sees you); agent-based (software on the host, good for laptops that roam) or agentless; credentialed (logs in, sees installed software and settings) or non-credentialed (sees only what is exposed); active (sends probes) or passive (watches traffic, safe for fragile devices); static analysis (reads code without running it) or dynamic analysis such as fuzzing (runs it with crafted input). Baseline scans compare systems with a benchmark such as CIS.`,
  `Plan around the business: scheduling (outside busy hours), operations and performance (do not overload fragile kit), sensitivity levels, segmentation (place scanners where they can reach), and regulatory requirements. PCI DSS, for example, requires quarterly external scans by an Approved Scanning Vendor (ASV). Frameworks such as CIS Benchmarks, OWASP and ISO 27000 guide what to check.`],
  walk:{t:'Worked example: Gull & Crumb\'s scan plan',steps:[
   ['Discover: a map scan of 10.20.0.0/24 finds 14 devices; fingerprinting labels 2 as printers and 1 as a card terminal.','','Inventory updated'],
   ['The office PCs are managed, so scan them with credentials for exact patch levels.','','Credentialed scan'],
   ['The card terminal belongs to the payment provider and is fragile.','','Passive monitoring, plus the provider\'s own checks'],
   ['Schedule the scans for 02:00, when the bakery is closed.','','Scheduling']]},
  tips:['Credentialed = more accurate. Agent = roaming laptops. Passive = fragile devices.','Static analysis reads code; dynamic analysis runs it (fuzzing).','PCI DSS: quarterly external scans by an ASV.','Scans need the owner\'s approval and a schedule.'],
  terms:[['Fingerprinting','Working out a device\'s OS and type from how it responds.'],['ASV','Approved Scanning Vendor for PCI DSS external scans.'],['Fuzzing','Sending crafted, unexpected input to find crashes and bugs.'],['Agent-based scan','A scan run by software installed on the host.']]},
 sort:{title:'Copperline Outfitters · scan plan',sub:'Sort each item.',groups:[
  {t:'Best scan approach',opts:['Credentialed scan','Agent-based scan','Passive monitoring','External scan','Dynamic analysis (fuzzing)','Static analysis'],items:[
   ['Exact patch levels on 40 managed servers, with admin access',0],['Sales laptops that are rarely on the office network',1],['Old barcode controllers in the warehouse that crash when probed',2],['See what an attacker on the internet can reach',3],['Send malformed files to the shop\'s image upload parser to find crashes',4],['Review the checkout code for injection flaws before release',5]]},
  {t:'Scanning consideration',opts:['Scheduling','Performance','Segmentation','Regulatory requirement'],items:[
   ['Run scans at 02:00, when the shop is quiet',0],['Scan at most 20 hosts at a time so the old core switch is not overloaded',1],['The scanner can not reach the warehouse VLAN, so a second scanner is placed inside it',2],['The card network needs a quarterly external scan by an approved vendor',3]]}]},
 chk:[
  {s:'Fingerprinting',label:'During asset discovery, device fingerprinting identifies:',choices:['The OS and type of each device from how it responds','The owner\'s name','The user\'s password','The purchase price'],ok:'Right. It turns a list of IPs into an inventory.'},
  {s:'PCI DSS ASV',label:'Under PCI DSS, quarterly external vulnerability scans must be run by:',choices:['An Approved Scanning Vendor (ASV)','Any staff member','The card brand','The internet provider'],ok:'Right.'},
  {s:'Passive scanning',label:'What is the main advantage of passive scanning?',choices:['It sends nothing to the targets, so it can not disrupt them','It finds every vulnerability','It needs no network access','It is always credentialed'],ok:'Right. The trade-off: it only sees what crosses the wire.'},
  {s:'Fuzzing',label:'Fuzzing is a form of:',choices:['Dynamic analysis','Static analysis','Passive scanning','Asset discovery'],ok:'Right. It runs the code with crafted input.'}],
 hints:['Admin access and exact patch levels: credentialed. Roaming laptops: agent.','Fragile devices: passive. Internet view: external.','Running code with bad input is dynamic; reading code is static.'],
 learn:'Discover assets first, then choose the scan: internal or external, agent or agentless, credentialed or not, active or passive, static or dynamic. Plan scheduling, performance, segmentation and regulatory needs such as PCI DSS ASV scans.'},

{id:'soc-l07',track:'soc',dom:2,obj:'2.2',name:'Reading scanner output and false positives',
 objective:'Read an nmap result and a vulnerability scan for a shop server, and prove one finding is a false positive.',
 tip:'Compare nmap-pos01.txt with vulnscan-pos01.txt, then read the package changelog.',
 study:{key:[
  `Scanner output needs reading, not just forwarding. Check each finding's evidence: was it confirmed by a response, or inferred from a version banner? Banner checks cause false positives, especially on Linux distributions that backport security fixes into older version numbers.`,
  `Know the tool families: network mappers and scanners (Nmap, Angry IP Scanner), vulnerability scanners (Nessus, OpenVAS), web application scanners (Burp Suite, ZAP, Nikto, Arachni), debuggers (GDB, Immunity), multipurpose frameworks (Metasploit, Recon-ng), and cloud assessment tools (Scout Suite, Prowler, and Pacu for testing AWS).`,
  `Confirm before you escalate: check the installed package version or the configuration on the host, then record the finding as a true positive, false positive or accepted risk. Informational findings still matter, at a lower priority.`],
  walk:{t:'Walkthrough: test a banner-based finding',steps:[
   ['The scanner says OpenSSH 8.9 is vulnerable, based on the version banner.','grep 22/tcp nmap-web02.txt','22/tcp open  ssh  OpenSSH 8.9p1 Ubuntu 3ubuntu0.6'],
   ['Read the package changelog on the host to see which fixes are already in that build.','grep -i security changelog-web02.txt','* SECURITY UPDATE: fix for HBSA-2026-002 (backported)'],
   ['The fix is in the installed build, even though the version number looks old. Mark it a false positive, with this evidence.','','']]},
  tips:['Backported patches fool banner-based scans.','Web app scanners: Burp Suite, ZAP, Nikto, Arachni.','Cloud assessment: Scout Suite, Prowler (Pacu is for attacking AWS in tests).','Record the evidence for every false positive.'],
  terms:[['Banner grabbing','Reading the version a service announces about itself.'],['Backporting','Adding a security fix to an older version without changing its number.'],['True positive','A reported issue that is real.'],['Informational finding','A low-risk observation, such as version disclosure.']]},
 files:{'nmap-pos01.txt':F(`Nmap scan report for pos-01.copperline.hb (10.80.2.15)
PORT     STATE SERVICE    VERSION
22/tcp   open  ssh        OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 (Ubuntu Linux; protocol 2.0)
23/tcp   open  telnet     BusyBox telnetd
443/tcp  open  ssl/http   nginx 1.18.0 (Ubuntu)
5432/tcp open  postgresql PostgreSQL DB 14.11
`),'vulnscan-pos01.txt':F(`HBS VulnScan · pos-01.copperline.hb · credentialed: no
ID     Severity  Port  Finding                                             Evidence
V-101  Critical  23    Telnet service allows clear-text remote login       login prompt received
V-102  High      22    OpenSSH before 9.3p2 remote code execution (HBSA-2026-012)  version banner
V-103  Medium    443   TLS certificate expired 2026-11-30                  certificate read
V-104  High      5432  PostgreSQL reachable from the user VLAN             connection accepted
V-105  Info      443   Server header discloses the nginx version           header read
`),'changelog-openssh.txt':F(`openssh (1:8.9p1-3ubuntu0.10) jammy-security; urgency=medium
  * SECURITY UPDATE: remote code execution (HBSA-2026-012)
    - backported upstream fix from 9.3p2
 -- Ubuntu Security Team, Nov 2026
`)},
 chips:['cat nmap-pos01.txt','cat vulnscan-pos01.txt','grep banner vulnscan-pos01.txt','cat changelog-openssh.txt'],
 q:[{label:'Finding that is a false positive',ph:'V-1xx',check:a=>/^v-?102$/.test(a),ok:'Right. The fix was backported into the installed package; the banner just looks old.'},
    {label:'Port of the clear-text login service to close',ph:'port',check:['23','23/tcp','telnet'],ok:'Right. Telnet sends passwords in clear text. Use SSH and close 23.'},
    {label:'How should V-105 be handled?',choices:['Keep it as low priority and fix it in normal maintenance','Treat it as urgent as V-101','Delete it from the report','Mark it a false positive'],ok:'Right. Version disclosure helps attackers a little; it is real, but low.'}],
 chk:[
  {s:'Backported patches',label:'Why do banner-based scans produce false positives on Linux servers?',choices:['Distributions backport security fixes without changing the upstream version number','Linux hides all banners','Linux servers can not be scanned','Banners are always encrypted'],ok:'Right. Credentialed checks of the package build avoid this.'},
  {s:'Web app scanner',label:'Which tool type is built to test a web application for issues such as XSS and SQL injection?',choices:['A web application scanner such as ZAP or Burp Suite','A network mapper such as Angry IP Scanner','A debugger such as GDB','A password vault'],ok:'Right.'},
  {s:'Cloud assessment',label:'Which tools assess cloud account configuration?',choices:['Scout Suite and Prowler','Nikto and Arachni','GDB and Immunity Debugger','Maltego and Recon-ng'],ok:'Right. Nikto and Arachni test web apps; GDB and Immunity are debuggers.'},
  {s:'Confirm a finding',label:'What is the best way to confirm a scanner finding?',choices:['Check the system directly, such as the installed package build or config','Run the same scan again','Ask the vendor\'s sales team','Lower the severity'],ok:'Right. A rerun repeats the same blind spot.'}],
 hints:['Look at the Evidence column: which finding relied on a banner only?','changelog-openssh.txt shows the fix was backported into the installed build.','Telnet listens on port 23.'],
 learn:'Read evidence, not just severity: banner-only findings need confirming, and backported patches are a classic false positive. Know the tool families (Nmap, Nessus, OpenVAS, Burp, ZAP, Nikto, Scout Suite, Prowler) and confirm on the host before escalating.'},

{id:'soc-l08',track:'soc',dom:2,obj:'2.3',name:'Reading CVSS vectors',
 objective:'Translate CVSS vector parts into plain words and compare two findings.',
 tip:'Read the notes, then sort each vector part in the Lab tab.',
 study:{key:[
  `A CVSS 3.1 base vector reads left to right. Exploitability: attack vector AV (N network, A adjacent, L local, P physical), attack complexity AC (L low, H high), privileges required PR (N none, L low, H high) and user interaction UI (N none, R required). Scope S (U unchanged, C changed: the impact reaches beyond the vulnerable component). Impact: C, I and A, each N, L or H.`,
  `The base score describes the flaw itself. Temporal metrics adjust it as exploit code appears or fixes ship, and environmental metrics adjust it for your own setting, such as how important the asset is. Bands: Low 0.1 to 3.9, Medium 4.0 to 6.9, High 7.0 to 8.9, Critical 9.0 to 10.0.`,
  `CVSS 4.0 keeps the idea but changes the parts: it adds Attack Requirements (AT), splits user interaction into passive and active, replaces Scope with separate impacts on the vulnerable system and on subsequent systems, and renames temporal metrics as Threat metrics.`],
  walk:{t:'Walkthrough: read one vector',steps:[
   ['A finding on the shop\'s booking page:','','CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N  (6.1)'],
   ['AV:N, AC:L, PR:N: anyone on the internet, easily, with no account.','',''],
   ['UI:R: a user has to do something, such as click a link. S:C: the impact lands in the user\'s browser, beyond the vulnerable server.','',''],
   ['C:L/I:L/A:N: some data read or changed, no outage. A typical reflected XSS, Medium.','','']]},
  tips:['AV:A = same local network segment (Wi-Fi, VLAN). AV:P = physical touch.','UI:R makes exploitation harder: a user must act.','Temporal (3.1) / Threat (4.0) metrics change as exploits appear.','Environmental metrics reflect your asset\'s importance.'],
  terms:[['Base score','The flaw\'s severity on its own, 0 to 10.'],['Scope change','Impact reaches beyond the vulnerable component.'],['Environmental metrics','Adjust a score to your environment.'],['Attack complexity','Conditions outside the attacker\'s control needed to succeed.']]},
 sort:{title:'CVSS 3.1 · what each part means',sub:'Match each vector part with its meaning.',groups:[
  {t:'Vector part',opts:['Can be exploited over the network','Needs physical access to the device','Attacker needs high privileges first','A user must take an action, such as clicking','Impact reaches beyond the vulnerable component','Success depends on conditions outside the attacker\'s control','Total loss of availability'],items:[
   ['AV:N',0],['AV:P',1],['PR:H',2],['UI:R',3],['S:C',4],['AC:H',5],['A:H',6]]}]},
 q:[{label:'Severity band of a CVSS 3.1 base score of 8.1',ph:'Low, Medium, High or Critical',check:['high'],ok:'Right: High is 7.0 to 8.9.'},
    {label:'Same impacts: A is AV:N/AC:L/PR:N/UI:N and B is AV:L/AC:H/PR:H/UI:R. Which is easier to exploit?',choices:['A','B','They are the same','Can not tell without the impact'],ok:'Right. Network, low complexity, no privileges and no user interaction is the easiest combination.'}],
 chk:[
  {s:'Scope changed',label:'In CVSS 3.1, what does S:C mean?',choices:['The impact reaches components beyond the vulnerable one','The attacker changed the configuration','The vendor changed the score','The system is in scope for testing'],ok:'Right.'},
  {s:'Adjacent vector',label:'AV:A (adjacent) means the attacker must be:',choices:['On the same local network segment, such as the same Wi-Fi or VLAN','Physically touching the device','Logged in on the device','Anywhere on the internet'],ok:'Right.'},
  {s:'Temporal metrics',label:'Which CVSS metric group changes as exploit code appears or patches ship?',choices:['Temporal (called Threat in CVSS 4.0)','Base','Environmental','Supplemental'],ok:'Right. Base stays fixed; temporal or threat metrics move.'},
  {s:'Environmental metrics',label:'Which metric group adjusts a score for your own environment, such as how important the asset is?',choices:['Environmental','Base','Temporal','Exploitability'],ok:'Right.'}],
 hints:['AV is where the attacker must be: N network, A adjacent, L local, P physical.','PR is privileges required; UI is user interaction; S is scope.','8.1 is between 7.0 and 8.9.'],
 learn:'Read CVSS 3.1 vectors part by part: AV, AC, PR, UI, S, then C, I, A. Base scores describe the flaw, temporal (threat) metrics track exploits and fixes, environmental metrics fit your setting. CVSS 4.0 adds AT and splits impacts.'},

{id:'soc-l09',track:'soc',dom:2,obj:'2.3',name:'Prioritizing with KEV, EPSS and asset value',
 objective:'Order Halvern Mutual\'s open findings using exploitation data and asset value, not CVSS alone.',
 tip:'findings.csv has one row per finding. Read the columns carefully.',
 study:{key:[
  `CVSS says how bad a flaw could be. Two more data points say how likely it is to be used: CISA's Known Exploited Vulnerabilities (KEV) catalog lists flaws with evidence of active exploitation, and EPSS (from FIRST) estimates the probability, from 0 to 1, of exploitation activity in the next 30 days.`,
  `Then add context: is the asset internet-facing, how critical is it to the business (tier), and what data does it hold? A KEV-listed flaw on an internet-facing, tier-1 system goes to the top, whatever its exact CVSS score. A high CVSS score on an isolated test VM can wait.`,
  `When a top-priority flaw can not be patched at once, apply compensating controls (block the exposed service, add monitoring, restrict access) and track the gap until the patch lands.`],
  walk:{t:'Worked example: two findings, one slot',steps:[
   ['F-A: CVSS 9.8, test VM, internal only, EPSS 0.003, not in KEV.','',''],
   ['F-B: CVSS 8.1, payment site, internet-facing, EPSS 0.89, in KEV.','',''],
   ['F-B first: it is being exploited in the wild and it is exposed on a critical system.','','Order: F-B, then F-A']]},
  tips:['KEV = exploited now (evidence). EPSS = likely soon (probability).','Exposure and asset tier break ties.','CVSS alone is a severity, not a risk.','No patch yet? Compensating controls and monitoring.'],
  terms:[['KEV','CISA\'s catalog of vulnerabilities known to be exploited.'],['EPSS','Exploit Prediction Scoring System: chance of exploitation in 30 days.'],['Asset tier','How critical a system is to the business.'],['Exposure','Who can reach the system, such as the internet.']]},
 files:{'findings.csv':F(`id,host,asset,tier,cvss,epss,kev,exposure
V-01,web-01,booking site,1,8.1,0.94,no,internet
V-02,test-07,test VM,3,9.8,0.002,no,internal
V-03,db-02,member database,1,7.5,0.31,no,internal
V-04,ws-114,staff laptop,2,7.8,0.71,yes,internal
V-05,printer-3,printer,3,6.5,0.01,no,internal
V-06,vpn-gw,VPN gateway,1,9.1,0.88,yes,internet
V-07,hr-app,HR portal,2,5.4,0.05,no,internet
V-08,dev-ci,build server,2,8.8,0.12,no,internal
`),'legend.txt':F('tier: 1 = business critical, 2 = important, 3 = low\nepss: probability of exploitation activity in the next 30 days (0 to 1)\nkev: listed in the Known Exploited Vulnerabilities catalog\n')},
 chips:['cat findings.csv','cat legend.txt','grep yes findings.csv','grep internet findings.csv'],
 q:[{label:'Finding to fix first',ph:'V-0x',check:a=>/^v-?0?6$/.test(a),ok:'Right. In KEV, internet-facing, tier 1, and a high EPSS.'},
    {label:'Finding with the highest EPSS score',ph:'V-0x',check:a=>/^v-?0?1$/.test(a),ok:'Right: 0.94. Not in KEV yet, but very likely to be exploited soon, and it is internet-facing. It comes second.'},
    {label:'How many findings are in the KEV catalog?',ph:'number',check:numIs(2),ok:'Right: V-04 and V-06.'},
    {label:'V-02 scores 9.8. Why is it near the bottom?',choices:['Internal test VM, very low EPSS and not in KEV','Its CVSS score is wrong','It is a false positive','KEV says to ignore it'],ok:'Right. Severity is high, but the risk is low in this context.'}],
 chk:[
  {s:'KEV',label:"What does CISA's KEV catalog list?",choices:['Vulnerabilities with evidence of active exploitation','Every published CVE','Vulnerabilities with CVSS 9.0 or higher','Vendors with known bugs'],ok:'Right.'},
  {s:'EPSS',label:'An EPSS score of 0.90 means:',choices:['An estimated 90% chance of exploitation activity in the next 30 days','A CVSS base score of 9.0','90% of systems are affected','The patch is 90% effective'],ok:'Right.'},
  {s:'Asset value tie-break',label:'Two identical findings: one on the member database, one on a lab VM. What decides which goes first?',choices:['Asset value and data sensitivity','Alphabetical order of host names','Which was found first','Which scanner found it'],ok:'Right.'},
  {s:'Cannot patch yet',label:'A KEV-listed flaw can not be patched for two weeks. What should happen meanwhile?',choices:['Compensating controls, such as blocking the exposed service, plus close monitoring','Nothing until the patch','Remove the finding from the report','Lower its CVSS score'],ok:'Right. Track it until the patch is in.'}],
 hints:['Look for rows with kev=yes and exposure=internet.','Compare the epss column across all rows.','grep yes findings.csv lists the KEV rows.'],
 learn:'Prioritize with CVSS plus KEV (exploited now), EPSS (likely soon), exposure and asset tier. Fix KEV-listed, internet-facing, critical systems first, and use compensating controls when a patch must wait.'},

{id:'soc-l10',track:'soc',dom:2,obj:'2.3',name:'Spotting web attacks in logs',
 objective:'Read Copperline\'s web server log: name each attack, find the one that worked, and find who is reading other customers\' orders.',
 tip:'Filter the Logs tab by source IP and status.',
 tools:['logs'],
 study:{key:[
  `Injection flaws let input become code: SQL injection (a quote or OR 1=1 in a parameter), OS command injection (; or && to chain a shell command), and LDAP or XML injection. Cross-site scripting (XSS) runs script in a victim's browser: reflected (in a crafted link), stored (saved on the site), or DOM-based (in page scripts).`,
  `Path or directory traversal uses ../ to read files outside the web folder. Server-side request forgery (SSRF) makes the server fetch a URL for the attacker, often an internal address or the cloud metadata service at 169.254.169.254. Insecure direct object references (IDOR) let a user change an ID, such as /orders/1042, to see someone else's data. CSRF makes a logged-in browser send a request the user did not intend.`,
  `In logs, look at the parameters, the status codes and the response sizes. Errors (500) often mean a probe failed loudly; a 200 with an unusually large or file-shaped response may mean it worked.`],
  walk:{t:'Walkthrough: one attacker, many probes',steps:[
   ['Filter the shop log to one source IP.','src==192.0.2.150','09:01 GET /search?q=1%27%20AND%201=1  500\n09:02 GET /img?name=..%2F..%2Fwin.ini      404'],
   ['%27 is an encoded quote: an SQL injection probe that caused an error. %2F is an encoded slash: a traversal probe that found nothing.','',''],
   ['Both failed here. Keep the IP on watch and check the code paths behind both endpoints.','','']]},
  tips:['Logs show input URL-encoded: %27 is a quote, %20 a space, %3C and %3E are < and >.','../ = traversal. 169.254.169.254 = SSRF to cloud metadata.','A quote or OR 1=1 = SQL injection.','Changing an ID to see others\' data = IDOR.','Check status and size: 200 plus a big body can mean success.'],
  terms:[['SQL injection','Input that changes a database query.'],['Path traversal','Using ../ to reach files outside the web root.'],['SSRF','Making the server send requests for the attacker.'],['IDOR','Accessing objects by changing an ID, without an ownership check.']]},
 logs:{tab:'Web log',title:'Access log · shop.copperline.hb',sub:'Dec 9, 08:00 to 10:00',unit:'requests',ph:'src==203.0.113.66  ·  status==200 && path contains ..  ·  user==c.rowe',
  cols:[{k:'time',l:'Time'},{k:'src',l:'Source IP'},{k:'user',l:'User'},{k:'method',l:'Method'},{k:'path',l:'Path'},{k:'status',l:'Status'},{k:'bytes',l:'Bytes'}],
  alias:{ip:['src'],url:['path'],uri:['path'],account:['user'],code:['status'],size:['bytes']},stat:['src','user','status','path'],rows:SOC_WEB},
 q:[{label:'Attack that succeeded (status 200, file-sized response)',ph:'attack type',check:a=>/(path|directory|dir) ?traversal|^traversal$|\.\.\//.test(a),ok:'Right. /etc/passwd came back with 1,834 bytes. Fix the file handler and check what else was read.'},
    {label:'IP address running the attacks',ph:'IP address',check:['203.0.113.66'],ok:'Right. Five different probes in six minutes.'},
    {label:'Account reading other customers\' orders by changing the ID',ph:'user',check:['c.rowe'],ok:'Right: orders 1041 to 1049, all returned. The API does not check who owns each order: IDOR.'},
    {label:'The request to /fetch?url=http://169.254.169.254/... is:',choices:['Server-side request forgery (SSRF)','Cross-site scripting','SQL injection','Path traversal'],ok:'Right. It tries to make the server read the cloud metadata service. It got a 403 this time.'}],
 chk:[
  {s:'Reflected XSS',label:'A script in a search parameter runs in a victim\'s browser when they open a crafted link. Which type of XSS is this?',choices:['Reflected XSS','Stored XSS','CSRF','SQL injection'],ok:'Right. Stored XSS is saved on the site and hits everyone who views it.'},
  {s:'IDOR',label:'Changing /orders/1041 to /orders/1042 shows another customer\'s order. What is this?',choices:['Insecure direct object reference (IDOR)','Path traversal','SSRF','Clickjacking'],ok:'Right. The server must check ownership on every request.'},
  {s:'CSRF',label:'A malicious page makes a logged-in user\'s browser submit a bank transfer without their knowledge. What is this?',choices:['Cross-site request forgery (CSRF)','Reflected XSS','SSRF','Directory traversal'],ok:'Right.'},
  {s:'Command injection',label:'Input "127.0.0.1; cat /etc/passwd" sent to a website\'s ping tool tests for:',choices:['OS command injection','SQL injection','XSS','Session hijacking'],ok:'Right. The ; chains a second shell command.'}],
 hints:['Filter src==203.0.113.66 and compare the Status and Bytes columns.','../../ in a path is traversal. Which of those returned 200?','Filter path contains /api/orders and look at the User column.'],
 learn:'Recognize injection, XSS, traversal, SSRF, IDOR and CSRF in logs from the parameters, status codes and response sizes. A 200 with a file-sized body is the one to chase first.'}
]);

/* ---------- lab data for lessons 11 to 20 ---------- */
const SOC_EV={mem:'MEMORY IMAGE · HM-WS-31 · 16 GB · captured 2026-12-08 21:42 by r.okafor (fictional case)\n',
 disk:'DISK IMAGE · HM-WS-31 · 238 GB · captured 2026-12-08 22:30 by r.okafor (fictional case)\n',
 usb:'USB IMAGE · 32 GB stick found at desk 7 · captured 2026-12-08 18:40 by r.okafor (fictional case)\n'};
const SOC_EV_NOW=Object.assign({},SOC_EV,{disk:SOC_EV.disk+'[image mounted read-write on 2026-12-09 08:12]\n'});
const SOC_RESP=['Emergency patch now (out-of-band change)','Patch in the monthly window','Compensating control plus a time-limited exception','Accept the risk and document it'];

addLessonSet([
{id:'soc-l11',track:'soc',dom:2,obj:'2.3',name:'Secure coding fixes',
 objective:'Match each web flaw to the fix that removes it, and each secure coding practice to what it means.',
 tip:'Read the notes, then sort each item in the Lab tab.',
 study:{key:[
  `Fix flaws at the root, in the code. SQL injection: parameterized queries (prepared statements), so input is never parsed as SQL. XSS: encode output for the context where it is shown, plus a content security policy. Command injection: avoid calling a shell; pass arguments as a list. Path traversal: allow-list file names and resolve the final path inside the allowed folder.`,
  `Access flaws need checks on the server: IDOR needs an ownership check on every request. CSRF needs anti-CSRF tokens and SameSite cookies. SSRF needs an allow-list of destinations and a block on internal and metadata addresses.`,
  `Secure coding practices: input validation (allow-list what is expected), output encoding, session management (new session ID after login, idle timeouts), secure cookies (HttpOnly, Secure, SameSite), safe error handling (generic messages to users, details in server logs), least privilege for the app's own accounts, and security testing throughout the development lifecycle, not only before release. A WAF helps as a compensating control while the code is fixed.`],
  walk:{t:'Worked example: fixing the shop search',steps:[
   ['The vulnerable code builds SQL from the search box.','',`query("SELECT * FROM products WHERE name LIKE '%" + q + "%'")`],
   ['The fix passes the input as a parameter. The database treats it as data, never as SQL.','',`query("SELECT * FROM products WHERE name LIKE ?", ["%" + q + "%"])`],
   ['Then add input validation (length, allowed characters) and generic error pages as extra layers.','','']]},
  tips:['SQLi: parameterized queries. XSS: output encoding.','HttpOnly: scripts can not read the cookie. Secure: HTTPS only. SameSite: limits cross-site sending.','IDOR is fixed by authorization checks, not by hiding IDs.','A WAF is a compensating control, not the fix.'],
  terms:[['Parameterized query','SQL with placeholders; input is passed separately as data.'],['Output encoding','Converting special characters so the browser shows them as text.'],['Anti-CSRF token','A secret value per form that a forged request can not know.'],['SameSite','Cookie setting that limits sending it on cross-site requests.']]},
 sort:{title:'Copperline Outfitters · code review fixes',sub:'Sort each item.',groups:[
  {t:'Best fix',opts:['Parameterized queries','Output encoding for the page context','Allow-list file names and resolve the final path','Check the user owns the object on every request','Anti-CSRF tokens and SameSite cookies','Allow-list destinations and block metadata addresses','Avoid the shell; pass arguments as a list'],items:[
   ['SQL injection in product search',0],['Stored XSS in product reviews',1],['Path traversal in /download?file=',2],['IDOR in /api/orders/{id}',3],['CSRF on the change-email form',4],['SSRF in /fetch?url=',5],['Command injection in the ping tool',6]]},
  {t:'Secure coding practice',opts:['Input validation','Session management','Secure cookies','Error handling','Least privilege'],items:[
   ['Reject a quantity that is not a whole number from 1 to 99',0],['Issue a new session ID after login and expire it after 15 idle minutes',1],['Set the HttpOnly, Secure and SameSite flags',2],['Show users a generic message and log the details on the server',3],['The app\'s database login can only use its own tables',4]]}]},
 chk:[
  {s:'Prepared statements',label:'Which fix stops SQL injection at its root?',choices:['Parameterized queries','A web application firewall alone','Hiding error messages','Using HTTPS'],ok:'Right. The others reduce noise or exposure but leave the flaw.'},
  {s:'Stored XSS fix',label:'User reviews are shown on product pages. What stops stored XSS?',choices:['Encoding output for the context it is shown in','Making reviews shorter','Storing reviews in a separate database','Rate limiting'],ok:'Right. Add a content security policy as a second layer.'},
  {s:'HttpOnly',label:'What does the HttpOnly cookie flag do?',choices:['Stops scripts in the page from reading the cookie','Sends the cookie only over HTTPS','Blocks cross-site requests','Expires the cookie at logout'],ok:'Right. Secure limits it to HTTPS; SameSite limits cross-site sending.'},
  {s:'Security in the SDLC',label:'When should security testing such as static analysis happen?',choices:['Throughout the development lifecycle, as early as possible','Only after release','Only during the annual audit','Only after a breach'],ok:'Right. Flaws found early are cheaper to fix.'}],
 hints:['SQL: parameters. Shown in a page: output encoding. Files: allow-list and resolve the path.','Another user\'s object: ownership check. Forged form posts: CSRF tokens. Server fetching URLs: allow-list destinations.','Cookie flags are secure cookies; the new session ID after login is session management.'],
 learn:'Fix web flaws in code: parameterized queries, output encoding, no shell calls, allow-listed paths and destinations, ownership checks and CSRF tokens. Back them with input validation, session management, secure cookies, safe errors and least privilege, tested throughout the SDLC.'},

{id:'soc-l12',track:'soc',dom:2,obj:'2.4',name:'Controls, exceptions and patch windows',
 objective:'Choose the right response for four findings at Copperline Outfitters and write a proper exception.',
 tip:'Set each option in the Response tab, then press Apply config.',
 tools:['cfg'],
 study:{key:[
  `Each finding needs a response: patch in the normal maintenance window, patch now as an emergency (out-of-band) change when it is being exploited, change the configuration, apply compensating controls, or formally accept the risk. Retiring the system is also a fix.`,
  `An exception (or exemption) records a decision not to fix yet. It needs a risk owner, the reason, the compensating controls and an expiry date for review. An exception with no expiry quietly becomes permanent risk.`,
  `Inhibitors to remediation are real: SLAs and MOUs that limit downtime, governance, business process interruption, patches that degrade functionality, and legacy or proprietary systems. Good patch management tests in staging, schedules windows, keeps a rollback plan and confirms the fix with a rescan.`],
  walk:{t:'Worked example: three findings at the bakery',steps:[
   ['A KEV-listed flaw on the online shop, patch available.','','Emergency patch today'],
   ['A Medium flaw on the office PC, patch available.','','Next monthly window'],
   ['The card terminal can not be patched until the vendor ships a fix.','','Isolate it on its own network, record an exception with an owner and a 30-day review']]},
  tips:['Exploited now and exposed: emergency change.','Exceptions need an owner and an expiry.','Inhibitors: SLAs, MOUs, legacy and proprietary systems, business interruption.','Validate with a rescan after patching.'],
  terms:[['Out-of-band patch','An urgent patch outside the normal window.'],['Exception','An approved, time-limited decision not to fix yet.'],['Maintenance window','Agreed time for changes and patches.'],['Rollback plan','Steps to undo a patch that breaks something.']]},
 cfg:{tab:'Response',title:'Vulnerability response · December',sub:'Copperline Outfitters',previewT:'Decisions',
  groups:[{t:'Findings this month',f:[{k:'r1',l:'V-301 · shop web server · KEV-listed, internet-facing, patch available',type:'sel',o:SOC_RESP,v:1},{k:'r2',l:'V-302 · internal print server · Medium, patch available',type:'sel',o:SOC_RESP,v:0},
    {k:'r3',l:'V-303 · card terminal controller · High, vendor patch due in 6 weeks',type:'sel',o:SOC_RESP,v:1},{k:'r4',l:'V-304 · old test VM · Low, the VM is retired next Friday',type:'sel',o:SOC_RESP,v:0}]},
   {t:'Exception record for V-303',f:[{k:'xown',l:'Risk owner',type:'sel',o:['(none)','Head of Retail Operations'],v:0},{k:'xexp',l:'Expiry',type:'sel',o:['No expiry','Review in 45 days, or when the patch ships'],v:0},
    {k:'xcc',l:'Compensating controls',type:'sel',o:['(none)','Own VLAN, only the payment gateway allowed, alert on any other traffic'],v:0}]},
   {t:'Patching process',f:[{k:'stg',l:'Test patches in staging first',type:'tog',v:false},{k:'rb',l:'Rollback plan for every patch',type:'tog',v:false},{k:'scan',l:'Rescan to confirm each fix',type:'tog',v:false}]}],
  preview:c=>['r1','r2','r3','r4'].map((k,i)=>`V-30${i+1}: ${SOC_RESP[c.v[k]]}`).join('\n')+`\nexception V-303: owner=${c.v.xown?'Head of Retail Operations':'none'} expiry=${c.v.xexp?'45 days':'none'} controls=${c.v.xcc?'VLAN + allow-list + alerts':'none'}\nprocess: staging=${c.v.stg?'yes':'no'} rollback=${c.v.rb?'yes':'no'} rescan=${c.v.scan?'yes':'no'}`},
 q:[{label:'V-301: emergency patch',flag:'x301',how:'Response: V-301.',test:c=>c.v.r1===0,done:'Out-of-band change'},
    {label:'V-302 in the monthly window; V-304 accepted and documented',flag:'x302',how:'Response: V-302 and V-304.',test:c=>c.v.r2===1&&c.v.r4===3,done:'Window and acceptance'},
    {label:'V-303: compensating control and an exception with owner, expiry and controls',flag:'x303',how:'Response: V-303 and its exception record.',test:c=>c.v.r3===2&&c.v.xown===1&&c.v.xexp===1&&c.v.xcc===1,done:'Exception recorded'},
    {label:'Patches tested in staging, with rollback and a confirming rescan',flag:'xproc',how:'Response: Patching process.',test:c=>c.v.stg&&c.v.rb&&c.v.scan,done:'Process set'}],
 chk:[
  {s:'Exception expiry',label:'Why should a vulnerability exception have an expiry date?',choices:['So the risk is reviewed again instead of being accepted forever','Because auditors like dates','To lower the CVSS score','So the scanner stops reporting it'],ok:'Right.'},
  {s:'Out-of-band change',label:'A patch is installed outside the normal window because the flaw is being exploited. What is this?',choices:['An emergency (out-of-band) change','A standard change','A backout plan','A risk transfer'],ok:'Right. It still gets recorded and reviewed.'},
  {s:'Remediation inhibitor',label:'Which is a common inhibitor to remediation?',choices:['A legacy system the vendor no longer supports','A strong patch policy','An up-to-date asset inventory','Automated patching'],ok:'Right. SLAs, MOUs and business interruption are others.'},
  {s:'Staging first',label:'Why test patches in staging before production?',choices:['To catch patches that break business applications','To make patches install faster','Because vendors require it','To skip change approval'],ok:'Right. Keep a rollback plan too.'}],
 hints:['Exploited and exposed: emergency. Normal Medium: monthly window.','Unpatchable for now: compensating control plus an exception with owner, expiry and controls.','A VM retired next week: accept and document.'],
 learn:'Match the response to the risk: emergency patch, monthly window, compensating control with a time-limited exception, or documented acceptance. Exceptions need an owner, controls and an expiry. Know the inhibitors, and test, roll back and rescan.'},

{id:'soc-l13',track:'soc',dom:2,obj:'2.1, 2.2',name:'Scanning cloud and OT safely',
 objective:'Pick a safe way to assess each cloud and industrial system for Tidelock Logistics and the harbor water plant.',
 tip:'Read the notes, then sort each item in the Lab tab.',
 study:{key:[
  `Cloud changes how you scan. Under shared responsibility you assess your own resources, within the provider's testing policy, and never the provider's own infrastructure. Many workloads are short-lived, so network scans miss them: use agents or scan the machine and container images before deployment. Misconfigurations, such as public storage or over-broad roles, are found by cloud security posture management (CSPM) and tools such as Scout Suite and Prowler.`,
  `Operational technology (OT), ICS and SCADA run physical processes. Availability and safety come first, devices can be fragile, and an active scan can crash a controller. Prefer passive monitoring, vendor-approved methods, maintenance windows, and scanning the Windows-based parts (historians, engineering workstations) rather than the PLCs.`,
  `In both worlds, keep an accurate inventory and scope every scan in writing.`],
  walk:{t:'Worked example: the ferry company\'s estate',steps:[
   ['Web servers in an auto-scaling group live for about 3 hours.','','Agent on the image, plus image scanning in the build pipeline'],
   ['The cloud account has 40 storage buckets and 120 IAM roles.','','CSPM checks for public buckets and wide permissions'],
   ['The ticket gates run on small industrial controllers.','','Passive monitoring; no active scans while gates are in use']]},
  tips:['Short-lived workloads: agents and image scanning.','Account configuration: CSPM.','PLCs: passive, vendor-approved, in a maintenance window.','Read the provider\'s testing policy before scanning cloud resources.'],
  terms:[['CSPM','Cloud security posture management: checks cloud configuration.'],['Ephemeral workload','A short-lived instance or container.'],['PLC','Programmable logic controller in industrial systems.'],['Historian','Server that records process data in OT environments.']]},
 sort:{title:'Assessment plan · Tidelock Logistics and the harbor water plant',sub:'Sort each item.',groups:[
  {t:'Safe way to assess it',opts:['Agent or image scanning','Cloud configuration review (CSPM)','Passive network monitoring','Vendor-approved scan in a maintenance window','Out of scope: the provider\'s responsibility'],items:[
   ['Auto-scaling web servers that live for 2 hours',0],['Storage buckets, IAM roles and security groups in the cloud account',1],['PLCs on the water plant\'s control network',2],['The SCADA historian server at the water plant',3],['The hypervisors that run the provider\'s IaaS service',4],['Container images before they are deployed',0]]}]},
 chk:[
  {s:'Scan PLCs',label:'Why avoid active scans on PLCs during production?',choices:['Probing can crash fragile controllers and stop the physical process','PLCs have no IP addresses','Scans are always illegal on OT','PLCs encrypt all traffic'],ok:'Right. Safety and availability come first.'},
  {s:'Ephemeral workloads',label:'Why do network scans miss many cloud workloads?',choices:['Short-lived instances may not exist when the scan runs','Cloud instances block all traffic','Clouds do not use IP addresses','Scanners can not use HTTPS'],ok:'Right. Scan the images and use agents.'},
  {s:'Provider policy',label:'Before scanning your own cloud resources, what should you check?',choices:['The provider\'s penetration testing and scanning policy','The provider\'s share price','Whether the provider uses Linux','The data center\'s street address'],ok:'Right.'},
  {s:'CSPM',label:'A tool continuously checks cloud accounts for misconfigurations such as public buckets. What is it?',choices:['Cloud security posture management (CSPM)','A SIEM','A WAF','An EDR agent'],ok:'Right.'}],
 hints:['Short-lived servers and images: agent or image scanning.','Account settings: CSPM. The provider\'s own hypervisors: out of scope.','PLCs: passive. The Windows-based historian: vendor-approved scan in a window.'],
 learn:'In the cloud, assess your own resources within the provider\'s policy: agents and image scanning for short-lived workloads, CSPM for configuration. In OT, protect availability and safety: passive monitoring, vendor-approved scans and maintenance windows.'},

/* ---------- Domain 3: Incident Response and Management (24%) ---------- */
{id:'soc-l14',track:'soc',dom:3,obj:'3.1',name:'ATT&CK, Kill Chain and the Diamond Model',
 objective:'Map the Tidelock ransomware attack onto the Cyber Kill Chain and the Diamond Model.',
 tip:'Read the notes, then sort each step in the Lab tab.',
 study:{key:[
  `The Cyber Kill Chain splits an intrusion into seven phases: reconnaissance, weaponization, delivery, exploitation, installation, command and control (C2), and actions on objectives. Breaking any link stops the attack, and earlier is cheaper.`,
  `MITRE ATT&CK is a knowledge base of real attacker behavior. Tactics are the attacker's goals (initial access, execution, persistence, privilege escalation, defense evasion, credential access, discovery, lateral movement, collection, command and control, exfiltration, impact); techniques and sub-techniques are how they reach them, with IDs such as T1053.005 (scheduled task).`,
  `The Diamond Model describes each event by four connected points: adversary, capability, infrastructure and victim. Knowing one lets you pivot to the others. For testing, the OSSTMM and the OWASP Web Security Testing Guide give structured methods.`],
  walk:{t:'Worked example: one phishing attack, three views',steps:[
   ['Kill Chain: an email with a macro document (delivery), the macro runs (exploitation), a task keeps it running (installation), it calls home (C2).','',''],
   ['ATT&CK: T1566.001 spearphishing attachment, T1059.001 PowerShell, T1053.005 scheduled task, T1071.001 web protocols.','',''],
   ['Diamond: adversary "Tidal Ledger" (fictional), capability the macro loader, infrastructure cdn.syncpatch.hb, victim the finance team.','','']]},
  tips:['Tactic = why (the goal). Technique = how.','Seven Kill Chain phases, recon to actions on objectives.','Diamond: adversary, capability, infrastructure, victim.','Block early: delivery is cheaper to stop than actions on objectives.'],
  terms:[['Tactic','The attacker\'s goal at a stage, in ATT&CK.'],['Technique','How the attacker achieves a tactic.'],['Pivot','Using one known point to find related ones.'],['OSSTMM','Open Source Security Testing Methodology Manual.']]},
 sort:{title:'IR-0615 · Tidelock Logistics · attack map',sub:'All names are fictional.',groups:[
  {t:'Cyber Kill Chain phase',opts:['Reconnaissance','Weaponization','Delivery','Exploitation','Installation','Command and control','Actions on objectives'],items:[
   ['The attacker reads staff names on the company website',0],['They build a macro document that drops a loader',1],['They email the document to accounts payable',2],['The macro runs when a clerk clicks Enable content',3],['A scheduled task keeps the loader running after reboots',4],['The loader calls its server every 60 seconds',5],['Files are copied out, then encrypted',6]]},
  {t:'Diamond Model vertex',opts:['Adversary','Capability','Infrastructure','Victim'],items:[
   ['The crew known as "Tidal Ledger"',0],['The macro loader and the ransomware',1],['The server at 198.51.100.23 and the domain cdn.syncpatch.hb',2],['Tidelock\'s accounts payable team',3]]}]},
 q:[{label:'In MITRE ATT&CK, what is "Persistence"?',choices:['A tactic: the attacker\'s goal at that stage','A technique: one specific method','A threat actor group','A piece of malware'],ok:'Right. Techniques under it include scheduled tasks and new services.'}],
 chk:[
  {s:'Tactic vs technique',label:'In ATT&CK, how do tactics and techniques differ?',choices:['Tactics are the goals; techniques are how they are achieved','They mean the same thing','Techniques are goals; tactics are tools','Tactics only apply to cloud attacks'],ok:'Right.'},
  {s:'Break the chain',label:'Blocking the malicious email at the mail gateway stops the attack at which Kill Chain phase?',choices:['Delivery','Reconnaissance','Installation','Actions on objectives'],ok:'Right.'},
  {s:'Diamond vertices',label:'What are the four vertices of the Diamond Model?',choices:['Adversary, capability, infrastructure, victim','Prepare, detect, contain, recover','Confidentiality, integrity, availability, safety','Recon, weaponize, deliver, exploit'],ok:'Right.'},
  {s:'Web testing guide',label:'Which framework is a guide for testing web application security?',choices:['The OWASP Web Security Testing Guide','The Diamond Model','The Cyber Kill Chain','NIST SP 800-63B'],ok:'Right. OSSTMM covers security testing more broadly.'}],
 hints:['Kill Chain order: recon, weaponization, delivery, exploitation, installation, C2, actions on objectives.','Building the document is weaponization; sending it is delivery; it running is exploitation.','Diamond: who (adversary), with what (capability), from where (infrastructure), against whom (victim).'],
 learn:'Use the Cyber Kill Chain to find where to break an attack, ATT&CK to name tactics and techniques precisely, and the Diamond Model to pivot between adversary, capability, infrastructure and victim.'},

{id:'soc-l15',track:'soc',dom:3,obj:'3.2, 3.3',name:'Evidence, chain of custody and hashing',
 objective:'Check the Halvern Mutual evidence before analysis: verify hashes and audit the chain of custody.',
 tip:'Use sha256sum in evidence/ and compare with collection-hashes.txt, then read custody.csv.',
 study:{key:[
  `Incident response activities: detect and analyze (indicators, evidence acquisition, chain of custody, integrity checks, preservation, legal hold), then contain, eradicate and recover (scope, impact, isolation, remediation, re-imaging, compensating controls).`,
  `Evidence handling: hash each item with SHA-256 when it is collected, store the master copy safely, analyze working copies, use write blockers on original media, and hash again before analysis to prove nothing changed. Record every transfer on the chain of custody: what, when, from whom, to whom, why, with a signature. A missing link weakens the evidence.`,
  `Preparation makes this possible: an IR plan, tools and jump kits, playbooks, tabletop exercises, training, and business continuity and disaster recovery plans. After the incident: forensic analysis, root cause analysis and lessons learned.`],
  walk:{t:'Walkthrough: verify an image before analysis',steps:[
   ['Hash the image you are about to analyze.','sha256sum evidence/lantern-pc2.e01',`${sha256hex('lantern-pc2 image (fictional)')}  evidence/lantern-pc2.e01`],
   ['Compare with the hash recorded at collection.','grep lantern-pc2 collection-hashes.txt',`${sha256hex('lantern-pc2 image (fictional)')}  lantern-pc2.e01`],
   ['They match: the image is exactly what was collected. Log the check on the custody form, then analyze a copy.','','']]},
  tips:['Hash at collection, and again before analysis.','Work on copies; keep the master untouched.','Every transfer gets a custody record and a signature.','Tabletop exercises test the plan without touching systems.'],
  terms:[['Write blocker','Hardware or software that stops writes to evidence media.'],['Working copy','A verified copy used for analysis.'],['Jump kit','Ready-to-go tools and media for incident responders.'],['Integrity','Proof that evidence has not changed.']]},
 files:{evidence:D({'ws31-memory.raw':F(SOC_EV_NOW.mem),'ws31-disk.e01':F(SOC_EV_NOW.disk),'usb-k7.img':F(SOC_EV_NOW.usb)}),
  'collection-hashes.txt':F(`# SHA-256 recorded at collection by r.okafor, Dec 8 2026
${sha256hex(SOC_EV.mem)}  ws31-memory.raw
${sha256hex(SOC_EV.disk)}  ws31-disk.e01
${sha256hex(SOC_EV.usb)}  usb-k7.img
`),'custody.csv':F(`item,date,time,from,to,purpose,signed
usb-k7.img,2026-12-08,18:10,evidence locker,r.okafor,imaging,yes
ws31-memory.raw,2026-12-08,21:50,r.okafor,evidence locker,stored after capture,yes
ws31-disk.e01,2026-12-08,22:45,r.okafor,evidence locker,stored after capture,yes
ws31-disk.e01,2026-12-09,08:05,evidence locker,j.baird,analysis,yes
usb-k7.img,2026-12-09,09:00,m.ito,evidence locker,returned after review,yes
ws31-disk.e01,2026-12-09,11:30,j.baird,evidence locker,returned,yes
`)},
 chips:['ls evidence','sha256sum evidence/ws31-memory.raw','sha256sum evidence/ws31-disk.e01','sha256sum evidence/usb-k7.img','cat collection-hashes.txt','cat custody.csv','grep usb-k7 custody.csv'],
 q:[{label:'Evidence file whose hash no longer matches',ph:'file name',check:['ws31-disk.e01','evidence/ws31-disk.e01'],ok:'Right. It was mounted read-write during analysis, which changed it.'},
    {label:'Evidence item with a gap in its chain of custody',ph:'file name',check:['usb-k7.img','evidence/usb-k7.img'],ok:'Right. It went to r.okafor on Dec 8, then came back from m.ito on Dec 9, with no record of the handover between them.'},
    {label:'What does the mismatch on ws31-disk.e01 mean?',choices:['Its integrity can not be proven: document it, and re-image from the original drive if it is still preserved','Nothing: hashes change over time','Delete the image','Update the recorded hash to match'],ok:'Right. Never "fix" a hash. Record what happened and recover integrity from the original if you can.'}],
 chk:[
  {s:'Write blocker',label:'Why use a write blocker when imaging a drive?',choices:['It stops the imaging computer from changing the evidence drive','It makes imaging faster','It encrypts the image','It removes malware'],ok:'Right.'},
  {s:'When to hash',label:'When should you hash a forensic image?',choices:['At collection, and again whenever you verify it before analysis','Only at the end of the case','Never; hashing changes evidence','Only if a court asks'],ok:'Right.'},
  {s:'Tabletop exercise',label:'The IR team talks through a ransomware scenario around a table without touching any systems. What is this?',choices:['A tabletop exercise','A full failover test','A penetration test','A parallel processing test'],ok:'Right. Cheap, and it finds gaps in the plan.'},
  {s:'IR plan',label:'Which document sets out roles, communication paths and phases for handling incidents?',choices:['The incident response plan','The acceptable use policy','The SLA','The asset inventory'],ok:'Right. Playbooks then cover specific incident types.'}],
 hints:['Run sha256sum on each file in evidence/ and compare with collection-hashes.txt.','In custody.csv, follow each item: does every "to" match the next "from"?','usb-k7.img goes to r.okafor, then comes back from m.ito.'],
 learn:'Hash evidence at collection and before analysis, work on copies, use write blockers, and record every transfer on the chain of custody. Prepare with an IR plan, playbooks, jump kits and tabletop exercises.'},

/* ---------- Domain 4: Reporting and Communication (16%) ---------- */
{id:'soc-l16',track:'soc',dom:4,obj:'4.1',name:'Vulnerability reports and action plans',
 objective:'Check a draft monthly vulnerability report against the data and correct it before it goes out.',
 tip:'Compare report-draft.txt with vuln-open.csv and sla.txt.',
 study:{key:[
  `A vulnerability report lists the vulnerabilities, affected hosts, risk scores, mitigations, recurrence and priorities, for the right audience. Compliance reports map results to a standard such as PCI DSS. Action plans name the fix: configuration management, patching, compensating controls, awareness and training, or a change to business requirements.`,
  `Metrics and KPIs show whether the program works: trends over time, top 10 lists, open critical vulnerabilities and zero-days, and how well service level objectives (SLOs) such as "critical fixed within 15 days" are met. Name the stakeholders for each finding, usually the business owner of the system, and send them what they need to act.`,
  `Check the draft against the data before it goes out. A recurring finding means the fix did not reach the root cause, such as an old build image or an unmanaged configuration.`],
  walk:{t:'Walkthrough: count from the data, not from memory',steps:[
   ['Count open critical findings in the data.','grep -c Critical vuln-lantern.csv','2'],
   ['Check each one\'s age against the SLO (critical: 15 days).','grep Critical vuln-lantern.csv','V-88,lib-web,Critical,2026-12-01,open\nV-91,lib-db,Critical,2026-11-20,open'],
   ['V-91 is 19 days old on Dec 9: past the SLO. It goes at the top of the report, with its owner and a date.','','']]},
  tips:['Trends and SLO compliance beat raw counts.','Recurring findings mean the root cause is still there.','Each finding needs an owner and a due date.','Inhibitors (legacy systems, SLAs, MOUs) belong in the report too.'],
  terms:[['SLO','Service level objective: an internal target such as fix time.'],['KPI','Key performance indicator.'],['Recurrence','A fixed finding that has come back.'],['Action plan','The agreed fixes with owners and dates.']]},
 files:{'vuln-open.csv':F(`id,host,owner,severity,first_seen,status
V-2150,shop-web-01,ecommerce,High,2026-11-20,reopened
V-2188,pay-gw-01,payments,Critical,2026-11-28,open
V-2201,mail-01,IT,Medium,2026-11-15,open
V-2207,vpn-gw-01,IT,Critical,2026-11-10,open
V-2215,hr-app-01,HR,High,2026-11-30,open
V-2219,files-01,IT,Critical,2026-12-03,open
V-2223,print-02,IT,Low,2026-12-01,open
`),'sla.txt':F('Fix within (from first_seen): Critical 15 days, High 30 days, Medium 60 days, Low 90 days.\nToday is 2026-12-09.\nreopened = fixed once, then found again.\n'),
  'report-draft.txt':F(`Copperline Outfitters · monthly vulnerability report (DRAFT) · Dec 9 2026
Summary: 2 critical findings are open. All findings are within their SLO.
Top risk: payment gateway (V-2188).
Recurring findings: none.
`),'notes.txt':F('V-2150: fixed on Nov 25. Found again on Dec 6, after shop-web-01 was rebuilt from the old server image.\n')},
 chips:['cat report-draft.txt','cat vuln-open.csv','cat sla.txt','grep Critical vuln-open.csv','grep reopened vuln-open.csv','cat notes.txt'],
 q:[{label:'Open critical findings, from the data',ph:'number',check:numIs(3),ok:'Right: V-2188, V-2207 and V-2219. The draft says 2.'},
    {label:'Finding past its SLO',ph:'V-xxxx',check:a=>/^v-?2207$/.test(a),ok:'Right. Critical, first seen Nov 10: 29 days open against a 15-day SLO.'},
    {label:'Finding that came back after being fixed',ph:'V-xxxx',check:a=>/^v-?2150$/.test(a),ok:'Right. The draft says no recurring findings.'},
    {label:'Best action plan for the recurring finding',choices:['Fix the server build image (configuration management) so the flaw can not return','Close it again','Lower its severity','Exclude the host from scans'],ok:'Right. Patch the source of new builds, not only the running server.'}],
 chk:[
  {s:'Improvement metric',label:'Which metric shows whether vulnerability management is improving over time?',choices:['The trend of open critical findings month by month','The number of scanners owned','The size of the scan report','The number of report pages'],ok:'Right.'},
  {s:'Report audience',label:'Who should get the list of overdue critical findings for their systems?',choices:['The business owners accountable for those systems','Every customer','The scanner vendor','Nobody outside the SOC'],ok:'Right. Owners can approve downtime and budget.'},
  {s:'SLO',label:'"95% of critical findings are fixed within 15 days" is an example of:',choices:['A service level objective (SLO)','A compensating control','An exception','A risk transfer'],ok:'Right.'},
  {s:'Compliance report',label:'A report showing which PCI DSS requirements the scan results satisfy is a:',choices:['Compliance report','Root cause analysis','Lessons-learned report','Threat intelligence report'],ok:'Right.'}],
 hints:['grep Critical vuln-open.csv and count the rows.','Compare each first_seen date with Dec 9 and the SLO days in sla.txt.','grep reopened vuln-open.csv, then read notes.txt.'],
 learn:'Build reports from the data: vulnerabilities, hosts, risk, mitigation, recurrence and priority, for named stakeholders. Track trends and SLO compliance, and treat recurring findings as a root-cause problem.'},

{id:'soc-l17',track:'soc',dom:4,obj:'4.2',name:'SOC metrics: MTTD, response times and SLOs',
 objective:'Calculate the SOC\'s detection and response times for four incidents and find the SLO breach.',
 tip:'Read incidents.csv and slo.txt, then use calc.',
 study:{key:[
  `Mean time to detect (MTTD) runs from when an incident starts to when it is detected. Mean time to respond runs from detection to containment, and mean time to remediate from detection to the fix. Each is the average across incidents. "MTTR" is used for respond, recover, repair or remediate, so always say which one you mean.`,
  `Other useful measures: alert volume, false positive rate, and how often the team meets its SLOs. An SLO is an internal target; an SLA is a contract with a customer. Report trends, not single numbers.`,
  `Metrics change behavior. A team judged only on speed may close alerts without checking them, so pair speed metrics with quality checks such as reopened incidents or missed detections.`],
  walk:{t:'Worked example: two incidents',steps:[
   ['A: started 10:00, detected 13:00, contained 14:00. B: started 09:00, detected 10:00, contained 15:00.','',''],
   ['Time to detect: 3 hours and 1 hour. Average them.','calc (3+1)/2','2'],
   ['Time to respond (detection to containment): 1 hour and 5 hours.','calc (1+5)/2','3']]},
  tips:['MTTD: start to detection.','Mean time to respond: detection to containment.','SLO = internal target; SLA = contract.','Pair speed metrics with quality metrics.'],
  terms:[['MTTD','Mean time to detect.'],['Mean time to respond','Average time from detection to containment.'],['Mean time to remediate','Average time from detection to the fix.'],['Alert volume','Number of alerts in a period; drives workload.']]},
 files:{'incidents.csv':F(`# Beacon Tower SOC · December incidents · each on its own day, local times
id,client,severity,started,detected,contained,resolved
IR-0611,Ledgerline Accounting,High,01:00,03:00,05:00,15:00
IR-0612,Marlow Realty,Medium,08:00,14:00,16:00,20:00
IR-0613,Copperline Outfitters,High,09:00,10:00,17:00,22:00
IR-0614,Halvern Mutual,Medium,11:00,12:00,13:00,18:00
`),'slo.txt':F('Containment SLO, measured from detection:\n  High: within 4 hours\n  Medium: within 8 hours\n')},
 chips:['cat incidents.csv','cat slo.txt','calc '],
 q:[{label:'Mean time to detect, in hours',ph:'hours',check:numIs(2.5),ok:'Right: (2 + 6 + 1 + 1) / 4 = 2.5 hours.'},
    {label:'Mean time to respond (detected to contained), in hours',ph:'hours',check:numIs(3),ok:'Right: (2 + 2 + 7 + 1) / 4 = 3 hours.'},
    {label:'Incident that broke the containment SLO',ph:'IR-xxxx',check:a=>/^(ir-?)?0?613$/.test(a),ok:'Right. A High incident, contained 7 hours after detection against a 4-hour SLO.'}],
 chk:[
  {s:'MTTD',label:'Mean time to detect measures the time from:',choices:['When an incident starts to when it is detected','Detection to containment','Containment to recovery','The report to lessons learned'],ok:'Right.'},
  {s:'Alert volume',label:'Alert volume doubles and the team stays the same size. Which metric is most likely to get worse?',choices:['Mean time to respond','The number of assets','The patch success rate','SIEM uptime'],ok:'Right. More alerts per analyst means slower handling.'},
  {s:'Meaningful metric',label:'Which is a meaningful SOC metric for leadership?',choices:['Time to contain high-severity incidents against the SLO','The number of log lines collected','How many dashboards exist','The SIEM license number'],ok:'Right.'},
  {s:'Gamed metric',label:'Analysts close alerts fast without checking them to hit a time target. What is the problem?',choices:['The metric is being gamed; pair speed with quality checks','Nothing, faster is always better','The SIEM is broken','Alerts are too slow'],ok:'Right.'}],
 hints:['Detect times: started to detected for each row (2, 6, 1, 1 hours).','Respond times: detected to contained (2, 2, 7, 1 hours). calc (2+2+7+1)/4','Compare each High incident\'s response time with the 4-hour SLO.'],
 learn:'MTTD is start to detection; mean time to respond is detection to containment; mean time to remediate is detection to fix. Say which MTTR you mean, report trends against SLOs, and pair speed with quality.'},

{id:'soc-l18',track:'soc',dom:4,obj:'4.2',name:'Incident communication and escalation',
 objective:'Decide who hears what during an incident, and where each fact belongs in the report.',
 tip:'Read the notes, then sort each item in the Lab tab.',
 study:{key:[
  `The IR plan names who can declare an incident and how it escalates. Identify stakeholders early: leadership, legal, public relations, HR, IT owners, and outside parties such as customers, regulators and law enforcement. Legal counsel guides regulatory reporting, because laws can set deadlines and content. Leadership, advised by legal, decides on law enforcement. PR handles media and customer messages.`,
  `Share on a need-to-know basis, especially for insider cases, and use an out-of-band channel (a separate chat or phone bridge) if the attacker may be reading company email.`,
  `An incident report covers who, what, when, where and why: an executive summary, the timeline, scope and impact, evidence, and recommendations, followed by root cause and lessons learned.`],
  walk:{t:'Worked example: the first hour at Marlow Realty',steps:[
   ['A mailbox was taken over and sent fake bank details to clients.','','Declare an incident; the incident manager leads'],
   ['Client money may be at risk, and laws may require notices.','','Escalate to leadership and legal counsel'],
   ['The attacker could still read email.','','Coordinate on a phone bridge, not company email']]},
  tips:['Legal early when regulated data may be involved.','PR speaks to media and customers; analysts do not.','Insider cases: need to know, and involve HR.','Out-of-band channels if email may be compromised.'],
  terms:[['Escalation','Moving an incident to a higher level of authority.'],['Out-of-band','Communication outside the possibly compromised systems.'],['Stakeholder','Anyone affected by or responsible for the response.'],['Regulatory reporting','Notices a law requires, often with deadlines.']]},
 sort:{title:'IR-0616 · Harbor Credit Union · comms plan',sub:'Sort each item.',groups:[
  {t:'Escalate to',opts:['Legal counsel','Public relations','Human resources','Executive leadership'],items:[
   ['Member data may have been exposed, and laws may require notices',0],['A reporter asks for comment on the outage',1],['Evidence suggests an employee copied files before resigning',2],['Ransomware has stopped every branch and the attackers demand payment',3]]},
  {t:'Report section',opts:['Executive summary','Timeline','Scope and impact','Recommendations','Evidence'],items:[
   ['Three sentences for the board: what happened, the impact, the status',0],['02:14 alert, 02:31 host isolated, 03:10 memory captured',1],['3 servers and 1,200 member records affected; branches down 6 hours',2],['Turn on MFA for the VPN and alert on new admin accounts',3],['Hashes of the disk images and the chain of custody forms',4]]}]},
 chk:[
  {s:'Legal early',label:'Why involve legal counsel early in a possible data breach?',choices:['Laws may set notification deadlines and content','Legal must reimage the servers','To write firewall rules','To answer reporters'],ok:'Right.'},
  {s:'Need to know',label:'During an active insider investigation, who should know the details?',choices:['Only the people who need to, so the suspect is not tipped off','The whole company','The suspect\'s team','Social media followers'],ok:'Right.'},
  {s:'Out-of-band comms',label:'Attackers may be reading company email during the incident. How should the team communicate?',choices:['Through an out-of-band channel, such as a separate chat or phone bridge','Keep using company email','Post updates publicly','Stop communicating'],ok:'Right.'},
  {s:'Law enforcement',label:'Who decides whether to involve law enforcement?',choices:['Leadership, advised by legal counsel, as the IR plan sets out','The first analyst on shift','The attacker','The cloud provider'],ok:'Right.'}],
 hints:['Regulated data and notices: legal. Media: PR. An employee: HR. Business-wide crisis and ransom: leadership.','Board-level sentences: executive summary. Times: timeline.','Affected systems and records: scope and impact. What to do next: recommendations.'],
 learn:'Follow the IR plan for declaration and escalation. Bring in legal for regulated data, PR for media and customers, HR for insiders, and leadership for business-wide decisions. Share on a need-to-know basis, go out-of-band if needed, and structure the report: summary, timeline, scope, evidence, recommendations.'},

{id:'soc-l19',track:'soc',dom:4,obj:'4.2',name:'Root cause and lessons learned',
 objective:'Finish the Tidelock post-incident review: dwell time, the control that would have stopped it, and the root cause.',
 tip:'Read timeline.txt, five-whys.txt and exceptions.txt.',
 study:{key:[
  `Root cause analysis looks past the symptoms (encrypted servers) to why the attack was possible. The five whys technique keeps asking why until you reach a cause you can fix, usually a process or control gap rather than a person.`,
  `Dwell time is how long the attacker was inside before detection, from initial access to the first alert. Long dwell time points to gaps in detection.`,
  `Hold the lessons-learned meeting soon after the incident, keep it blameless so people say what really happened, and turn findings into owned, dated actions: control changes, new detections, playbook updates and training.`],
  walk:{t:'Worked example: five whys at the bakery',steps:[
   ['Why did the shop site show a defaced page?','','An attacker changed it through the admin panel'],
   ['Why could they log in? Why was the password known? Why was it never changed?','','The site launched with the vendor\'s default admin password'],
   ['Why was the default kept?','','The launch checklist had no step for changing defaults. Fix the checklist.']]},
  tips:['Symptoms are not causes: keep asking why.','Dwell time = initial access to detection.','Blameless reviews surface real causes.','Every lesson becomes an action with an owner and a date.'],
  terms:[['Root cause','The underlying reason an incident was possible.'],['Five whys','Repeatedly asking why to reach the root cause.'],['Dwell time','Time an attacker is present before detection.'],['Blameless review','A review that fixes systems, not people.']]},
 files:{'timeline.txt':F(`IR-0615 · Tidelock Logistics (fictional) · times local
Dec 1 22:00  VPN login as adm.kline from 203.0.113.140 (password only)
Dec 1 22:26  RDP from the VPN to TL-JUMP-01
Dec 2 01:12  New service "UpdSvc" installed on TL-JUMP-01
Dec 4 23:50  Files staged on TL-FS-02
Dec 5 01:45  Encryption starts on the file servers
Dec 5 02:00  First EDR alert: ransomware behavior on TL-FS-02
Dec 5 02:31  TL-FS-02 isolated
`),'five-whys.txt':F(`Five whys · IR-0615
1. Why were the file servers encrypted?   Ransomware ran with domain admin rights.
2. Why did it have domain admin rights?   The attacker used the adm.kline account.
3. Why could they use adm.kline?          They logged in to the VPN with its password.
4. Why did the password alone work?       The legacy VPN group was exempt from MFA.
5. Why was the group exempt?              (see exceptions.txt)
Note: adm.kline reused this password on a hobby forum that was breached in 2025.
`),'exceptions.txt':F('EXC-2024-07 · legacy VPN group exempt from MFA\n  reason: old VPN client did not support push approval\n  owner: (none)\n  expiry: (none)\n  last review: never\n')},
 chips:['cat timeline.txt','cat five-whys.txt','cat exceptions.txt','calc '],
 q:[{label:'Dwell time, initial access to first alert, in hours',ph:'hours',check:a=>numIs(76)(a)||/^3 days?,? (and )?4 hours?$/.test(a),ok:'Right: Dec 1 22:00 to Dec 5 02:00 is 3 days and 4 hours, 76 hours.'},
    {label:'Control that would have blocked the initial access',ph:'control',check:a=>/^(mfa|multi-?factor( authentication)?|enforce mfa|mfa on (the )?vpn|2fa|two-factor( authentication)?)$/.test(a),ok:'Right. The password was known; a second factor would have stopped the login.'},
    {label:'Root cause',choices:['An MFA exception with no owner or expiry left an admin account protected only by a reused password','The EDR alert came too late','The file servers were too full','The attacker was highly skilled'],ok:'Right. Fix the exception process, enforce MFA everywhere, and add detection for new services and staging.'}],
 chk:[
  {s:'Five whys',label:'The "five whys" technique is used to:',choices:['Dig past symptoms to the underlying cause','Count incidents per week','Decide who to blame','Pick a backup type'],ok:'Right.'},
  {s:'When to review',label:'When should the lessons-learned meeting happen?',choices:['Soon after the incident closes, while details are fresh','A year later at the annual review','Before containment','Only if the attacker is caught'],ok:'Right.'},
  {s:'Blameless review',label:'Why run lessons learned without blame?',choices:['People share what really happened, so fixes target the real causes','It is faster','Auditors require it','So nobody has to attend'],ok:'Right.'},
  {s:'Dwell time',label:'What is dwell time?',choices:['How long an attacker was in the environment before detection','How long containment took','How long the backup takes','How long the review meeting lasted'],ok:'Right.'}],
 hints:['From Dec 1 22:00 to Dec 5 02:00: three days plus four hours. calc 3*24+4','The VPN accepted a password alone. What second check was missing?','Read exceptions.txt: who owned the MFA exception, and when did it expire?'],
 learn:'Find the root cause with five whys, measure dwell time from initial access to detection, and run blameless lessons-learned reviews that end in owned, dated actions.'},

{id:'soc-l20',track:'soc',dom:4,obj:'4.1, 4.2',name:'Writing the executive summary',
 objective:'Build the executive summary for the Tidelock incident: what goes in, what goes in the appendix, and what stays out.',
 tip:'Read the notes, then sort each sentence in the Lab tab.',
 study:{key:[
  `An executive summary is for people who decide, not people who investigate. Lead with business impact, current status and the decisions or resources you need. Use plain words and numbers they care about: hours down, records affected, money, dates.`,
  `Technical detail (command lines, hashes, rule names, log extracts) goes in the appendix, where analysts and auditors can check it. Leave out blame, guesses presented as facts, and anything you can not support.`,
  `When something is not known yet, say so, and say when you will update. Each recommendation names the action, an owner, a deadline and the rough cost or effort.`],
  walk:{t:'Worked example: one sentence, rewritten',steps:[
   ['Analyst draft: "EDR rule R-1182 fired on FS-02 at 02:00:07 (PID 4412, encoded PowerShell)."','','Appendix material'],
   ['Executive version: "Ransomware stopped 2 of 9 warehouses for 6 hours on Dec 5. It is contained, and we found no sign that customer data left the network."','','Impact, status, data question answered'],
   ['Then the ask: "Approve MFA for all remote access by Jan 15, about $4,000, owner: IT director."','','A decision with owner, date and cost']]},
  tips:['Lead with impact, status and the ask.','Plain language; numbers that matter to the business.','Unknown? Say so, and when you will update.','No blame, no speculation.'],
  terms:[['Executive summary','Short opening section for decision makers.'],['Appendix','Supporting technical detail at the end of a report.'],['Recommendation','An action with an owner, deadline and cost.'],['Status','Where the incident stands now: contained, recovering, closed.']]},
 sort:{title:'IR-0615 · report for Tidelock leadership',sub:'Sort each sentence.',groups:[
  {t:'Where does it belong?',opts:['Executive summary','Technical appendix','Leave it out'],items:[
   ['Ransomware stopped 2 of 9 warehouses for 6 hours; no customer data left the network.',0],['Recommend MFA on all remote access by Jan 15 (about $4,000); owner: IT director.',0],['Status: contained; recovery finished Dec 6; extra monitoring continues for 30 days.',0],['The encoded PowerShell command line and the decoded script',1],['SHA-256 hashes of every collected image',1],['The night-shift analyst was slow and should be replaced.',2],['A rival company probably hired the attackers.',2]]}]},
 q:[{label:'Which opening sentence fits an executive summary best?',choices:['On Dec 5, ransomware stopped 2 warehouses for 6 hours; it is contained and no data was taken.','At 02:00:07, EDR rule R-1182 fired on TL-FS-02 (PID 4412).','Elite hackers got past every defense we had.','See the appendix for details.'],ok:'Right: impact, time, status and the data question in one sentence.'}],
 chk:[
  {s:'Lead with',label:'What should an executive summary lead with?',choices:['Business impact, current status and decisions needed','Raw log lines','Tool names and versions','Every alert in order'],ok:'Right.'},
  {s:'Avoid jargon',label:'An executive summary should avoid:',choices:['Unexplained technical jargon','Numbers','Dates','Recommendations'],ok:'Right. Numbers and dates help; jargon gets in the way.'},
  {s:'Good recommendation',label:'A good recommendation in a report includes:',choices:['The action, an owner, a deadline and the cost or effort','Only the action','Only the tool name','Who caused the problem'],ok:'Right.'},
  {s:'Unknowns',label:'You do not yet know whether data was copied out. How should the summary say it?',choices:['State what is known, what is not yet known, and when you will update','Say no data was taken','Say all data was taken','Leave it out'],ok:'Right. Accuracy keeps trust.'}],
 hints:['Impact, status and decisions: executive summary.','Command lines and hashes: appendix.','Blame and guesses: leave out.'],
 learn:'Write executive summaries for decision makers: impact, status and the ask, in plain language with real numbers. Put technical detail in the appendix, leave out blame and speculation, flag unknowns, and give each recommendation an owner, date and cost.'}
]);
