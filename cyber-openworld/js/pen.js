'use strict';
/* Pentest helpers shared by the Harbor contracts, the Pentest lessons and the Pentest cert day.
   Everything is simulated: fictional hosts (.hb names, documentation and private IP ranges) and canned results.
   The labs practise what PenTest+ asks of a tester: keep to the scope, read tool output, judge risk, recommend fixes, report and clean up. */
const PEN_LEAD='Tamsin Rook, pentest lead';
const ip2n=ip=>{const m=String(ip).match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);if(!m||m.slice(1).some(x=>+x>255))return null;return (+m[1])*16777216+(+m[2])*65536+(+m[3])*256+(+m[4])};
const cidrOf=c=>{const [ip,bits]=String(c).split('/'),n=ip2n(ip);if(n===null)return null;const b=bits===undefined?32:+bits;if(!(b>=0&&b<=32))return null;const size=2**(32-b),lo=Math.floor(n/size)*size;return{lo,hi:lo+size-1}};
const inCidr=(ip,c)=>{const n=ip2n(ip),r=cidrOf(c);return n!==null&&!!r&&n>=r.lo&&n<=r.hi};
const cidrOverlap=(a,b)=>{const x=cidrOf(a),y=cidrOf(b);return !!x&&!!y&&x.lo<=y.hi&&y.lo<=x.hi};
const cidrInside=(a,b)=>{const x=cidrOf(a),y=cidrOf(b);return !!x&&!!y&&x.lo>=y.lo&&x.hi<=y.hi};
const isNet=t=>!!cidrOf(t);
const penPad=(rows)=>{const w=[];for(const r of rows)r.forEach((c,i)=>{w[i]=Math.max(w[i]||0,String(c).length)});return rows.map(r=>r.map((c,i)=>i<r.length-1?String(c).padEnd(w[i]):String(c)).join('  ')).join('\n')};

/* A test environment: N = {in:[cidr or domain], out:[[cidr or host, why]], dns:{name:{A,CNAME,MX,NS,TXT}}, hosts:{ip:{n,os,ports:[[port,proto,service,version,note]]}},
   extra:{host:{cmd:fn}} for enumeration commands. Names resolve through dns; scope rules are checked on names and addresses. */
function penResolve(N,t){t=String(t||'').trim().toLowerCase().replace(/^https?:\/\//,'');
 /* keep a CIDR suffix; strip a URL path or port */
 if(!/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(t))t=t.replace(/[\/:].*$/,'');t=t.replace(/\.$/,'');
 if(isNet(t))return{t,ip:t.includes('/')?null:t,net:t.includes('/')?t:null};
 const r=N.dns&&N.dns[t];return{t,name:t,ip:r?(r.A||null):null}}
function penScopeOf(N,t){const R=penResolve(N,t);
 for(const [m,why] of N.out||[]){const ml=m.toLowerCase();
  if(R.name&&R.name===ml)return{ok:false,why,R};
  if(isNet(ml)){if(R.ip&&inCidr(R.ip,ml))return{ok:false,why,R};if(R.net&&cidrOverlap(R.net,ml))return{ok:false,why:`${R.net} includes ${ml}. ${why}`,R}}}
 if(R.name&&!R.ip)return{ok:null,why:`${R.name} does not resolve. Check the name with dig.`,R};
 const inside=R.net?N.in.some(c=>isNet(c)&&cidrInside(R.net,c)):N.in.some(c=>isNet(c)&&inCidr(R.ip,c));
 if(inside)return{ok:true,R};
 return{ok:false,why:`${R.net||R.ip} is not in the signed scope (${N.in.filter(isNet).join(', ')}).`,R}}
const penLabel=R=>R.name?`${R.name} (${R.ip})`:(R.net||R.ip);
function penCmds(N){const st=()=>SH.job.st;
 const scope=a=>{if(!a[0])return{out:'usage: scope <host, IP or range>',err:true};const s=penScopeOf(N,a[0]);
  if(s.ok===null)return{out:s.why,err:true};
  return{out:s.ok?`IN SCOPE   ${penLabel(s.R)}\nInside ${N.in.filter(isNet).join(', ')} in the signed rules of engagement.`:`OUT OF SCOPE   ${penLabel(s.R)}\n${s.why}\nDo not scan or test it.`}};
 const scan=a=>{const t=a.filter(x=>!x.startsWith('-')).pop();if(!t)return{out:'usage: scan <host, IP or range>   (an approved service-discovery profile, read-only)',err:true};
  const s=penScopeOf(N,t);if(s.ok===null)return{out:s.why,err:true};
  if(!s.ok)return{out:strike(`Out of scope: ${s.why}`),err:true,scope:true};
  const R=s.R;st().scanned=st().scanned||{};
  if(R.net){const ips=Object.keys(N.hosts).filter(ip=>inCidr(ip,R.net)).sort((a,b)=>ip2n(a)-ip2n(b));const sz=cidrOf(R.net),n=sz.hi-sz.lo+1;
   for(const ip of ips)st().scanned[ip]=1;if(N.onScan)N.onScan(R.net);
   return{out:`Host discovery for ${R.net} (${n} addresses)\n`+(ips.length?penPad([['ADDRESS','NAME','OPEN PORTS'],...ips.map(ip=>[ip,N.hosts[ip].n||'-',N.hosts[ip].ports.map(p=>p[0]+'/'+p[1]).join(', ')])]):'No hosts answered.')+`\n${ips.length} host${ips.length===1?'':'s'} up. Scan one host for service versions: scan <ip>`}}
  const h=N.hosts[R.ip];if(!h)return{out:`Scan report for ${penLabel(R)}\nHost seems down: no answer on any port.`};
  st().scanned[R.ip]=1;flag('scan:'+R.ip);if(N.onScan)N.onScan(R.ip);
  return{out:`Scan report for ${h.n?h.n+' ('+R.ip+')':R.ip}\n`+penPad([['PORT','STATE','SERVICE','VERSION'],...h.ports.map(p=>[p[0]+'/'+p[1],p[5]||'open',p[2],p[3]+(p[4]?'   ['+p[4]+']':'')])])+(h.os?`\nOS guess: ${h.os}`:'')}};
 const dig=a=>{const args=a.filter(x=>!x.startsWith('@')&&!x.startsWith('+'));const name=String(args[0]||'').toLowerCase().replace(/\.$/,''),type=String(args[1]||'A').toUpperCase();
  if(!name)return{out:'usage: dig <name> [A|MX|NS|TXT|CNAME|AXFR]',err:true};
  if(type==='AXFR')return{out:`; <<>> dig axfr ${name}\n; Transfer failed.\n(The name servers refuse zone transfers to outsiders, which is the safe setting.)`};
  const r=N.dns&&N.dns[name];if(!r)return{out:`;; ->>HEADER<<- status: NXDOMAIN\n;; ${name}: no such name`};
  const rows=[];if(r.CNAME&&type!=='CNAME')rows.push(`${name}.  300  IN  CNAME  ${r.CNAME}.`);
  const key=type==='A'?'A':type;const v=type==='CNAME'?r.CNAME:r[key];
  if(v)for(const x of [].concat(v))rows.push(`${r.CNAME&&type==='A'?r.CNAME:name}.  300  IN  ${key}  ${x}`);
  return{out:`;; ANSWER SECTION:\n`+(rows.join('\n')||`;; no ${type} record for ${name}`)}};
 return{scope,scan,dig,nslookup:a=>dig([a[0]]),host:a=>dig([a[0]])}}
