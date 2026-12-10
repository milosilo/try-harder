'use strict';
/* Simulated shell for contracts: a virtual file system, common commands and pipes.
   Nothing here touches a real system. A job can add commands (job.cmds) and scope rules (job.scopeCheck). */
const D=(c,o)=>Object.assign({d:1,c},o||{}),F=(t,o)=>Object.assign({t},o||{});
const SH={job:null,root:null,cwd:[],home:[],hist:[]};

function shStart(job){
 const user=job.user||'analyst';SH.job=job;SH.hist=[];
 SH.root=job.root||D({home:D({[user]:job.fs||D({})})});
 SH.home=job.home||['home',user];SH.cwd=(job.start||SH.home).slice()}
const shNode=p=>{let n=SH.root;for(const x of p){if(!n.d||!n.c[x])return null;n=n.c[x]}return n};
const shPath=p=>'/'+p.join('/');
const shPretty=()=>{const h=SH.home,c=SH.cwd;if(c.length>=h.length&&h.every((x,i)=>c[i]===x))return '~'+(c.length>h.length?'/'+c.slice(h.length).join('/'):'');return shPath(c)};
function shResolve(arg){let p;if(!arg||arg==='~')return SH.home.slice();
 if(arg.startsWith('~/')){p=SH.home.slice();arg=arg.slice(2)}else if(arg.startsWith('/'))p=[];else p=SH.cwd.slice();
 for(const s of arg.split('/')){if(!s||s==='.')continue;if(s==='..')p.pop();else p.push(s)}return p}
const shGet=arg=>{const p=shResolve(arg);return{p,n:shNode(p)}};
const shText=n=>typeof n.t==='function'?n.t():n.t;

/* tokenize one command: quotes and backslash escapes */
function shTok(s){const out=[];let cur='',q=null,has=false;
 for(let i=0;i<s.length;i++){const ch=s[i];
  if(q){if(ch===q)q=null;else if(ch==='\\'&&q==='"'&&i+1<s.length&&'$`"\\'.includes(s[i+1]))cur+=s[++i];else cur+=ch;continue}
  if(ch==='"'||ch==="'"){q=ch;has=true;continue}
  if(ch==='\\'&&i+1<s.length){cur+=s[++i];has=true;continue}
  if(/\s/.test(ch)){if(cur||has){out.push(cur);cur='';has=false}continue}
  cur+=ch}
 if(cur||has)out.push(cur);return out}
/* split a line on pipes that are not inside quotes */
function shSplit(line){const parts=[];let cur='',q=null;for(const ch of line){if(q){if(ch===q)q=null;cur+=ch;continue}if(ch==='"'||ch==="'"){q=ch;cur+=ch;continue}if(ch==='|'){parts.push(cur);cur='';continue}cur+=ch}parts.push(cur);return parts.map(x=>x.trim())}

const flags=(a,known)=>{const f={},rest=[];for(let i=0;i<a.length;i++){const x=a[i];
 if(x.startsWith('-')&&x.length>1&&!/^-\d+$/.test(x)){const s=x.slice(1);for(let k=0;k<s.length;k++){const ch=s[k];if(known&&known[ch]==='v'){f[ch]=k+1<s.length?s.slice(k+1):a[++i];break}f[ch]=true}}else rest.push(x)}return{f,rest}};
const lines=s=>s===''?[]:s.replace(/\n$/,'').split('\n');
const err=m=>({out:m,err:true});
function readIn(args,stdin,cmd){if(!args.length)return{text:stdin??''};let all='';
 for(const a of args){const {n}=shGet(a);if(!n)return{e:`${cmd}: ${a}: No such file or directory`};if(n.d)return{e:`${cmd}: ${a}: Is a directory`};
  if(n.deny)return{e:`${cmd}: ${a}: Permission denied`};const t=shText(n);all+=t.endsWith('\n')?t:t+'\n'}return{text:all}}
const permOf=(n,name)=>n.m||(n.d?'drwxr-xr-x':'-rw-r--r--');
const MON=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
function lsLong(n,name){const u=n.o||(SH.job.user||'analyst'),g=n.g||u,sz=n.d?4096:(n.sz||shText(n).length);return `${permOf(n)} 1 ${u.padEnd(7)} ${g.padEnd(7)} ${String(sz).padStart(6)} ${n.date||'Dec  8 22:14'} ${name}${n.d?'/':''}`}

const CMDS={
 help:()=>({out:'Commands: ls [-la] cd pwd cat head tail grep [-icvn] wc sort uniq [-c] cut awk find file strings base64 [-d] calc echo whoami id hostname history clear exit\nPipes work: grep Failed auth.log | wc -l\nThe contract may add tools of its own: '+(Object.keys(SH.job.cmds||{}).join(', ')||'none')+'.\nPut what you find in the Findings panel.'}),
 pwd:()=>({out:shPath(SH.cwd)}),
 whoami:()=>({out:SH.job.user||'analyst'}),
 id:()=>{const u=SH.job.user||'analyst';return{out:`uid=1000(${u}) gid=1000(${u}) groups=1000(${u})${SH.job.groups?','+SH.job.groups:''}`}},
 hostname:()=>({out:SH.job.host||'laptop'}),
 date:()=>({out:'Tue Dec  8 23:14:07 UTC 2026'}),
 uname:a=>({out:a.includes('-a')?`Linux ${SH.job.host||'laptop'} 6.8.0-49-generic #49-Ubuntu SMP x86_64 GNU/Linux`:'Linux'}),
 echo:a=>({out:a.join(' ')}),
 clear:()=>({clear:true,out:''}),
 history:()=>({out:SH.hist.map((h,i)=>String(i+1).padStart(4)+'  '+h).join('\n')}),
 ls:a=>{const {f,rest}=flags(a);const tg=rest.length?rest:['.'];const outs=[];
  for(const t of tg){const {n}=shGet(t);if(!n)return err(`ls: cannot access '${t}': No such file or directory`);
   if(!n.d){outs.push(f.l?lsLong(n,t):t);continue}
   if(n.deny)return err(`ls: cannot open directory '${t}': Permission denied`);
   let names=Object.keys(n.c).sort((x,y)=>x.replace(/^\./,'').localeCompare(y.replace(/^\./,'')));if(!f.a)names=names.filter(k=>!k.startsWith('.'));
   if(tg.length>1)outs.push(t+':');
   if(f.l){if(f.a)outs.push(lsLong(D({}),'.'),lsLong(D({}),'..'));for(const k of names)outs.push(lsLong(n.c[k],k))}
   else outs.push((f.a?['.','..']:[]).concat(names.map(k=>n.c[k].d?k+'/':k)).join('   ')||'')}
  return{out:outs.join('\n')}},
 cd:a=>{const t=a[0]||'~',{p,n}=shGet(t);if(!n)return err(`cd: ${t}: No such file or directory`);if(!n.d)return err(`cd: ${t}: Not a directory`);if(n.deny)return err(`cd: ${t}: Permission denied`);SH.cwd=p;return{out:''}},
 cat:(a,stdin)=>{if(!a.length&&stdin==null)return err('cat: which file? Try: cat notes.txt');const r=readIn(a,stdin,'cat');return r.e?err(r.e):{out:r.text.replace(/\n$/,'')}},
 head:(a,stdin)=>{const {f,rest}=flags(a,{n:'v'});let k=10;const num=rest.find(x=>/^-\d+$/.test(x));if(num){k=-num;rest.splice(rest.indexOf(num),1)}if(f.n)k=parseInt(f.n,10)||10;const r=readIn(rest,stdin,'head');return r.e?err(r.e):{out:lines(r.text).slice(0,k).join('\n')}},
 tail:(a,stdin)=>{const {f,rest}=flags(a,{n:'v'});let k=10;const num=rest.find(x=>/^-\d+$/.test(x));if(num){k=-num;rest.splice(rest.indexOf(num),1)}if(f.n)k=parseInt(String(f.n).replace('+',''),10)||10;const r=readIn(rest,stdin,'tail');return r.e?err(r.e):{out:lines(r.text).slice(-k).join('\n')}},
 grep:(a,stdin)=>{const {f,rest}=flags(a,{e:'v'});const pat=f.e||rest.shift();if(pat==null)return err('usage: grep [-i] [-v] [-c] [-n] [-r] PATTERN [FILE...]');
  let re;try{re=new RegExp(f.F?pat.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'):pat,f.i?'i':'')}catch(e){re=new RegExp(pat.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),f.i?'i':'')}
  const test=l=>re.test(l)!==!!f.v;const res=[];let count=0;
  const scan=(text,label)=>{lines(text).forEach((l,i)=>{if(test(l)){count++;res.push((label?label+':':'')+(f.n?(i+1)+':':'')+l)}})};
  if(f.r){const base=rest[0]||'.';const walk=(n,p)=>{if(n.d){for(const k of Object.keys(n.c))walk(n.c[k],p+'/'+k)}else if(!n.deny)scan(shText(n),p)};const {n}=shGet(base);if(!n)return err(`grep: ${base}: No such file or directory`);walk(n,base.replace(/\/$/,''));}
  else if(rest.length){for(const x of rest){const r=readIn([x],null,'grep');if(r.e)return err(r.e);scan(r.text,rest.length>1?x:'')}}
  else scan(stdin??'','');
  return{out:f.c?String(count):res.join('\n')}},
 wc:(a,stdin)=>{const {f,rest}=flags(a);const r=readIn(rest,stdin,'wc');if(r.e)return err(r.e);const L=lines(r.text).length,W=r.text.split(/\s+/).filter(Boolean).length,C=r.text.length;
  if(f.l)return{out:String(L)};if(f.w)return{out:String(W)};if(f.c)return{out:String(C)};return{out:`${String(L).padStart(7)}${String(W).padStart(8)}${String(C).padStart(8)}`+(rest[0]?' '+rest[0]:'')}},
 sort:(a,stdin)=>{const {f,rest}=flags(a,{k:'v',t:'v'});const r=readIn(rest,stdin,'sort');if(r.e)return err(r.e);let L=lines(r.text);const key=l=>{if(!f.k)return l;const k=parseInt(f.k,10)-1;const parts=f.t?l.split(f.t):l.trim().split(/\s+/);return parts.slice(k).join(' ')};
  L.sort((x,y)=>f.n?(parseFloat(key(x))||0)-(parseFloat(key(y))||0):key(x).localeCompare(key(y)));if(f.r)L.reverse();if(f.u)L=[...new Set(L)];return{out:L.join('\n')}},
 uniq:(a,stdin)=>{const {f,rest}=flags(a);const r=readIn(rest,stdin,'uniq');if(r.e)return err(r.e);const out=[];let prev=null,c=0;const push=()=>{if(prev!==null)out.push(f.c?String(c).padStart(7)+' '+prev:prev)};
  for(const l of lines(r.text)){if(l===prev)c++;else{push();prev=l;c=1}}push();return{out:out.join('\n')}},
 cut:(a,stdin)=>{const {f,rest}=flags(a,{d:'v',f:'v'});if(!f.f)return err('usage: cut -d DELIM -f N [FILE]');const r=readIn(rest,stdin,'cut');if(r.e)return err(r.e);const d=f.d||'\t';
  const sel=[];for(const part of String(f.f).split(',')){const m=part.match(/^(\d+)?-(\d+)?$/);if(m){const lo=+(m[1]||1),hi=+(m[2]||99);for(let i=lo;i<=hi;i++)sel.push(i)}else sel.push(+part)}
  return{out:lines(r.text).map(l=>{const p=l.split(d);return sel.filter(i=>i<=p.length).map(i=>p[i-1]).join(d)}).join('\n')}},
 awk:(a,stdin)=>{const {f,rest}=flags(a,{F:'v'});const prog=rest.shift()||'';const m=prog.match(/^\s*\{\s*print\s+([^}]*)\}\s*$/);if(!m)return err("awk: this lab only supports awk '{print $N}' (and -F)");
  const r=readIn(rest,stdin,'awk');if(r.e)return err(r.e);const cols=m[1].split(',').map(x=>x.trim());
  return{out:lines(r.text).map(l=>{const p=f.F?l.split(f.F):l.trim().split(/\s+/);return cols.map(c=>c==='$0'?l:c.startsWith('$')?(c==='$NF'?p[p.length-1]:p[+c.slice(1)-1]??''):c.replace(/^"|"$/g,'')).join(' ')}).join('\n')}},
 find:a=>{let base='.',i=0;if(a[0]&&!a[0].startsWith('-')){base=a[0];i=1}const opt={};for(;i<a.length;i++){if(a[i]==='-name'||a[i]==='-iname'){opt.name=a[++i];opt.ci=a[i-1]==='-iname'}else if(a[i]==='-type')opt.type=a[++i]}
  const {n}=shGet(base);if(!n)return err(`find: '${base}': No such file or directory`);const re=opt.name?new RegExp('^'+opt.name.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.')+'$',opt.ci?'i':''):null;const out=[];
  const walk=(nd,p,name)=>{const okT=!opt.type||(opt.type==='d'?nd.d:!nd.d);if(okT&&(!re||re.test(name)))out.push(p);if(nd.d&&!nd.deny)for(const k of Object.keys(nd.c).sort())walk(nd.c[k],p+'/'+k,k)};
  walk(n,base.replace(/\/$/,'')||'/',base.split('/').pop()||base);return{out:out.join('\n')}},
 file:a=>{if(!a[0])return err('usage: file FILE');return{out:a.map(x=>{const {n}=shGet(x);if(!n)return `${x}: cannot open`;if(n.d)return `${x}: directory`;return `${x}: ${n.ft||(/\.(png|jpg)$/i.test(x)?'image data':/\.(exe|dll)$/i.test(x)?'PE32+ executable (GUI) x86-64, for MS Windows':/\.sh$/.test(x)?'Bourne-Again shell script, ASCII text executable':'ASCII text')}`}).join('\n')}},
 strings:a=>{const r=readIn(a,null,'strings');return r.e?err(r.e):{out:lines(r.text).filter(l=>/[ -~]{4,}/.test(l)).join('\n')}},
 base64:(a,stdin)=>{const {f,rest}=flags(a);const r=readIn(rest,stdin,'base64');if(r.e)return err(r.e);try{if(!f.d)return{out:btoa(r.text.replace(/\n$/,''))};
  /* PowerShell -enc strings are UTF-16LE: every second byte is zero */
  const t=atob(r.text.replace(/\s+/g,''));if(t.length>3&&[...t].every((c,i)=>i%2===0||c==='\0'))return{out:t.replace(/\0/g,'')+'\n(decoded as UTF-16LE text, the way PowerShell -EncodedCommand stores it)'};return{out:t}}catch(e){return err('base64: invalid input')}},
 sudo:(a,stdin,ctx)=>{const j=SH.job;if(a[0]==='-l')return{out:j.sudoL||`Sorry, user ${j.user||'analyst'} may not run sudo on ${j.host||'laptop'}.`};if(!j.sudo)return err(`${j.user||'analyst'} is not in the sudoers file. This incident will be reported.`);return shRun(a.join(' '),stdin,ctx)},
 nano:()=>err('Editors are off in this lab. Read files with cat, and record changes in the Findings panel.'),
 vim:()=>err('Editors are off in this lab. Read files with cat, and record changes in the Findings panel.'),
 rm:()=>err('rm: this is evidence. The lab is read-only.'),
};
/* calc: safe arithmetic for subnetting and counting (no eval) */
function calcEval(src){const s=src.replace(/\s+/g,'').replace(/x/gi,'*');let i=0;
 const num=()=>{const m=s.slice(i).match(/^\d+(\.\d+)?/);if(!m)throw new Error('bad expression');i+=m[0].length;return parseFloat(m[0])};
 const atom=()=>{if(s[i]==='('){i++;const v=expr();if(s[i++]!==')')throw new Error('missing )');return v}if(s[i]==='-'){i++;return -atom()}return num()};
 const pow=()=>{const b=atom();if(s[i]==='^'||s.startsWith('**',i)){i+=s[i]==='^'?1:2;return Math.pow(b,pow())}return b};
 const term=()=>{let v=pow();while((s[i]==='*'&&s[i+1]!=='*')||s[i]==='/'||s[i]==='%'){const op=s[i++],r=pow();v=op==='*'?v*r:op==='/'?v/r:v%r}return v};
 const expr=()=>{let v=term();while(s[i]==='+'||s[i]==='-'){const op=s[i++],r=term();v=op==='+'?v+r:v-r}return v};
 const v=expr();if(i<s.length)throw new Error('bad expression');return v}
CMDS.calc=a=>{if(!a.length)return err('usage: calc 256-192   (also * / % ^ and brackets)');try{const v=calcEval(a.join(''));return{out:String(Math.round(v*1e6)/1e6)}}catch(e){return err('calc: '+e.message)}};
CMDS.dir=CMDS.ls;CMDS.vi=CMDS.vim;CMDS.more=CMDS.cat;CMDS.less=CMDS.cat;

/* run one stage */
function shRun(cmdline,stdin,ctx){const a=shTok(cmdline);if(!a.length)return{out:stdin??''};const name=a.shift(),j=SH.job;
 if(j.scopeCheck){const v=j.scopeCheck(name,a);if(v)return{out:v,err:true,scope:true}}
 const fn=(j.cmds&&j.cmds[name])||CMDS[name.toLowerCase()];
 if(!fn)return{out:`${name}: command not found. Type help.`,err:true,nf:true};
 try{const r=fn(a,stdin,ctx);return typeof r==='string'?{out:r}:r}catch(e){return err(name+': '+e.message)}}
/* run a full line with pipes; returns {out, err, clear, nf} */
function shExec(line,ctx){SH.hist.push(line);if(/(^|[^>])>{1,2}[^>]/.test(line.replace(/'[^']*'|"[^"]*"/g,'')))return err('Redirection is off in this lab (read-only evidence).');
 let data=null,res={out:''};for(const part of shSplit(line)){res=shRun(part,data,ctx);if(res.err||res.clear)return res;data=res.out}return res}
