'use strict';
/* ---------- world: display list ---------- */
const DL=[];let LOD=0,EM=0;
const add=o=>(o.l=LOD,o.e=o.e||EM,DL.push(o),o);
const R=(x,y,w,h,f,a)=>add({k:0,x,y,w,h,f,a});
const RR=(x,y,w,h,r,f,a)=>add({k:1,x,y,w,h,r,f,a});
const C=(cx,cy,r,f,a)=>add({k:2,x:cx-r,y:cy-r,w:2*r,h:2*r,cx,cy,r,f,a});
const E=(cx,cy,rx,ry,f,a)=>add({k:3,x:cx-rx,y:cy-ry,w:2*rx,h:2*ry,cx,cy,rx,ry,f,a});
const L=(x1,y1,x2,y2,s,lw,a)=>add({k:4,x:Math.min(x1,x2)-lw,y:Math.min(y1,y2)-lw,w:Math.abs(x2-x1)+2*lw,h:Math.abs(y2-y1)+2*lw,x1,y1,x2,y2,s,lw,a});
const P=(x,y,w,h,p,f)=>add({k:5,x,y,w,h,p,f});
const SR=(x,y,w,h,s,lw,a)=>add({k:6,x,y,w,h,s,lw,a});
const PG=(pts,f,a)=>{const xs=pts.map(p=>p[0]),ys=pts.map(p=>p[1]),x=Math.min(...xs),y=Math.min(...ys);return add({k:7,x,y,w:Math.max(...xs)-x,h:Math.max(...ys)-y,pts,f,a})};
const AR=(cx,cy,r,a0,a1,s,lw,a)=>add({k:8,x:cx-r-lw,y:cy-r-lw,w:2*r+2*lw,h:2*r+2*lw,cx,cy,r,a0,a1,s,lw,a});
const det=fn=>{const p=LOD;LOD=1;fn();LOD=p};
/* neon parts are emissive: they skip the night grade below */
const neon=fn=>{const p=EM;EM=1;fn();EM=p};
const NR=(x,y,w,h,f,a)=>add({k:0,x,y,w,h,f,a,e:1});
const NL=(x1,y1,x2,y2,s,lw,a)=>add({k:4,x:Math.min(x1,x2)-lw,y:Math.min(y1,y2)-lw,w:Math.abs(x2-x1)+2*lw,h:Math.abs(y2-y1)+2*lw,x1,y1,x2,y2,s,lw,a,e:1});
const GL=(cx,cy,r,f,a)=>add({k:9,x:cx-r,y:cy-r,w:2*r,h:2*r,cx,cy,r,f,a,e:1});
let ds=7;const drnd=()=>(ds=(ds*16807)%2147483647)/2147483647;
const NEON=['#00e5ff','#ff2e88','#b07bff','#ffb020','#3dff9a'];
const SURF=new Uint8Array(COLS*ROWS),ROAD=new Uint8Array(COLS*ROWS);
const setSurf=(x0,y0,x1,y1,v,arr=SURF)=>{for(let y=Math.max(0,y0);y<=Math.min(ROWS-1,y1);y++)for(let x=Math.max(0,x0);x<=Math.min(COLS-1,x1);x++)arr[y*COLS+x]=v};
const SOL=[],LAB=[];const solid=(x,y,w,h)=>SOL.push([x,y,w,h]);

/* night grade: the city keeps its old palette in code, drawn darker, less saturated and pushed to blue */
const GC=new Map();
const parseCol=c=>{if(c[0]==='#'){let h=c.slice(1);if(h.length===3)h=h.split('').map(x=>x+x).join('');const n=parseInt(h,16);return[(n>>16)&255,(n>>8)&255,n&255,1]}
 const m=c.match(/rgba?\(([^)]+)\)/);if(m){const q=m[1].split(',').map(Number);return[q[0],q[1],q[2],q.length>3?q[3]:1]}return[0,0,0,1]};
const gradeRGB=(r,g,b)=>{const l=.2126*r+.7152*g+.0722*b,s=.42,k=.36;return[(r*s+l*(1-s))*k+5,(g*s+l*(1-s))*k+10,(b*s+l*(1-s))*k+20]};
const G=c=>{if(!c||typeof c!=='string')return c;let v=GC.get(c);if(v)return v;const [r,g,b,a]=parseCol(c);
 if(r+g+b===0)v=c;else{const q=gradeRGB(r,g,b);v=`rgba(${q[0]|0},${q[1]|0},${q[2]|0},${a})`}GC.set(c,v);return v};
/* patterns */
const mk=(w,h,fn)=>{const c=document.createElement('canvas');c.width=w;c.height=h;fn(c.getContext('2d'),w,h);return c};
const gradeCanvas=c=>{const g=c.getContext('2d'),d=g.getImageData(0,0,c.width,c.height),p=d.data;for(let i=0;i<p.length;i+=4){const q=gradeRGB(p[i],p[i+1],p[i+2]);p[i]=q[0];p[i+1]=q[1];p[i+2]=q[2]}g.putImageData(d,0,0);return c};
const mkG=(w,h,fn)=>gradeCanvas(mk(w,h,fn));
let ps=99;const prand=()=>(ps=(ps*16807)%2147483647)/2147483647;
const PS={};
PS.grass=mkG(96,96,(g,w,h)=>{g.fillStyle='#6fa35a';g.fillRect(0,0,w,h);for(let i=0;i<70;i++){g.fillStyle=prand()<.5?'#7aae63':'#64964f';g.beginPath();g.arc(4+prand()*(w-8),4+prand()*(h-8),1+prand()*2.2,0,7);g.fill()}});
PS.lawn=mkG(64,64,g=>{g.fillStyle='#75af5e';g.fillRect(0,0,64,32);g.fillStyle='#6ca657';g.fillRect(0,32,64,32)});
PS.pave=mkG(32,32,g=>{g.fillStyle='#d8d0c0';g.fillRect(0,0,32,32);g.fillStyle='#c7beac';g.fillRect(0,0,32,1);g.fillRect(0,16,32,1);g.fillRect(0,0,1,32);g.fillRect(16,0,1,32)});
PS.cobble=mkG(32,16,g=>{g.fillStyle='#cfc6b4';g.fillRect(0,0,32,16);g.fillStyle='#bab19e';g.fillRect(0,0,32,1);g.fillRect(0,8,32,1);g.fillRect(0,0,1,8);g.fillRect(16,0,1,8);g.fillRect(8,8,1,8);g.fillRect(24,8,1,8)});
PS.wood=mkG(28,64,g=>{g.fillStyle='#9a6b43';g.fillRect(0,0,28,64);g.fillStyle='#7c5333';g.fillRect(0,0,1,64);g.fillRect(14,0,1,64);g.fillRect(1,40,13,1);g.fillRect(15,12,13,1)});
PS.conc=mkG(64,64,g=>{g.fillStyle='#c9c5bc';g.fillRect(0,0,64,64);for(let i=0;i<40;i++){g.fillStyle=prand()<.5?'#c2beb4':'#d0ccc3';g.fillRect(prand()*62,prand()*62,2,2)}g.fillStyle='#b3afa6';g.fillRect(0,0,64,1);g.fillRect(0,0,1,64)});
PS.asph=mkG(64,64,g=>{g.fillStyle='#3d434b';g.fillRect(0,0,64,64);for(let i=0;i<90;i++){g.fillStyle=prand()<.5?'#444b54':'#373c43';g.fillRect(prand()*62,prand()*62,2,2)}});
PS.yard=mkG(64,64,g=>{g.fillStyle='#5b6067';g.fillRect(0,0,64,64);for(let i=0;i<70;i++){g.fillStyle=prand()<.5?'#62676e':'#555a61';g.fillRect(prand()*62,prand()*62,2,2)}});
PS.water=mk(128,128,g=>{g.fillStyle=G('#2b7a92');g.fillRect(0,0,128,128);g.strokeStyle='rgba(0,229,255,.17)';g.lineWidth=2;for(let i=0;i<9;i++){const x=prand()*100+14,y=prand()*100+14;g.beginPath();g.arc(x,y,8,Math.PI*1.15,Math.PI*1.85);g.stroke()}});
PS.solar=mkG(24,16,g=>{g.fillStyle='#22395a';g.fillRect(0,0,24,16);g.fillStyle='#4b6f9c';g.fillRect(0,0,24,1);g.fillRect(0,0,1,16);g.fillRect(12,0,1,16);g.fillRect(0,8,24,1)});
PS.hvac=mkG(22,22,g=>{g.fillStyle='#d5dade';g.fillRect(0,0,22,22);g.fillStyle='#8b949b';g.beginPath();g.arc(11,11,7,0,7);g.fill();g.fillStyle='#bfc6cc';g.beginPath();g.arc(11,11,3,0,7);g.fill()});
const corr=col=>{const k='cor'+col;if(!PS[k])PS[k]=mkG(12,12,g=>{g.fillStyle=col;g.fillRect(0,0,12,12);g.fillStyle='rgba(0,0,0,.16)';g.fillRect(0,0,3,12);g.fillStyle='rgba(255,255,255,.12)';g.fillRect(6,0,2,12)});return k};
const LITC=['#ffd98a','#9fe8ff','#ffb46b','#d9c8ff'];
const winPat=(wall,glass)=>{const k='w'+wall+glass;if(!PS[k])PS[k]=mk(48,8,g=>{g.fillStyle=G(wall);g.fillRect(0,0,48,8);for(let i=0;i<4;i++){const lit=prand()<.5;g.fillStyle=lit?LITC[(prand()*LITC.length)|0]:G(glass);g.globalAlpha=lit?.8:1;g.fillRect(i*12+3,2,6,4);g.globalAlpha=1}});return k};
const PC=new WeakMap();
const pat=(ctx,k)=>{let m=PC.get(ctx);if(!m){m={};PC.set(ctx,m)}return m[k]||(m[k]=ctx.createPattern(PS[k],'repeat'))};
const rrPath=(g,x,y,w,h,r)=>{r=Math.min(r,w/2,h/2);g.beginPath();g.moveTo(x+r,y);g.arcTo(x+w,y,x+w,y+h,r);g.arcTo(x+w,y+h,x,y+h,r);g.arcTo(x,y+h,x,y,r);g.arcTo(x,y,x+w,y,r);g.closePath()};
function drawO(g,o,ov){g.globalAlpha=o.a==null?1:o.a;const f=o.e?o.f:G(o.f),s=o.e?o.s:G(o.s);
 switch(o.k){
  case 0:g.fillStyle=f;g.fillRect(o.x,o.y,o.w,o.h);break;
  case 1:g.fillStyle=f;rrPath(g,o.x,o.y,o.w,o.h,o.r);g.fill();break;
  case 2:g.fillStyle=f;g.beginPath();g.arc(o.cx,o.cy,o.r,0,6.2832);g.fill();break;
  case 3:g.fillStyle=f;g.beginPath();g.ellipse(o.cx,o.cy,o.rx,o.ry,0,0,6.2832);g.fill();break;
  case 4:g.strokeStyle=s;g.lineWidth=o.lw;g.beginPath();g.moveTo(o.x1,o.y1);g.lineTo(o.x2,o.y2);g.stroke();break;
  case 5:g.fillStyle=ov?f:pat(g,o.p);g.fillRect(o.x,o.y,o.w,o.h);break;
  case 6:g.strokeStyle=s;g.lineWidth=o.lw;g.strokeRect(o.x+o.lw/2,o.y+o.lw/2,o.w-o.lw,o.h-o.lw);break;
  case 7:g.fillStyle=f;g.beginPath();o.pts.forEach((p,i)=>i?g.lineTo(p[0],p[1]):g.moveTo(p[0],p[1]));g.closePath();g.fill();break;
  case 8:g.strokeStyle=s;g.lineWidth=o.lw;g.beginPath();g.arc(o.cx,o.cy,o.r,o.a0,o.a1);g.stroke();break;
  case 9:{const gr=g.createRadialGradient(o.cx,o.cy,0,o.cx,o.cy,o.r);gr.addColorStop(0,o.f);gr.addColorStop(1,'rgba(0,0,0,0)');g.globalCompositeOperation='lighter';g.fillStyle=gr;g.fillRect(o.x,o.y,o.w,o.h);g.globalCompositeOperation='source-over';break}}}

/* building pieces */
const BL=[];const bld=o=>(BL.push(o),o);
const flushB=()=>{for(const b of BL){const s=b.sh||10;R(b.x+s*.55,b.y+s*.75,b.w,b.h,'#000',.24)}for(const b of BL)drawB(b);BL.length=0};
function drawB(b){const {x,y,w,h}=b,f=b.f||12,rh=h-f,wall=b.wall||'#e7dcc6';
 R(x,y+rh,w,f,wall);
 if(b.st==='ware')det(()=>{for(let k=x+14;k<x+w-34;k+=56)R(k,y+rh+3,30,f-3,'#4a4f55')});
 else det(()=>P(x+3,y+rh+2,w-6,f-4,winPat(wall,b.win||'#3a3f45'),wall));
 if(b.st==='ware')P(x,y,w,rh,corr(b.roof),b.roof);else R(x,y,w,rh,b.roof);
 if(b.st==='gable'){R(x,y+rh/2,w,rh/2,'#000',.1);R(x,y+rh/2-1.5,w,3,'#000',.2);R(x,y,w,3,'#fff',.16)}
 else{R(x,y,w,3,'#fff',.15);det(()=>SR(x+4,y+4,w-8,rh-8,'#000',2,.13))}
 if(b.solar)P(x+10,y+10,w-20,Math.max(8,(rh-20)*.55),'solar','#2c4466');
 if(b.hv)det(()=>P(x+8,y+8,w-16,rh-16,'hvac','#c9ced2'));
 if(b.hvac)det(()=>{const n=Math.max(1,Math.floor(w/90));for(let k=0;k<n;k++){const ux=x+w*.12+k*(w*.6/n),uy=y+rh*.62;R(ux+3,uy+3,22,14,'#000',.22);R(ux,uy,22,14,'#cfd3d6');R(ux+3,uy+3,16,4,'#e6e9eb')}});
 if(b.heli){const cx=x+w*.7,cy=y+rh*.4,r=Math.min(w,rh)*.22;C(cx,cy,r,'#2c3440');AR(cx,cy,r-5,0,6.29,'#f2c14e',3);R(cx-7,cy-9,3,18,'#fff');R(cx+4,cy-9,3,18,'#fff');R(cx-7,cy-1.5,14,3,'#fff')}
 if(b.dome){const cx=x+w/2,cy=y+rh/2;C(cx+4,cy+5,b.dome,'#000',.2);C(cx,cy,b.dome,'#5f958c');C(cx-b.dome*.25,cy-b.dome*.3,b.dome*.55,'#79b0a6');C(cx,cy,b.dome*.18,'#e8d9a8')}
 if(b.chim)R(x+w*.72,y+rh*.18,9,9,'#5a4a42');
 if(b.awn)det(()=>{R(x+4,y+h-1,w-8,7,'#f4efe6');for(let k=x+4;k<x+w-8;k+=12)R(k,y+h-1,6,7,b.awn)});
 SR(x,y,w,h,'#000',2,.25);
 const nc=b.neon||NEON[(drnd()*NEON.length)|0],q=drnd();
 if(b.name){add({k:6,x:x-3,y:y-3,w:w+6,h:h+6,s:nc,lw:6,a:.16,e:1});add({k:6,x,y,w,h,s:nc,lw:2,a:.9,e:1})}
 else if(q<.42){NR(x+3,y+rh-2,w-6,2,nc,.8);det(()=>NR(x+3,y+rh-6,w-6,4,nc,.12))}
 else if(q<.55&&w>70&&rh>40)det(()=>{const sw=Math.min(54,w*.4),sx=x+w*.15+drnd()*(w*.7-sw),sy=y+rh*.25;NR(sx-3,sy-3,sw+6,16,nc,.14);NR(sx,sy,sw,10,nc,.75);NR(sx+3,sy+3,sw-6,4,'#ffffff',.5)});
 if(f>=20)det(()=>{NR(x+4,y+4,3,3,'#ff3b4f',.95);NR(x+w-7,y+4,3,3,'#ff3b4f',.95);GL(x+5.5,y+5.5,10,'#ff3b4f',.35);GL(x+w-5.5,y+5.5,10,'#ff3b4f',.35)});
 solid(x,y,w,h);
 if(b.name)LAB.push({x:x+w/2,y:y+rh/2,text:b.name,col:nc})}
const tree=(x,y,r)=>{E(x+r*.35,y+r*.45,r*1.1,r*.8,'#000',.2);C(x,y,r,'#2f6b3a');C(x-r*.25,y-r*.3,r*.7,'#3f8a4a');det(()=>C(x-r*.4,y-r*.45,r*.3,'#5aa860',.8))};
const CARC=['#e8e2d4','#2f6f6a','#c0583a','#56606e','#d9a441','#1f4e79','#9c4a5a','#3a3f45'];
function carTop(cx,cy,v,col){const w=v?26:46,h=v?46:26;R(cx-w/2+4,cy-h/2+5,w,h,'#000',.22);RR(cx-w/2,cy-h/2,w,h,7,col);det(()=>{if(v){R(cx-9,cy-h/2+9,18,8,'#1d2a33');R(cx-9,cy+h/2-12,18,6,'#1d2a33')}else{R(cx-w/2+9,cy-9,8,18,'#1d2a33');R(cx+w/2-12,cy-9,6,18,'#1d2a33')}});solid(cx-w/2,cy-h/2,w,h)}
function parking(x,y,w,h){R(x*T,y*T,w*T,h*T,'#4a5058');setSurf(x,y,x+w-1,y+h-1,1);
 det(()=>{for(let k=0;k<=w;k++){L((x+k)*T,y*T+4,(x+k)*T,y*T+58,'#e8e2d4',2);L((x+k)*T,(y+h)*T-58,(x+k)*T,(y+h)*T-4,'#e8e2d4',2)}});
 for(let k=0;k<w;k++){if(rnd()<.55)carTop((x+k+.5)*T,y*T+31,1,pick(CARC));if(rnd()<.55)carTop((x+k+.5)*T,(y+h)*T-31,1,pick(CARC))}}
function boat(x,y,c,v){if(v){E(x+5,y+6,13,36,'#000',.2);E(x,y,12,35,c);E(x,y-4,7,20,'#f4efe6');R(x-5,y+2,10,8,'#6b4a2f')}else{E(x+5,y+6,36,13,'#000',.2);E(x,y,35,12,c);E(x-4,y,20,7,'#f4efe6');R(x-2,y-5,8,10,'#6b4a2f')}}
const CONT=['#c0392b','#2e6da4','#2f8f83','#e67e22','#7f8c8d','#8e44ad','#d4a017','#1f4e79'];
const SHIPS=[];
function ship(x0,y0,x1,y1,hull,cargo){const X0=x0*T,Y0=y0*T,X1=x1*T,Y1=y1*T,mx=(X0+X1)/2;SHIPS.push([X0,Y0,X1-X0,Y1-Y0]);
 PG([[X0+12,Y0+12],[X1+12,Y0+12],[X1+12,Y1-58],[mx+12,Y1+14],[X0+12,Y1-58]],'#000',.2);
 PG([[X0,Y0],[X1,Y0],[X1,Y1-70],[mx,Y1],[X0,Y1-70]],hull);
 PG([[X0+8,Y0+8],[X1-8,Y0+8],[X1-8,Y1-74],[mx,Y1-16],[X0+8,Y1-74]],cargo?'#4c535b':'#dfe6e9');
 R(X0+12,Y0+10,X1-X0-24,1.4*T,'#f1f1ee');det(()=>R(X0+18,Y0+18,X1-X0-36,8,'#2b3a46'));
 if(cargo){for(let yy=Y0+1.8*T;yy<Y1-3.4*T;yy+=T*1.05)for(let xx=X0+14;xx+20<=X1-14;xx+=24)R(xx,yy,20,T-4,pick(CONT))}
 else{R(X0,Y0+2.2*T,X1-X0,8,'#2e6da4');det(()=>{for(let yy=Y0+2.8*T;yy<Y1-3*T;yy+=18)R(X0+14,yy,X1-X0-28,8,'#9aa7b0')})}}
function crane(x){const X=x*T,Y=114*T;
 R(X+40,Y+30,3*T,6*T,'#000',.16);R(X+1.5*T+34,Y+40,12,13*T,'#000',.12);
 R(X,Y,12,6*T-8,'#c9a227');R(X+3*T-12,Y,12,6*T-8,'#c9a227');
 R(X,Y+6,3*T,12,'#e8b632');R(X,Y+5*T-14,3*T,12,'#e8b632');
 R(X+1.5*T-7,Y,14,12*T,'#f2c14e');
 det(()=>{for(let k=Y;k<Y+12*T-16;k+=16)L(X+1.5*T-7,k,X+1.5*T+7,k+16,'#b8901f',2)});
 R(X+1.5*T-15,Y+3*T,30,24,'#2f3b45');det(()=>R(X+1.5*T-11,Y+3*T+4,22,8,'#8fb8cc'));
 solid(X,Y,12,6*T-8);solid(X+3*T-12,Y,12,6*T-8)}

/* district block generators */
const OT_ROOF=['#c0583a','#56606e','#d9a441','#3f7f73','#9c4a5a','#7a6a58','#b4693f'],AWN=['#c0583a','#3f7f73','#2f5d73','#d9a441'];
const SB_ROOF=['#8d5a4a','#5b6770','#7a8b5a','#a8744f','#6b5f7a','#4f6f8a','#9a8f7d'],SB_WALL=['#f1ece2','#e9e1cf','#dfe6e9','#efe3d3','#e5ecdf'];
const DT_ROOF=['#5d7d96','#3f4c5c','#8a96a3','#b5a58a','#6d6a75','#2f5d73','#7b8794'];
const TP_ROOF=['#e9edf0','#d7dde2','#c9d3da','#eef0ea'],HB_ROOF=['#8a9aa5','#a5734f','#6f8a7a','#b8b2a2','#7b6f8f'];
const FIXED=[
 {x:30,y:106,w:6,h:4,name:'Halvern Bay Security',roof:'#2f6f6a',st:'gable',wall:'#efe4cf',neon:'#00e5ff'},
 {x:53,y:106,w:5,h:4,name:'Gull & Crumb Bakery',roof:'#c0583a',st:'gable',wall:'#f1e9da',awn:'#e8b04a'},
 {x:10,y:78,w:6,h:4,name:'Tidewater Print Co.',roof:'#56606e',st:'gable',wall:'#efe4cf'},
 {x:31,y:60,w:8,h:4,name:'Lantern Library',roof:'#8a5a3c',st:'civic',wall:'#e9e1cf',win:'#5a4a42',f:14},
 {x:56,y:78,w:5,h:4,name:'Bright Smile Dental',roof:'#5f8fa8',st:'gable',wall:'#eef2f2',awn:'#7fc8d8'},
 {x:12,y:96,w:5,h:4,name:'Ropewalk Flats',roof:'#7a5a48',st:'gable',wall:'#e7dcc6',chim:1},
 {x:52,y:70,w:6,h:4,name:'Fenwick & Day',roof:'#46505c',st:'gable',wall:'#efe4cf'},
 {x:36,y:96,w:5,h:4,name:'Kettle & Cog Cafe',roof:'#9c4a3a',st:'gable',wall:'#f1e9da',awn:'#3f8f7a'},
 {x:8,y:60,w:6,h:4,name:'Saltmarsh Architects',roof:'#4f6a5e',st:'gable',wall:'#e9e1cf'},
 {x:8,y:88,w:10,h:4,name:'Halvern Primary School',roof:'#a8643c',st:'civic',wall:'#efe3d3',win:'#4a6070',f:14},
 {x:58,y:96,w:7,h:4,name:'Old Town Clinic',roof:'#d8dcdf',st:'gable',wall:'#f4f4f0',awn:'#3dbb7a'},
 {x:36,y:70,w:8,h:4,name:'Testing Center',roof:'#3e5566',st:'civic',wall:'#dfe3e6',win:'#5a7a92',f:14}];
function rowFill(x0,x1,y,h,mkB){let x=x0;while(x<=x1){const fx=FIXED.find(f=>f.y===y&&f.x>=x&&f.x<=x1);
 if(fx&&fx.x===x){bld(Object.assign({},fx,{x:fx.x*T+3,y:fx.y*T+3,w:fx.w*T-6,h:fx.h*T-6}));x+=fx.w;continue}
 let w=Math.min(ri(3,5),x1-x+1);if(fx)w=Math.min(w,fx.x-x);else if(x1-x+1-w>0&&x1-x+1-w<3)w=x1-x+1;
 bld(mkB(x*T+3,y*T+3,w*T-6,h*T-6));x+=w}}
function genOld(x0,x1,y0,y1,i,j){
 if(i===1&&j===4)return genSquare(x0,x1,y0,y1);
 const mkB=awn=>(x,y,w,h)=>({x,y,w,h,roof:pick(OT_ROOF),wall:pick(['#efe4cf','#e7dcc6','#f1e9da']),st:'gable',chim:rnd()<.4,awn:awn&&rnd()<.4?pick(AWN):0});
 rowFill(x0,x1,y0,4,mkB(0));rowFill(x0,x1,y1-3,4,mkB(1));flushB();
 det(()=>{RR(x0*T+10,(y0+4)*T+8,(x1-x0+1)*T-20,10,5,'#4f8f47');RR(x0*T+10,(y1-3)*T-18,(x1-x0+1)*T-20,10,5,'#4f8f47')});
 for(let x=x0+1;x<x1;x+=3)tree(x*T+ri(0,24),(y0+7)*T+ri(-16,16),ri(13,19))}
function genSquare(x0,x1,y0,y1){const X0=x0*T,Y0=y0*T,W=(x1-x0+1)*T,H=(y1-y0+1)*T,cx=X0+W/2,cy=Y0+H/2;
 P(cx-20,Y0,40,H,'cobble','#cfc6b4');P(X0,cy-20,W,40,'cobble','#cfc6b4');setSurf(x0+8,y0,x0+9,y1,1);setSurf(x0,y0+6,x1,y0+7,1);
 C(cx,cy,84,'#cfc6b4');C(cx+5,cy+6,56,'#000',.15);C(cx,cy,56,'#8e877a');C(cx,cy,50,'#4aa3c0');det(()=>{C(cx,cy,14,'#bfe6f0',.85);AR(cx,cy,30,0,6.29,'#bfe6f0',2,.5)});solid(cx-52,cy-52,104,104);
 for(const [a,b] of[[1.5,1.5],[4,1.5],[14,1.5],[16.5,1.5],[1.5,12.5],[4,12.5],[14,12.5],[16.5,12.5],[1.5,4.5],[16.5,4.5],[1.5,9.5],[16.5,9.5],[5,4.5],[13,4.5],[5,9.5],[13,9.5]])tree((x0+a)*T,(y0+b)*T,ri(15,21));
 det(()=>{for(const [a,b] of[[7,4],[10.6,4],[7,9.6],[10.6,9.6]])R((x0+a)*T,(y0+b)*T,40,10,'#6b4a2f')});
 LAB.push({x:cx,y:Y0+22,text:'Lantern Square'})}
function lot(lx,ly,face){
 const hy=face==='n'?ly+1:ly+3,dy0=face==='n'?ly:ly+3,dy1=face==='n'?ly+3:ly+6,by=face==='n'?ly+4:ly;
 P((lx+5)*T+5,dy0*T,T-10,(dy1-dy0+1)*T,'conc','#c9c5bc');setSurf(lx+5,dy0,lx+5,dy1,1);
 if(rnd()<.55)carTop((lx+5.5)*T,(face==='n'?ly+1.6:ly+4.4)*T,1,pick(CARC));
 if(rnd()<.35){const px=(lx+1.4)*T,py=(by+.6)*T;RR(px,py,2.2*T,1.5*T,9,'#ece6da');RR(px+5,py+5,2.2*T-10,1.5*T-10,7,'#5fc3e4');det(()=>R(px+10,py+9,2.2*T-30,3,'#bfeaf6',.8));solid(px,py,2.2*T,1.5*T)}
 else if(rnd()<.7)tree((lx+2.5)*T+ri(-10,10),(by+1.5)*T,ri(13,17));
 if(rnd()<.5)tree((lx+.5)*T,(face==='n'?ly+.5:ly+6.5)*T,ri(10,13));
 bld({x:(lx+1)*T+2,y:hy*T+2,w:4*T-4,h:3*T-4,roof:pick(SB_ROOF),wall:pick(SB_WALL),st:'gable',f:10,sh:9,chim:rnd()<.4})}
function genSub(x0,x1,y0,y1,i,j){
 if(i===1&&j===1)return genMaple(x0,x1,y0,y1);
 if(i===2&&j===2){bld({x:(x0+3)*T+3,y:(y0+1)*T+3,w:12*T-6,h:5*T-6,roof:'#9b6b4e',wall:'#efe3d3',win:'#4a6070',st:'flat',f:14,sh:14,hvac:1,name:'Community Center'});flushB();parking(x0+1,y0+7,16,6);for(let x=x0;x<=x1;x+=4)tree((x+.5)*T,(y0+.5)*T,ri(10,13));return}
 det(()=>L(x0*T+4,(y0+7)*T,(x1+1)*T-4,(y0+7)*T,'#f1ece2',2));
 for(let k=0;x0+k*6+5<=x1;k++){const lx=x0+k*6;lot(lx,y0,'n');lot(lx,y0+7,'s');if(k>0)det(()=>L(lx*T,(y0+4)*T,lx*T,(y0+10)*T,'#f1ece2',2))}
 flushB()}
function genMaple(x0,x1,y0,y1){const fx=(x0+2)*T,fy=(y0+3)*T,fw=12*T,fh=8*T;
 P(fx,fy,fw,fh,'lawn','#75af5e');
 det(()=>{SR(fx+8,fy+8,fw-16,fh-16,'#f4f4ee',3);L(fx+fw/2,fy+8,fx+fw/2,fy+fh-8,'#f4f4ee',3);AR(fx+fw/2,fy+fh/2,40,0,6.29,'#f4f4ee',3);R(fx+2,fy+fh/2-24,8,48,'#f4f4ee');R(fx+fw-10,fy+fh/2-24,8,48,'#f4f4ee')});
 RR((x0+15)*T,(y0+3)*T,3*T-6,4*T,10,'#e6d3a3');det(()=>{R((x0+15.3)*T,(y0+3.5)*T,20,40,'#e0533d');C((x0+16.8)*T,(y0+5.8)*T,12,'#3f8fd6');R((x0+15.4)*T,(y0+6.1)*T,40,8,'#f2c14e')});
 for(let x=x0;x<=x1;x+=2){tree((x+.5)*T,(y0+1)*T,ri(12,16));tree((x+.5)*T,(y1)*T,ri(12,16))}
 for(let y=y0+3;y<=y1-2;y+=2)tree((x0+.6)*T,(y+.5)*T,ri(12,15));
 LAB.push({x:fx+fw/2,y:fy+fh/2,text:'Maple Park'})}
function tower(x,y,w,h,o){const f=o.f||ri(16,30);bld(Object.assign({x:x*T+3,y:y*T+3,w:w*T-6,h:h*T-6,roof:pick(DT_ROOF),wall:'#7d8a96',win:'#a9cde0',st:'flat',f,sh:f+8,hvac:1,heli:w>=7&&h>=5&&rnd()<.35},o))}
/* Downtown client towers for SOC callouts, by block (column,row). Naming does not change the seeded layout. */
const DT_NAMES={'3,0':'Halvern Mutual','3,1':'Marlow Realty','3,3':'Copperline Outfitters','3,4':'Ledgerline Accounting','4,2':'Cyber Range','4,5':'Tidelock Logistics'};
function genDown(x0,x1,y0,y1,i,j){
 det(()=>{for(let x=x0;x<=x1;x+=3){C((x+.5)*T,(y0-.5)*T,8,'#3f8a4a');C((x+.5)*T,(y1+1.5)*T,8,'#3f8a4a')}});
 if(i===3&&j===2){bld({x:(x0+3)*T+3,y:(y0+1)*T+3,w:12*T-6,h:5*T-6,roof:'#cfc4ad',wall:'#e9e1cf',win:'#9a8f7d',st:'civic',f:16,sh:18,dome:44,name:'City Hall'});flushB();
  const fx=(x0+5)*T,fy=(y0+8)*T;RR(fx,fy,8*T,3*T,12,'#d8d0c0');RR(fx+8,fy+8,8*T-16,3*T-16,9,'#4aa3c0');det(()=>{for(let k=1;k<4;k++)C(fx+k*2*T,fy+1.5*T,7,'#bfe6f0',.85)});solid(fx,fy,8*T,3*T);
  for(let y=y0+7;y<=y1-1;y+=2){tree((x0+1.2)*T,(y+.5)*T,ri(13,16));tree((x1-.2)*T,(y+.5)*T,ri(13,16))}return}
 if(i===4&&j===1){tower(x0+3,y0+2,12,10,{f:34,sh:40,roof:'#4d6b82',heli:1,name:'Beacon Tower'});flushB();for(const [a,b] of[[1,1],[16.5,1],[1,12.6],[16.5,12.6]])tree((x0+a)*T,(y0+b)*T,ri(14,17));return}
 const t=ri(0,2);
 if(t===0){for(const qx of[x0,x0+9])for(const qy of[y0,y0+7]){if(rnd()<.18){for(const [a,b] of[[2.5,2],[6.5,2],[2.5,5],[6.5,5]])tree((qx+a)*T,(qy+b)*T,ri(13,17));continue}const w=ri(6,7),h=ri(4,5);tower(qx+1+ri(0,8-w),qy+1+ri(0,5-h),w,h,{})}}
 else if(t===1)tower(x0+2,y0+2,14,10,{f:ri(26,34)});
 else{tower(x0+1,y0+1,8,12,{});tower(x0+10,y0+1,7,12,{})}
 const nm=DT_NAMES[i+','+j];if(nm&&BL[0])BL[0].name=nm;
 flushB()}
function office(x,y,w,h,o={}){bld(Object.assign({x:x*T+3,y:y*T+3,w:w*T-6,h:h*T-6,roof:pick(TP_ROOF),wall:'#cfd8de',win:'#6fa9c9',st:'flat',f:ri(12,18),sh:14,solar:rnd()<.7},o))}
function genTech(x0,x1,y0,y1,i,j){
 if(i===5&&j===1){const cx=(x0+x1+1)/2*T,cy=(y0+y1+1)/2*T,rx=6.5*T,ry=4*T;E(cx,cy,rx+30,ry+30,'#d8d0c0');E(cx,cy,rx+18,ry+18,'#75af5e');E(cx,cy,rx,ry,'#4aa3c0');det(()=>E(cx-20,cy-14,rx*.6,ry*.5,'#6cbad3',.5));
  solid(cx-rx*.88,cy-ry*.5,rx*1.76,ry);solid(cx-rx*.5,cy-ry*.88,rx,ry*1.76);
  for(let k=0;k<12;k++){const a=k/12*6.283;tree(cx+Math.cos(a)*(rx+58),cy+Math.sin(a)*(ry+50),ri(13,17))}LAB.push({x:cx,y:cy,text:'Commons Pond'});return}
 if(i===7&&j===2){SR(x0*T+6,y0*T+6,(x1-x0+1)*T-12,(y1-y0+1)*T-12,'#9aa3ab',3);for(const r of[y0+1,y0+5,y0+9])bld({x:(x0+1)*T+3,y:r*T+3,w:16*T-6,h:3*T-6,roof:'#dfe3e6',wall:'#c3cbd1',win:'#7d8a96',st:'flat',f:10,sh:10,hv:1,name:r===y0+1?'Data Center':0});flushB();return}
 if(i===8){parking(x0+1,y0+1,8,5);parking(x0+1,y0+8,8,5);return}
 if(rnd()<.5){office(x0+1,y0+1,9,5);office(x0+11,y0+1,6,8);flushB();parking(x0+1,y0+8,9,5);for(let x=x0+11;x<=x1-1;x+=2)tree((x+.5)*T,(y0+11)*T,ri(12,15))}
 else{office(x0+1,y0+1,16,4,{f:16});office(x0+11,y0+8,6,5);flushB();parking(x0+1,y0+7,8,6);for(let x=x0+1;x<=x1-1;x+=2)tree((x+.5)*T,(y0+5.6)*T,ri(10,13))}}
function genCampus(){
 parking(139,7,5,5);parking(139,13,5,5);
 office(145,7,26,5,{roof:'#eef1f3',f:18,sh:18,solar:1,name:'Northwind Labs'});office(145,12,6,6,{roof:'#eef1f3',f:16,solar:1});office(165,12,6,6,{roof:'#eef1f3',f:16,solar:1});flushB();
 const cx=158*T,cy=15.5*T;E(cx,cy,4.6*T,2.2*T,'#d8d0c0');E(cx,cy,4*T,1.7*T,'#4aa3c0');solid(cx-3.6*T,cy-1.2*T,7.2*T,2.4*T);
 for(const [x,y] of[[152,13],[164,13],[152,18],[164,18],[173,8],[175,11],[173,14],[175,17]])tree((x+.5)*T,(y+.5)*T,ri(13,17))}
function truck(x,y){R(x+8,y+8,4.4*T,.9*T,'#000',.22);RR(x,y,3.4*T,.9*T,4,'#e8e2d4');RR(x+3.5*T,y+2,.9*T,.9*T-4,5,'#c0392b');det(()=>R(x+3.9*T,y+6,8,.9*T-16,'#1d2a33'));solid(x,y,4.4*T,.9*T)}
/* Harbor clients for the Pentest track, by block (column,row) */
const HB_NAMES={'6,3':'Gantry Freight','5,4':'Saltline Imports','7,4':'Harbor Pharma Depot','5,5':'Bayline Tours'};
function genHarb(x0,x1,y0,y1,i,j){
 if(i===5&&j===3){bld({x:(x0+3)*T+3,y:(y0+1)*T+3,w:12*T-6,h:6*T-6,roof:'#3e5566',wall:'#c9cfd4',win:'#6f8fa8',st:'flat',f:18,sh:18,hvac:1,name:'Port Authority'});flushB();parking(x0+2,y0+8,14,5);return}
 if((i===6&&j===3)||(i===5&&j===4)||(i===7&&j===4)||(i===5&&j===5)){
  for(const r of[y0+1,y1-5])bld({x:(x0+1)*T+3,y:r*T+3,w:16*T-6,h:5*T-6,roof:pick(HB_ROOF),wall:'#b9b4a8',st:'ware',f:16,sh:16});const nm=HB_NAMES[i+','+j];if(nm)BL[0].name=nm;flushB();
  truck((x0+2)*T,(y0+6.1)*T);truck((x0+10)*T,(y0+6.3)*T);det(()=>L(x0*T+8,(y0+7.5)*T,(x1+1)*T-8,(y0+7.5)*T,'#e8b632',2));return}
 for(let by=y0+1;by+2<=y1-1;by+=4)for(let bx=x0+1;bx+3<=x1;bx+=6){R(bx*T+10,by*T+12,4*T,3*T,'#000',.22);
  for(let k=0;k<4;k++){const cx=(bx+k)*T+2,cy=by*T+2,cw=T-4,chh=3*T-4;R(cx,cy,cw,chh,pick(CONT));det(()=>{for(let q=8;q<chh-4;q+=7)R(cx+3,cy+q,cw-6,1,'#000',.2);R(cx,cy,cw,3,'#fff',.2)});SR(cx,cy,cw,chh,'#000',1,.3)}
  solid(bx*T,by*T,4*T,3*T)}
 det(()=>{for(let by=y0+4;by<y1;by+=4)L(x0*T+8,by*T+16,(x1+1)*T-8,by*T+16,'#e8b632',2)})}

/* merge the tiles that pass test(x,y) into a few rectangles (row runs stacked down the map) */
function tileRects(test){const out=[];let prev=new Map();
 for(let y=0;y<ROWS;y++){const cur=new Map();for(let x=0;x<COLS;){if(!test(x,y)){x++;continue}let e=x;while(e+1<COLS&&test(e+1,y))e++;
  const k=x*1000+e,r=prev.get(k);if(r){r.h++;cur.set(k,r)}else{const n={x,y,w:e-x+1,h:1};out.push(n);cur.set(k,n)}x=e+1}prev=cur}return out}
/* Kestrel Island coastline (tiles) */
const ISLE_PTS=[[126,149],[134,147.5],[150,147],[166,147.5],[175,150],[178,157],[175,164],[164,168],[146,168.5],[130,168],[122,164],[120,157],[122,152]];
const inIslePoly=(x,y)=>{let c=false;const P_=ISLE_PTS;for(let i=0,j=P_.length-1;i<P_.length;j=i++){const [xi,yi]=P_[i],[xj,yj]=P_[j];if(((yi>y)!==(yj>y))&&x<(xj-xi)*(y-yi)/(yj-yi)+xi)c=!c}return c};
/* where the patrol boat moors: the Harbor Marina jetty, and the jetty on Kestrel Island */
const BERTH={main:{x:129.3*T,y:124.5*T,rot:Math.PI},isle:{x:139.3*T,y:144*T,rot:0}};
/* build the city */
function buildWorld(){
 P(0,0,70*T,114*T,'grass','#6fa35a');P(70*T,0,44*T,114*T,'conc','#c9c5bc');P(114*T,0,78*T,58*T,'lawn','#73ad5c');P(114*T,58*T,78*T,56*T,'yard','#5b6067');
 setSurf(70,0,113,113,1);setSurf(114,58,191,113,1);
 P(0,114*T,70*T,3*T,'cobble','#cfc6b4');P(0,117*T,70*T,3*T,'wood','#9a6b43');P(70*T,114*T,44*T,6*T,'conc','#c9c5bc');P(114*T,114*T,78*T,6*T,'conc','#c4c0b6');setSurf(0,113,191,119,1);
 P(0,WATER*T,WW,WH-WATER*T,'water','#2b7a92');setSurf(0,WATER,191,ROWS-1,2);
 const PIERS=[[36,39,128,'wood','#9a6b43'],[96,101,129,'conc','#c9c5bc'],[138,143,131,'conc','#c9c5bc'],[160,165,131,'conc','#c9c5bc']];
 for(const [a,b,e,p,f] of PIERS){R(a*T+8,WATER*T,(b-a+1)*T,(e-WATER+1)*T+8,'#000',.18);P(a*T,WATER*T,(b-a+1)*T,(e-WATER+1)*T,p,f);setSurf(a,WATER,b,e,1);det(()=>{for(let y=WATER+1;y<=e;y+=2){C(a*T+6,y*T,4,'#2f3b45');C((b+1)*T-6,y*T,4,'#2f3b45')}})}
 boat(33.5*T,123*T,'#e8e2d4',1);boat(42.6*T,124*T,'#c0583a',1);boat(18*T,124*T,'#3f7f73',0);boat(55*T,126.5*T,'#d9a441',0);boat(8*T,122.6*T,'#e8e2d4',0);boat(64*T,123.4*T,'#2f5d73',1);boat(124*T,128*T,'#c0392b',0);boat(178*T,126*T,'#e8e2d4',0);
 C(24*T,131*T,70,'#8e877a');C(24*T-10,131*T-8,55,'#a39d90');C(24*T,130*T,16,'#f4efe6');AR(24*T,130*T,11,0,6.29,'#c0392b',4);C(24*T,130*T,6,'#c0392b');
 ship(102.6,121,107.4,131,'#f1f1ee',0);ship(144.6,121,151.4,134.6,'#7a2e2e',1);ship(152.6,121,159.4,133.4,'#1f4e79',1);
 for(const s of HSEG){P(s.a*T,(s.r-1)*T,(s.b-s.a+1)*T,4*T,'pave','#d8d0c0');setSurf(s.a,s.r-1,s.b,s.r+2,1)}
 for(const s of VSEG){P((s.c-1)*T,(s.a-1)*T,4*T,(s.b-s.a+3)*T,'pave','#d8d0c0');setSurf(s.c-1,s.a-1,s.c+2,s.b+1,1)}
 for(const s of HSEG){P(s.a*T,s.r*T,(s.b-s.a+1)*T,2*T,'asph','#3d434b');setSurf(s.a,s.r,s.b,s.r+1,1,ROAD)}
 for(const s of VSEG){P(s.c*T,s.a*T,2*T,(s.b-s.a+1)*T,'asph','#3d434b');setSurf(s.c,s.a,s.c+1,s.b,1,ROAD)}
 det(()=>{
  for(const h of HSEG)for(let x=8;x<WW;x+=40){const tx=Math.floor((x+10)/T);if(!h.xs.some(X=>tx>=X.c-1&&tx<=X.c+2))NR(x,(h.r+1)*T-2,20,4,'#ffb020',.62)}
  for(const v of VSEG)for(let y=v.a*T+8;y<(v.b+1)*T;y+=40){const ty=Math.floor((y+10)/T);if(!v.xs.some(X=>ty>=X.r-1&&ty<=X.r+2))NR((v.c+1)*T-2,y,4,20,'#ffb020',.62)}
  for(const X of XS){const {r,c,h,v}=X;for(let k=0;k<6;k++){const o=4+k*10;
   if(v.a<r)R(c*T+o,(r-1)*T+6,6,T-12,'#f1ece0',.85);if(v.b>r+1)R(c*T+o,(r+2)*T+6,6,T-12,'#f1ece0',.85);
   if(h.a<c)R((c-1)*T+6,r*T+o,T-12,6,'#f1ece0',.85);if(h.b>c+1)R((c+2)*T+6,r*T+o,T-12,6,'#f1ece0',.85)}}});
 /* curb lines between intersections, then street lights on the sidewalks */
 const gaps=(xs,k)=>xs.map(X=>[X[k]*T,(X[k]+2)*T]).sort((a,b)=>a[0]-b[0]);
 const runs=(a,b,gp)=>{const out=[];let s=a;for(const [g0,g1] of gp){if(g0>s)out.push([s,g0]);s=Math.max(s,g1)}if(s<b)out.push([s,b]);return out};
 for(const h of HSEG){const gp=gaps(h.xs,'c');for(const [a,b] of runs(h.a*T,(h.b+1)*T,gp))for(const y of [h.r*T+1,(h.r+2)*T-1]){NL(a,y,b,y,'#00e5ff',5,.07);NL(a,y,b,y,'#00e5ff',1.5,.5)}}
 for(const v of VSEG){const gp=gaps(v.xs,'r');for(const [a,b] of runs(v.a*T,(v.b+1)*T,gp))for(const x of [v.c*T+1,(v.c+2)*T-1]){NL(x,a,x,b,'#00e5ff',5,.07);NL(x,a,x,b,'#00e5ff',1.5,.5)}}
 const lamp=(x,y,c)=>{C(x,y,3.5,'#1a2026');NR(x-1.5,y-1.5,3,3,c,.95);GL(x,y,62,c,.2)};
 det(()=>{for(const h of HSEG)for(let x=4;x<COLS-2;x+=7){if(h.xs.some(X=>x>=X.c-2&&x<=X.c+3))continue;lamp((x+.5)*T,(h.r-1)*T+5,'#7fdcff');lamp((x+4)*T,(h.r+3)*T-5,'#ffcf7a')}
  for(const v of VSEG)for(let y=v.a+4;y<v.b-1;y+=7){if(v.xs.some(X=>y>=X.r-2&&y<=X.r+3))continue;lamp((v.c-1)*T+5,(y+.5)*T,'#ffcf7a');lamp((v.c+3)*T-5,(y+4)*T,'#7fdcff')}});
 const GEN={suburbs:genSub,oldtown:genOld,downtown:genDown,tech:genTech,harbor:genHarb};
 for(let i=0;i<BX.length;i++)for(let j=0;j<BY.length;j++){if(j===0&&(i===6||i===7))continue;const [x0,x1]=BX[i],[y0,y1]=BY[j];GEN[distAt((x0+x1+1)/2*T,(y0+y1+1)/2*T).id](x0,x1,y0,y1,i,j)}
 genCampus();
 det(()=>{for(let x=2;x<114;x+=6){C(x*T,116.6*T,4,'#2a2a2a');NR(x*T-1.5,116.6*T-1.5,3,3,'#ffcf7a',.95);GL(x*T,116.6*T,58,'#ffcf7a',.22)}for(let x=4;x<68;x+=9)R(x*T,118.3*T,40,10,'#6b4a2f');
  R(0,WATER*T-3,36*T,4,'#3b2a1e');R(40*T,WATER*T-3,30*T,4,'#3b2a1e');L(114*T,115.5*T,WW,115.5*T,'#6b6f75',3);L(114*T,118.6*T,WW,118.6*T,'#6b6f75',3);for(let x=115;x<COLS;x+=2)C(x*T,119.6*T,5,'#2f3b45')});
 bld({x:84*T+3,y:114*T+3,w:12*T-6,h:3*T-6,roof:'#6f9fb8',wall:'#dfe6e9',win:'#9cc3d9',st:'flat',f:12,sh:12,name:'Ferry Terminal'});flushB();
 crane(145);crane(155);crane(170);
 for(let x=0;x<COLS;x+=3)tree((x+1)*T+ri(-6,6),T,ri(13,16));for(let y=6;y<110;y+=3)tree(T,(y+.5)*T,ri(12,15));
 /* ---------- v0.8 harbor additions: drawn last and without seeded random calls, so the city layout above stays the same ---------- */
 const jetty=(x,y0,y1,w)=>{R(x*T+8,y0*T,w*T,(y1-y0+1)*T+8,'#000',.18);P(x*T,y0*T,w*T,(y1-y0+1)*T,'wood','#9a6b43');setSurf(x,y0,x+w-1,y1,1);
  det(()=>{for(let y=y0+1;y<=y1;y+=2){C(x*T+6,y*T,4,'#2f3b45');C((x+w)*T-6,y*T,4,'#2f3b45')}})};
 // Harbor Marina: the jetty where the patrol boat moors
 jetty(130,WATER,WATER+7,2);NL(130*T,(WATER+8)*T-2,132*T,(WATER+8)*T-2,'#ff2e88',2,.8);LAB.push({x:131*T,y:118.6*T,text:'Harbor Marina'});
 // Cruise Terminal, its pier and a docked cruise ship at the east end
 P(186*T,WATER*T,4*T,13*T,'conc','#c9c5bc');setSurf(186,WATER,189,WATER+12,1);det(()=>{for(let y=WATER+1;y<=WATER+12;y+=2){C(186*T+6,y*T,4,'#2f3b45');C(190*T-6,y*T,4,'#2f3b45')}});
 ship(176.6,121,184.4,134,'#f1f1ee',0);
 bld({x:175*T+3,y:114*T+3,w:15*T-6,h:3*T-6,roof:'#e9edf0',wall:'#dfe6e9',win:'#9cc3d9',st:'flat',f:12,sh:12,name:'Cruise Terminal'});flushB();
 LAB.push({x:151.5*T,y:118.9*T,text:'Container Terminal'});
 // Kestrel Island: a shipyard across the bay
 const land=(x,y)=>inIslePoly(x+.5,y+.5);
 PG(ISLE_PTS.map(([x,y])=>[x*T+14,y*T+18]),'#000',.22);PG(ISLE_PTS.map(([x,y])=>[x*T,y*T]),'#b8a77c');
 det(()=>PG(ISLE_PTS.map(([x,y])=>[x*T+(x<150?6:-6),y*T+(y<157?6:-6)]),'#c9b98f',.7));
 for(let y=ISLE.y0;y<ISLE.y1;y++){let a=-1;for(let x=ISLE.x0;x<=ISLE.x1;x++){const L_=x<ISLE.x1&&land(x,y);if(L_)setSurf(x,y,x,y,land(x-1,y)&&land(x+1,y)&&land(x,y-1)&&land(x,y+1)?1:0);
   const inner=L_&&land(x-1,y)&&land(x+1,y)&&land(x,y-1)&&land(x,y+1);if(inner&&a<0)a=x;if(!inner&&a>=0){P(a*T,y*T,(x-a)*T,T,'yard','#5b6067');a=-1}}}
 jetty(140,141,148,2);NL(140*T,141*T+2,142*T,141*T+2,'#ff2e88',2,.8);
 R(142.3*T,148.7*T,1.3*T,1.1*T,'#3e5566');R(142.3*T,148.7*T,1.3*T,4,'#fff',.2);solid(142.3*T,148.7*T,1.3*T,1.1*T);det(()=>L(143.6*T,149.25*T,146.2*T,149.25*T,'#e8b632',3));
 bld({x:124*T+3,y:152*T+3,w:16*T-6,h:6*T-6,roof:'#8a9aa5',wall:'#b9b4a8',st:'ware',f:16,sh:16,name:'Kestrel Shipyard'});
 bld({x:144*T+3,y:152*T+3,w:8*T-6,h:4*T-6,roof:'#3e5566',wall:'#c9cfd4',win:'#6f8fa8',st:'flat',f:14,sh:14,hvac:1,name:'Shipyard Office'});
 bld({x:144*T+3,y:161*T+3,w:7*T-6,h:4*T-6,roof:'#2f5d73',wall:'#cfd8de',win:'#6fa9c9',st:'flat',f:12,sh:12,hvac:1,name:'Kestrel IT'});flushB();
 R(156*T,151*T,17*T,12*T,'#1b2127');R(156*T+10,151*T+10,17*T-20,12*T-20,'#2a323a');det(()=>SR(156*T+3,151*T+3,17*T-6,12*T-6,'#e8b632',3,.75));
 ship(160.6,151.8,168.4,162.2,'#2f5d73',0);solid(156*T,151*T,17*T,12*T);
 for(let k=0;k<6;k++){const cx=(126+k*2)*T+4,cy=160*T+4;R(cx+6,cy+8,2*T-8,3*T-8,'#000',.2);R(cx,cy,2*T-8,3*T-8,CONT[k%CONT.length]);det(()=>{for(let q=8;q<3*T-16;q+=7)R(cx+3,cy+q,2*T-14,1,'#000',.2)});solid(cx,cy,2*T-8,3*T-8)}
 for(const [x,y,r] of[[123.6,155.5,15],[123.4,159.6,14],[127,165.2,15],[133,166.2,14],[139,166.6,15],[171,165,14],[174.2,160.5,15],[175.6,154,14],[171,149.6,13],[129.5,150.2,14]])tree(x*T,y*T,r);
 for(const [x,y] of[[139,150.6],[152.6,150.6],[152.6,159],[140,159],[160,164.8]])lamp(x*T,y*T,'#ffcf7a');
 LAB.push({x:150*T,y:145.6*T,text:'Kestrel Island'});
 /* water stops walkers and cars (the island and the jetties are dry land) */
 for(const r of tileRects((x,y)=>SURF[y*COLS+x]===2))solid(r.x*T,r.y*T,r.w*T,r.h*T);
}
buildWorld();
/* chunk buckets, overview map and navigation grid */
const NCX=Math.ceil(WW/CH),NCY=Math.ceil(WH/CH),BUCK=Array.from({length:NCX*NCY},()=>[]);
DL.forEach((o,i)=>{const ax=Math.max(0,Math.floor((o.x-2)/CH)),bx=Math.min(NCX-1,Math.floor((o.x+o.w+2)/CH)),ay=Math.max(0,Math.floor((o.y-2)/CH)),by=Math.min(NCY-1,Math.floor((o.y+o.h+2)/CH));for(let cy=ay;cy<=by;cy++)for(let cx=ax;cx<=bx;cx++)BUCK[cy*NCX+cx].push(i)});
const OVS=.25,OV=mk(WW*OVS,WH*OVS,g=>{g.setTransform(OVS,0,0,OVS,0,0);for(const o of DL)if(!o.l)drawO(g,o,true);g.setTransform(1,0,0,1,0,0);g.globalAlpha=1});
const NAVW=new Float32Array(COLS*ROWS),NAVD=new Float32Array(COLS*ROWS);
for(let i=0;i<NAVW.length;i++){const w=SURF[i]===2,r=ROAD[i],p=SURF[i]===1;NAVW[i]=w?0:r?2.2:p?1:1.3;NAVD[i]=w?0:r?1:p?1.8:3}
for(const [x,y,w,h] of SOL){for(let ty=Math.max(0,Math.floor((y-8)/T));ty<=Math.min(ROWS-1,Math.floor((y+h+8)/T));ty++)for(let tx=Math.max(0,Math.floor((x-8)/T));tx<=Math.min(COLS-1,Math.floor((x+w+8)/T));tx++){const cx=(tx+.5)*T,cy=(ty+.5)*T;if(cx>x-8&&cx<x+w+8&&cy>y-8&&cy<y+h+8)NAVW[ty*COLS+tx]=NAVD[ty*COLS+tx]=0}}
/* the patrol boat: everything that is not open water stops it, and NAVB routes it across the bay */
const BOAT_ROCKS=SHIPS.concat([[24*T-56,131*T-56,112,112]]);
const BSOL=[[0,0,WW,(WATER-.5)*T]].concat(tileRects((x,y)=>y>=WATER&&SURF[y*COLS+x]!==2).map(r=>[r.x*T,r.y*T,r.w*T,r.h*T]),BOAT_ROCKS);
const NAVB=new Float32Array(COLS*ROWS);
for(let y=WATER;y<ROWS;y++)for(let x=0;x<COLS;x++){const i=y*COLS+x;if(SURF[i]!==2)continue;let edge=0;
 for(let dy=-1;dy<=1&&!edge;dy++)for(let dx=-1;dx<=1;dx++){const X=x+dx,Y=y+dy;if(X>=0&&Y>=0&&X<COLS&&Y<ROWS&&SURF[Y*COLS+X]!==2){edge=1;break}}NAVB[i]=edge?4:1}
for(const [x,y,w,h] of BOAT_ROCKS)for(let ty=Math.max(0,Math.floor((y-8)/T));ty<=Math.min(ROWS-1,Math.floor((y+h+8)/T));ty++)for(let tx=Math.max(0,Math.floor((x-8)/T));tx<=Math.min(COLS-1,Math.floor((x+w+8)/T));tx++)NAVB[ty*COLS+tx]=0;
const NN=COLS*ROWS,GS=new Float32Array(NN),FROM=new Int32Array(NN),STAMP=new Uint32Array(NN),CLOSED=new Uint32Array(NN),HI=new Int32Array(NN*8),HF=new Float32Array(NN*8);
let stampN=0,hn=0;
const DXS=[1,-1,0,0,1,1,-1,-1],DYS=[0,0,1,-1,1,-1,1,-1];
const hpush=(i,f)=>{let k=hn++;while(k>0){const p=(k-1)>>1;if(HF[p]<=f)break;HI[k]=HI[p];HF[k]=HF[p];k=p}HI[k]=i;HF[k]=f};
const hpop=()=>{const top=HI[0],li=HI[--hn],lf=HF[hn];let k=0;for(;;){let c=2*k+1;if(c>=hn)break;if(c+1<hn&&HF[c+1]<HF[c])c++;if(HF[c]>=lf)break;HI[k]=HI[c];HF[k]=HF[c];k=c}HI[k]=li;HF[k]=lf;return top};
function astar(s,g,NAV){stampN++;hn=0;const gx=g%COLS,gy=(g/COLS)|0;const hh=i=>{const dx=Math.abs(i%COLS-gx),dy=Math.abs(((i/COLS)|0)-gy);return dx+dy-.5858*Math.min(dx,dy)};
 GS[s]=0;STAMP[s]=stampN;FROM[s]=-1;hpush(s,hh(s));
 while(hn){const i=hpop();if(CLOSED[i]===stampN)continue;CLOSED[i]=stampN;if(i===g)break;const x=i%COLS,y=(i/COLS)|0,gi=GS[i];
  for(let d=0;d<8;d++){const dx=DXS[d],dy=DYS[d],nx=x+dx,ny=y+dy;if(nx<0||ny<0||nx>=COLS||ny>=ROWS)continue;const j=ny*COLS+nx,cj=NAV[j];if(!cj||CLOSED[j]===stampN)continue;
   if(dx&&dy&&(!NAV[y*COLS+nx]||!NAV[ny*COLS+x]))continue;const ng=gi+(dx&&dy?1.4142:1)*(NAV[i]+cj)*.5;
   if(STAMP[j]!==stampN||ng<GS[j]){STAMP[j]=stampN;GS[j]=ng;FROM[j]=i;hpush(j,ng+hh(j))}}}
 if(CLOSED[g]!==stampN)return null;const p=[];for(let i=g;i!==-1;i=FROM[i])p.push(i);return p.reverse()}
const freeTile=(px,py,NAV)=>{const tx=Math.floor(px/T),ty=Math.floor(py/T);for(let r=0;r<4;r++)for(let dy=-r;dy<=r;dy++)for(let dx=-r;dx<=r;dx++){const x=tx+dx,y=ty+dy;if(x>=0&&y>=0&&x<COLS&&y<ROWS&&NAV[y*COLS+x])return y*COLS+x}return -1};
function routeTo(px,py,qx,qy,NAV){const s=freeTile(px,py,NAV),g=freeTile(qx,qy,NAV);if(s<0||g<0)return null;const p=astar(s,g,NAV);if(!p)return null;
 const pts=[[px,py]];let pd=null;for(let k=1;k<p.length;k++){const d=p[k]-p[k-1];if(d!==pd&&k>1){const i=p[k-1];pts.push([(i%COLS+.5)*T,(((i/COLS)|0)+.5)*T])}pd=d}pts.push([qx,qy]);return pts}

