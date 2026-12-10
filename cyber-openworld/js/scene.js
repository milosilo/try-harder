'use strict';
/* ---------- sprites ---------- */
function makeTextures(sc){const g=sc.add.graphics();
 const person=(key,jacket,hair,trim,ta)=>{g.clear();g.fillStyle(0x000000,.4).fillEllipse(17,19,22,12);g.fillStyle(jacket).fillEllipse(16,17,22,13);if(trim)g.lineStyle(1.6,trim,ta||.95).strokeEllipse(16,17,21,12);g.fillStyle(0xb98b66).fillCircle(6,17,3).fillCircle(26,17,3);g.fillStyle(0xb98b66).fillCircle(16,13,5.5);g.fillStyle(hair).fillCircle(16,15,6);if(key==='pl'){g.fillStyle(0x00e5ff,.95).fillRect(11,9,10,2.4)}g.generateTexture(key,32,32)};
 person('pl',0x121a26,0x0a0e14,0x00e5ff);[[0x252c38,0x15110f,0xff2e88],[0x1f2c2b,0x0d0b0a,0x3dff9a],[0x2c2534,0x2a1c12,0xffb020],[0x262b32,0x3b3127,0x00e5ff],[0x2f2428,0x15110f,0xb07bff]].forEach((c,i)=>person('ped'+i,c[0],c[1],c[2],.45));
 g.clear();g.fillStyle(0x000000,.25).fillRoundedRect(7,6,16,38,6);g.fillStyle(0x1f2226).fillRect(10,2,5,9).fillRect(10,33,5,9);g.fillStyle(0x1b232e).fillRoundedRect(5,8,15,28,6);g.lineStyle(1.6,0x00e5ff,.95).strokeRoundedRect(5,8,15,28,6);g.fillStyle(0x0d1218).fillRoundedRect(7,20,11,12,4);g.fillStyle(0x1f2226).fillRect(1,9,23,3);g.fillStyle(0xfff6d8).fillCircle(12.5,7,2.5);g.generateTexture('sc',26,46);
 g.clear();g.fillStyle(0x000000,.4).fillRoundedRect(5,7,30,56,9);g.fillStyle(0x161d28).fillRect(0,17,4,5).fillRect(30,17,4,5);g.fillStyle(0x182231).fillRoundedRect(2,2,30,56,9);g.lineStyle(1.8,0xff2e88,.95).strokeRoundedRect(2,2,30,56,9);g.fillStyle(0x070b10).fillRoundedRect(5,14,24,10,3).fillRoundedRect(5,45,24,7,3);g.fillStyle(0x243044).fillRoundedRect(6,25,22,19,3);g.fillStyle(0x00e5ff,.9).fillRect(16,26,2,17);g.fillStyle(0x9fe8ff,.12).fillRoundedRect(7,15,20,4,2);g.fillStyle(0xffffff).fillRect(4,1,8,3).fillRect(22,1,8,3);g.fillStyle(0xff2a45).fillRect(4,57,8,3).fillRect(22,57,8,3);g.generateTexture('hatch',34,60);
 g.clear();g.fillStyle(0x000000,.35).fillRoundedRect(8,5,16,46,7);g.fillStyle(0x15181d).fillRoundedRect(10,1,8,13,3).fillRoundedRect(10,38,8,13,3);g.fillStyle(0x1b2230).fillRoundedRect(7,10,14,31,6);g.lineStyle(1.7,0xffb020,.95).strokeRoundedRect(7,10,14,31,6);
 g.fillStyle(0x2a3446).fillRoundedRect(9,12,10,9,4);g.fillStyle(0xffb020,.85).fillRect(13,13,2,7);g.fillStyle(0x0b0f15).fillRoundedRect(9,22,10,14,4);g.fillStyle(0x1f2226).fillRect(1,12,26,2.6);g.fillStyle(0x3a4250).fillCircle(2,13.3,2).fillCircle(26,13.3,2);
 g.fillStyle(0xfff6d8).fillCircle(14,3.2,2.6);g.fillStyle(0xff2a45).fillRect(11,49,6,2.2);g.generateTexture('moto',28,52);
 [0x1c2431,0x2a2f3b,0x2e1f2b,0x1b2b2c,0x33343c].forEach((c,i)=>{g.clear();g.fillStyle(0x000000,.4).fillRoundedRect(5,6,30,56,8);g.fillStyle(c).fillRoundedRect(2,2,30,56,8);g.lineStyle(1,[0x00e5ff,0xff2e88,0xb07bff,0x3dff9a,0xffb020][i],.35).strokeRoundedRect(2,2,30,56,8);g.fillStyle(0x070b10).fillRoundedRect(5,13,24,11,3).fillRoundedRect(5,44,24,7,3);g.fillStyle(0x9fe8ff,.1).fillRoundedRect(7,25,20,18,3);g.fillStyle(0xffffff).fillRect(4,1,7,3).fillRect(23,1,7,3);g.fillStyle(0xff2a45).fillRect(4,56,7,3).fillRect(23,56,7,3);g.generateTexture('car'+i,38,64)});
 g.clear();g.fillStyle(0x000000,.35).fillPoints([{x:24,y:6},{x:40,y:28},{x:40,y:78},{x:10,y:78},{x:6,y:28}],true);
 g.fillStyle(0x1b2230).fillPoints([{x:20,y:1},{x:37,y:24},{x:37,y:74},{x:32,y:79},{x:8,y:79},{x:3,y:74},{x:3,y:24}],true);
 g.lineStyle(1.8,0xff2e88,.95).strokePoints([{x:20,y:1},{x:37,y:24},{x:37,y:74},{x:32,y:79},{x:8,y:79},{x:3,y:74},{x:3,y:24}],true);
 g.fillStyle(0x2a3446).fillRoundedRect(8,30,24,26,4);g.fillStyle(0x00e5ff,.85).fillRect(10,32,20,4);g.fillStyle(0x0b0f15).fillRoundedRect(10,40,20,13,3);
 g.fillStyle(0xe9edf0,.9).fillRect(9,62,22,3);g.fillStyle(0xff2e88,.9).fillRect(17,18,6,6);g.fillStyle(0xfff6d8).fillCircle(20,8,2.2);g.generateTexture('boatp',40,80);
 g.destroy()}
const DIRV=[[0,-1],[1,0],[0,1],[-1,0]];
const laneX=(v,d)=>(d===2?v.c+.5:v.c+1.5)*T,laneY=(h,d)=>(d===1?h.r+1.5:h.r+.5)*T;
const ENTRIES=[...HSEG.flatMap(h=>[{x:-48,y:laneY(h,1),dir:1,road:h},{x:WW+48,y:laneY(h,3),dir:3,road:h}]),...VSEG.filter(v=>v.a===0).map(v=>({x:laneX(v,2),y:-48,dir:2,road:v}))];
const evc=(X,d)=>d===1?[(X.c+.5)*T,(X.c+1.5)*T]:d===3?[(X.c+1.5)*T,(X.c+.5)*T]:d===2?[(X.r+.5)*T,(X.r+1.5)*T]:[(X.r+1.5)*T,(X.r+.5)*T];
const opts=(X,d)=>{const {h,v,r,c}=X,no=v.a<r,so=v.b>r+1,we=h.a<c,ea=h.b>c+1;return d===1?{R:so?2:-1,L:no?0:-1,S:ea}:d===3?{R:no?0:-1,L:so?2:-1,S:we}:d===2?{R:we?3:-1,L:ea?1:-1,S:so}:{R:ea?1:-1,L:we?3:-1,S:no}};
const crossed=(p0,p1,v,inc)=>inc?(p0<v&&p1>=v):(p0>v&&p1<=v);
const setBD=c=>{if(c.dir&1)c.body.setSize(56,30);else c.body.setSize(30,56)};

/* ---------- scene ---------- */
class City extends Phaser.Scene{
 constructor(){super('city')}
 create(){scene=this;makeTextures(this);
  this.physics.world.setBounds(0,0,WW,WH);
  this.walls=this.physics.add.staticGroup();for(const [x,y,w,h] of SOL)this.walls.add(this.add.zone(x+w/2,y+h/2,w,h));
  this.live=new Map();this.pool=[];this.nslot=0;
  this.pl=this.physics.add.sprite(28.5*T,110.5*T,'pl').setDepth(5);this.pl.body.setCircle(10,6,6);this.pl.setCollideWorldBounds(true);
  this.vt=VEH[S.cur]&&S.veh.includes(S.cur)?S.cur:'scooter';this.sc=this.physics.add.sprite(37.5*T,110.5*T,VEH[this.vt].tex).setDepth(4).setRotation(Math.PI/2);this.fitBody();this.sc.setCollideWorldBounds(true);this.sc.body.setImmovable(true);
  this.physics.add.collider(this.pl,this.walls);this.physics.add.collider(this.sc,this.walls);
  /* the patrol boat lives on the water: its own sprite, and it only bumps into land, piers and ships */
  this.shore=this.physics.add.staticGroup();for(const [x,y,w,h] of BSOL)this.shore.add(this.add.zone(x+w/2,y+h/2,w,h));
  const B=VEH.boat;this.bt=this.physics.add.sprite(BERTH.main.x,BERTH.main.y,'boatp').setDepth(4).setRotation(BERTH.main.rot);this.bt.body.setCircle(B.r,(B.w-2*B.r)/2,(B.h-2*B.r)/2);this.bt.body.setImmovable(true);this.bt.setCollideWorldBounds(true);
  this.physics.add.collider(this.bt,this.shore);this.boating=false;this.showBoat(false);
  this.riding=false;this.heading=Math.PI/2;this.speed=0;this.autoFor=null;this.routeT=0;this.lastDist=null;
  this.routeG=this.add.graphics().setDepth(1);
  this.cars=[];for(let n=0;n<46;n++){const c=this.physics.add.sprite(-500,-500,'car'+(n%5)).setDepth(3);c.body.setImmovable(true);c.v=110+MR()*45;c.cs=c.v;c.wait=0;c.ghost=0;this.cars.push(c);this.placeCar(c,true)}
  this.physics.add.collider(this.pl,this.cars);this.physics.add.collider(this.sc,this.cars,()=>{this.speed*=-.3});
  this.peds=[];for(let i=0;i<60;i++){let p;
   if(MR()<.6){const h=HSEG[Math.floor(MR()*HSEG.length)],row=MR()<.5?h.r-1:h.r+2,len=(12+MR()*30)*T,a=(MR()<.55?2+MR()*100:2+MR()*170)*T;p=this.add.sprite(a+MR()*len,(row+.5)*T+(MR()*10-5),'ped'+(i%5));p.ax='x';p.a=a;p.b=Math.min(WW-20,a+len)}
   else{const v=VSEG[Math.floor(MR()*VSEG.length)],col=MR()<.5?v.c-1:v.c+2,lo=(v.a+1)*T,hi=v.b*T,a=lo+MR()*(hi-lo)*.6,len=Math.min(hi-a,(10+MR()*25)*T);p=this.add.sprite((col+.5)*T+(MR()*10-5),a+MR()*len,'ped'+(i%5));p.ax='y';p.a=a;p.b=a+len}
   p.setDepth(2);p.dir=MR()<.5?1:-1;p.v=26+MR()*24;this.peds.push(p)}
  const sites=new Map();for(const j of JOBS){const k=j.tx+','+j.ty;if(!sites.has(k))sites.set(k,{x:j.tx*T,y:j.ty*T,jobs:[]});sites.get(k).jobs.push(j)}
  this.mk=[...sites.values(),...SOON.map(j=>({x:j.tx*T,y:j.ty*T,jobs:[],soon:j}))].map(m=>{m.glow=this.add.circle(m.x,m.y,30,0x00e5ff,.08).setDepth(1);m.pad=this.add.polygon(m.x,m.y,[24,0,48,24,24,48,0,24],0x00e5ff,.16).setDepth(1);m.pad.setStrokeStyle(2,0x00e5ff,.9);m.ring=this.add.circle(m.x,m.y,24).setStrokeStyle(2,0x00e5ff).setDepth(1);this.tweens.add({targets:m.ring,scale:1.9,alpha:0,duration:1400,repeat:-1});return m});
  this.chev=this.add.triangle(0,0,0,0,20,0,10,14,0x00e5ff).setDepth(8);this.tweens.add({targets:this.chev,y:'-=10',duration:500,yoyo:true,repeat:-1});
  const cam=this.cameras.main;cam.setBounds(0,0,WW,WH);cam.startFollow(this.pl,true,.12,.12);cam.setBackgroundColor('#0b1622');
  this.layout();this.scale.on('resize',()=>this.layout());this.refreshMarkers();hud();this.stream(99);
  const mkLabels=()=>{for(const b of LAB)this.add.text(b.x,b.y,b.text.toUpperCase(),{fontFamily:'"JetBrains Mono", monospace',fontSize:'12px',fontStyle:'bold',color:b.col||'#e9f8ff',backgroundColor:'rgba(4,8,13,0.86)',padding:{x:7,y:4}}).setOrigin(.5).setDepth(6)};
  Promise.race([document.fonts?document.fonts.load('700 12px "JetBrains Mono"'):null,new Promise(r=>setTimeout(r,1500))]).catch(()=>{}).then(mkLabels)}
 me(){return this.riding?this.rv():this.pl}
 rv(){return this.boating?this.bt:this.sc}
 /* the boat is visible once bought; a fresh session finds it back at the Harbor Marina */
 showBoat(reset){const own=S.veh.includes('boat');this.bt.setVisible(own);this.bt.body.enable=own;if(reset||!own){this.bt.body.reset(BERTH.main.x,BERTH.main.y);this.bt.setRotation(BERTH.main.rot)}}
 /* a walkable tile next to the boat (a jetty or pier), to step off onto */
 dockSpot(){const b=this.bt;let best=null,bd=1e9;const tx=Math.floor(b.x/T),ty=Math.floor(b.y/T);
  for(let dy=-3;dy<=3;dy++)for(let dx=-3;dx<=3;dx++){const x=tx+dx,y=ty+dy;if(x<0||y<0||x>=COLS||y>=ROWS||!NAVW[y*COLS+x])continue;const cx=(x+.5)*T,cy=(y+.5)*T,d=Math.hypot(cx-b.x,cy-b.y);if(d<bd&&d<2.6*T){bd=d;best=[cx,cy]}}return best}
 layout(){const w=this.scale.width,h=this.scale.height;DPR=Math.min(2,window.devicePixelRatio||1);const z=Phaser.Math.Clamp(Math.min(w,h)/620,.72,1.25);this.cameras.main.setZoom(z);
  const small=w<600,mw=small?132:196,mh=small?100:140,top=small?62:64,f=$('mmf');Object.assign(f.style,{right:'10px',top:top+'px',width:mw+'px',height:mh+'px'});MM.width=mw*DPR;MM.height=mh*DPR;this.stream(99)}
 getSlot(){if(this.pool.length)return this.pool.pop();const key='ck'+(this.nslot++),tex=this.textures.createCanvas(key,CH+2,CH+2),img=this.add.image(0,0,key).setOrigin(0).setDepth(0);return{tex,img,key}}
 renderChunk(ci){const s=this.getSlot(),cx=ci%NCX,cy=(ci/NCX)|0,g=s.tex.context;g.setTransform(1,0,0,1,0,0);g.clearRect(0,0,CH+2,CH+2);g.setTransform(1,0,0,1,1-cx*CH,1-cy*CH);for(const i of BUCK[ci])drawO(g,DL[i],false);g.setTransform(1,0,0,1,0,0);g.globalAlpha=1;s.tex.refresh();s.img.setPosition(cx*CH-1,cy*CH-1).setVisible(true);this.live.set(ci,s)}
 stream(budget){const cam=this.cameras.main,me=this.me(),z=cam.zoom,hw=cam.width/z/2,hh=cam.height/z/2;
  const rng=m=>[Math.max(0,Math.floor((me.x-hw-m)/CH)),Math.min(NCX-1,Math.floor((me.x+hw+m)/CH)),Math.max(0,Math.floor((me.y-hh-m)/CH)),Math.min(NCY-1,Math.floor((me.y+hh+m)/CH))];
  const [kx0,kx1,ky0,ky1]=rng(700);for(const [ci,s] of this.live){const cx=ci%NCX,cy=(ci/NCX)|0;if(cx<kx0||cx>kx1||cy<ky0||cy>ky1){this.live.delete(ci);s.img.setVisible(false);if(this.pool.length<8)this.pool.push(s);else{s.img.destroy();this.textures.remove(s.key)}}}
  const [x0,x1,y0,y1]=rng(260),need=[];for(let cy=y0;cy<=y1;cy++)for(let cx=x0;cx<=x1;cx++){const ci=cy*NCX+cx;if(!this.live.has(ci))need.push(ci)}
  const dd=ci=>Math.hypot((ci%NCX+.5)*CH-me.x,(((ci/NCX)|0)+.5)*CH-me.y);need.sort((a,b)=>dd(a)-dd(b));for(const ci of need.slice(0,budget))this.renderChunk(ci)}
 refreshMarkers(){for(const m of this.mk){const st=siteState(m),col=hex2n(markerCol(m)),act=isHot(m),open=st.s==='open';m.pad.setFillStyle(col,act?.24:open?.14:.08);m.pad.setStrokeStyle(2,col,act?1:open?.75:.4);m.pad.setScale(act||open?1:.8);m.glow.setFillStyle(col,act?.13:open?.07:.03);m.ring.setStrokeStyle(2,col);m.ring.setVisible(act);if(act)this.chev.setFillStyle(col)}}
 fitBody(){const V=VEH[this.vt];this.sc.setTexture(V.tex);this.sc.body.setCircle(V.r,(V.w-2*V.r)/2,(V.h-2*V.r)/2)}
 useVehicle(v){if(!VEH[v]||VEH[v].water||this.boating)return;if(this.riding)this.dismount();this.vt=v;this.fitBody();const pl=this.pl;
  for(const [dx,dy] of[[1.7,0],[-1.7,0],[0,1.7],[0,-1.7],[2.6,0],[-2.6,0],[1.7,1.7],[-1.7,-1.7],[0,2.6],[0,-2.6]]){const x=pl.x+dx*T,y=pl.y+dy*T,tx=Math.floor(x/T),ty=Math.floor(y/T);
   if(tx>0&&ty>0&&tx<COLS-1&&ty<ROWS-1&&NAVD[ty*COLS+tx]&&!this.cars.some(c=>Math.hypot(c.x-x,c.y-y)<60)){this.sc.body.reset(x,y);this.sc.setRotation(Math.PI/2);this.heading=Math.PI/2;return}}
  this.sc.body.reset(pl.x+T,pl.y)}
 placeCar(c,anywhere){for(let t=0;t<25;t++){let x,y,dir,road;
   if(anywhere){if(MR()<.55){road=HSEG[Math.floor(MR()*HSEG.length)];dir=MR()<.5?1:3;y=laneY(road,dir);x=(2+MR()*(COLS-4))*T}else{road=VSEG[Math.floor(MR()*VSEG.length)];dir=MR()<.5?0:2;x=laneX(road,dir);y=(road.a+1+MR()*(road.b-road.a-2))*T}}
   else({x,y,dir,road}=ENTRIES[Math.floor(MR()*ENTRIES.length)]);
   if(this.cars.some(o=>o!==c&&Math.abs(o.x-x)<100&&Math.abs(o.y-y)<100))continue;
   if(anywhere&&Math.hypot(x-this.pl.x,y-this.pl.y)<120)continue;
   c.dir=dir;c.road=road;c.plan=null;c.wait=0;c.body.reset(x,y);c.rotation=dir*Math.PI/2;setBD(c);c.prevA=(dir&1)?x:y;return true}
  c.body.reset(-500,-500);c.dir=1;c.road=HSEG[0];c.prevA=-500;return false}
 turnCar(c,X,nd,coord){const nr=(nd&1)?X.h:X.v;let x=c.x,y=c.y;if(c.dir&1)x=coord;else y=coord;if(nd&1)y=laneY(nr,nd);else x=laneX(nr,nd);c.dir=nd;c.road=nr;c.plan=null;c.body.reset(x,y);setBD(c);c.prevA=(nd&1)?x:y}
 updCars(dt){const me=this.me();
  for(const c of this.cars){
   if(c.x<-70||c.x>WW+70||c.y<-70||c.y>WH+70){this.placeCar(c,false);continue}
   const d=c.dir,inc=d===1||d===2,along=(d&1)?c.x:c.y;
   for(const X of c.road.xs){const [e1,e2]=evc(X,d);
    if(crossed(c.prevA,along,e1,inc)){const o=opts(X,d),a=[];if(o.S)a.push('S','S','S');if(o.R>=0)a.push('R');if(o.L>=0)a.push('L');const act=a.length?a[Math.floor(MR()*a.length)]:'S';c.plan=X;c.act=act;if(act==='R')this.turnCar(c,X,o.R,e1);break}
    if(c.plan===X&&c.act==='L'&&crossed(c.prevA,along,e2,inc)){this.turnCar(c,X,opts(X,d).L,e2);break}}
   c.prevA=(c.dir&1)?c.x:c.y;
   const f=DIRV[c.dir];const ahead=(ox,oy,lat)=>{const dx=ox-c.x,dy=oy-c.y,al=dx*f[0]+dy*f[1];return al>0&&al<80&&Math.abs(dx*f[1]-dy*f[0])<lat};
   let block=ahead(me.x,me.y,26)?2:0;
   if(!block&&c.ghost<=0)for(const o of this.cars){if(o!==c&&Math.abs(o.x-c.x)<90&&Math.abs(o.y-c.y)<90&&ahead(o.x,o.y,20)){block=1;break}}
   if(block===1){c.wait+=dt;if(c.wait>2.5){c.ghost=1.2;c.wait=0}}else if(!block)c.wait=0;c.ghost-=dt;
   const tv=block?0:c.v;c.cs+=Phaser.Math.Clamp(tv-c.cs,-420*dt,240*dt);c.body.setVelocity(f[0]*c.cs,f[1]*c.cs);
   c.rotation+=Phaser.Math.Angle.Wrap(c.dir*Math.PI/2-c.rotation)*Math.min(1,dt*12)}}
 updRoute(){const n=nextJob(),me=this.me();if(!n){route=null;this.routeG.clear();return}
  /* across the water the route goes to the boat first, then by water to the jetty on the far side */
  let gx=n.tx*T,gy=n.ty*T,NAV=this.riding?NAVD:NAVW;const far=onIsle(gx,gy);
  if(this.boating){const b=far?BERTH.isle:BERTH.main;gx=b.x;gy=b.y;NAV=NAVB}
  else if(onIsle(me.x,me.y)!==far){if(!this.bt.visible){route=null;this.routeG.clear();return}gx=this.bt.x;gy=this.bt.y}
  route=routeTo(me.x,me.y,gx,gy,NAV);const g=this.routeG;g.clear();if(!route)return;
  let carry=34,dots=0;for(let k=1;k<route.length&&dots<140;k++){const [ax,ay]=route[k-1],[bx,by]=route[k],len=Math.hypot(bx-ax,by-ay);let s=carry;while(s<len&&dots<140){const x=ax+(bx-ax)*s/len,y=ay+(by-ay)*s/len;g.fillStyle(0x00e5ff,.16);g.fillCircle(x,y,9);g.fillStyle(0x00e5ff,.95);g.fillCircle(x,y,3.2);dots++;s+=28}carry=s-len}}
 drawMini(me){const g=MMX,cw=MM.width,ch=MM.height;if(!cw)return;const vw=1800,vh=vw*ch/cw,ox=me.x-vw/2,oy=me.y-vh/2,k=cw/vw;
  g.globalAlpha=1;g.fillStyle='#0b1622';g.fillRect(0,0,cw,ch);blitOv(g,ox,oy,vw,vh,0,0,cw,ch);
  drawRoute(g,route,(p,i)=>(p[i]-(i?oy:ox))*k,3.6*DPR);
  for(const m of this.mk){let x=(m.x-ox)*k,y=(m.y-oy)*k;const tgt=isHot(m),pd=8*DPR,open=!tgt&&siteState(m).s==='open';
   if(x<pd||y<pd||x>cw-pd||y>ch-pd){if(!tgt)continue;x=Phaser.Math.Clamp(x,pd,cw-pd);y=Phaser.Math.Clamp(y,pd,ch-pd)}pin(g,x,y,(tgt?6:open?4.8:3.6)*DPR,markerCol(m),tgt)}
  arrow(g,cw/2,ch/2,me.rotation,7*DPR)}
 update(time,dms){const dt=Math.min(dms,50)/1000,pl=this.pl,sc=this.sc;
  let kx=(keys.KeyD||keys.ArrowRight?1:0)-(keys.KeyA||keys.ArrowLeft?1:0),ky=(keys.KeyS||keys.ArrowDown?1:0)-(keys.KeyW||keys.ArrowUp?1:0);
  const useJoy=Math.hypot(joy.x,joy.y)>.15;if(overlay){kx=ky=0}
  this.updCars(dt);
  for(const p of this.peds){p[p.ax]+=p.dir*p.v*dt;if(p[p.ax]>p.b||p[p.ax]<p.a){p.dir*=-1;p[p.ax]=Phaser.Math.Clamp(p[p.ax],p.a,p.b)}p.rotation=p.ax==='x'?(p.dir>0?Math.PI/2:-Math.PI/2):(p.dir>0?Math.PI:0);p.scaleY=1+Math.sin(time/120+p.v)*.05}
  if(!this.riding){let vx=kx,vy=ky;if(useJoy&&!overlay){vx=joy.x;vy=joy.y}const m=Math.hypot(vx,vy);
   if(m>.1){const s=150*Math.min(1,m)/m;pl.body.setVelocity(vx*s,vy*s);pl.setRotation(Math.atan2(vx,-vy))}else pl.body.setVelocity(0,0);sc.body.setVelocity(0,0);this.bt.body.setVelocity(0,0)}
  else{const rv=this.rv(),tx=Math.floor(rv.x/T),ty=Math.floor(rv.y/T),grass=!this.boating&&tx>=0&&ty>=0&&tx<COLS&&ty<ROWS&&SURF[ty*COLS+tx]===0,V=this.boating?VEH.boat:VEH[this.vt],max=(grass?.5:1)*V.max;let thr=0,steer=0;
   if(!overlay){if(useJoy){const m=Math.min(1,Math.hypot(joy.x,joy.y)),ta=Math.atan2(joy.x,-joy.y),da=Phaser.Math.Angle.Wrap(ta-this.heading);steer=Phaser.Math.Clamp(da*3,-1,1);thr=m*(Math.abs(da)>2.2?-.4:1)}else{thr=-ky;steer=kx*(this.speed<-5?-1:1)}}
   if(thr>0)this.speed=Math.min(Math.max(max,this.speed),this.speed+V.acc*thr*dt);else if(thr<0)this.speed=Math.max(-90,this.speed+520*thr*dt);else this.speed*=Math.pow(.25,dt);
   if(this.speed>max)this.speed+=(max-this.speed)*dt*3;
   this.heading+=steer*V.steer*dt*Phaser.Math.Clamp(Math.abs(this.speed)/110,0,1);
   const b=rv.body;if(!b.blocked.none||!b.touching.none)this.speed*=.6;
   b.setVelocity(Math.sin(this.heading)*this.speed,-Math.cos(this.heading)*this.speed);rv.setRotation(this.heading);pl.body.reset(rv.x,rv.y);pl.setRotation(this.heading)}
  const me=this.me(),n=nextJob();
  const dd=distAt(me.x,me.y);if(dd!==this.lastDist&&!isOn('intro')){this.lastDist=dd;$('dname').textContent=dd.name;$('mmName').textContent=dd.name;banner(dd)}
  let near=null,nd=1e9;for(const m of this.mk){const d=Math.hypot(me.x-m.x,me.y-m.y);if(d<nd){nd=d;near=m}}if(nd>(this.riding?64:50))near=null;
  if(n&&!overlay){const d=Math.hypot(me.x-n.tx*T,me.y-n.ty*T);if(d<(this.riding?42:30)){if(this.autoFor!==n.id){this.autoFor=n.id;if(this.riding)this.dismount();briefJob(n)}}else if(d>90)this.autoFor=null}
  const V=VEH[this.vt],scD=Math.hypot(pl.x-sc.x,pl.y-sc.y),nearSc=!this.riding&&scD<V.r+33,btD=Math.hypot(pl.x-this.bt.x,pl.y-this.bt.y),nearBt=!this.riding&&this.bt.visible&&btD<VEH.boat.r+40&&btD<scD,touch=document.body.classList.contains('touch'),kb=t=>touch?esc(t):`${esc(t)}<kbd>E</kbd>`;
  // standing by your own vehicle beats a replay, a locked site or a coming-soon pin; an open contract wins only if it is closer
  const st0=near&&siteState(near),site=near&&(!(nearSc||nearBt)||(st0.s==='open'&&nd<=Math.min(scD,btD)))?near:null,st=site&&st0;let msg='',tgt=null;
  if(site&&site.soon)msg=esc(site.soon.name+': '+TRACKS[site.soon.track].name+' contracts arrive in '+(site.soon.later||'a later build'));
  else if(st&&st.s==='open'){tgt=st.j;msg=kb('Talk to '+st.j.client.split(',')[0]+' · '+st.j.name)}
  else if(st&&st.s==='done'){tgt=st.j;msg=kb('Replay '+st.j.name)}
  else if(st&&st.s==='locked')msg=esc(st.j.name+': '+lockReason(st.j));
  else if(nearBt)msg=kb('Pilot boat');else if(nearSc)msg=kb(V.verb+' '+V.short);
  else if(this.boating)msg=this.dockSpot()?kb('Step onto the jetty'):esc('Steer alongside a jetty to step off');else if(this.riding)msg=kb(this.vt==='scooter'?'Hop off':'Get out');
  const pr=$('prompt');if(overlay||!msg)pr.style.display='none';else{pr.style.display='block';if(pr.innerHTML!==msg)pr.innerHTML=msg}
  if(actQueued){actQueued=false;if(!overlay){if(tgt){if(this.riding&&this.dismount()===false)return;this.autoFor=tgt.id;briefJob(tgt)}else if(this.riding)this.dismount();else if(nearBt)this.mount(true);else if(nearSc)this.mount()}}
  this.routeT-=dms;if(this.routeT<=0){this.routeT=400;this.updRoute()}
  const cam=this.cameras.main,edge=$('edge');this.chev.setVisible(!!n);
  if(n){const tx=n.tx*T,ty=n.ty*T;this.chev.x=tx;if(Math.abs(this.chev.y-(ty-40))>20)this.chev.y=ty-40;
   const v=cam.worldView,inView=tx>v.x+20&&tx<v.right-20&&ty>v.y+20&&ty<v.bottom-20;
   if(inView||overlay)edge.style.display='none';else{const w=this.scale.width,h=this.scale.height,sx=(tx-v.x)*cam.zoom,sy=(ty-v.y)*cam.zoom,cx=w/2,cy=h/2,a=Math.atan2(sx-cx,-(sy-cy));
    const pd=46,k=Math.min((w/2-pd)/Math.abs(Math.sin(a)||1e-6),(h/2-pd)/Math.abs(Math.cos(a)||1e-6));edge.style.display='block';edge.style.left=Phaser.Math.Clamp(cx+Math.sin(a)*k,40,w-40)+'px';edge.style.top=Phaser.Math.Clamp(cy-Math.cos(a)*k,118,h-60)+'px';
    edge.firstElementChild.style.transform=`rotate(${a}rad)`;edge.lastElementChild.textContent=Math.round(Math.hypot(me.x-tx,me.y-ty)/T*3)+' m'}}else edge.style.display='none';
  if(!isOn('intro'))this.drawMini(me);
  coTick(dms/1000);
  this.stream(2)}
 mount(boat){this.boating=!!boat;this.riding=true;const rv=this.rv();this.heading=rv.rotation;this.speed=0;rv.body.setImmovable(false);this.pl.body.enable=false;this.pl.setScale(.85).setDepth(6);this.cameras.main.startFollow(rv,true,.1,.1);this.routeT=0}
 dismount(){if(this.boating){const spot=this.dockSpot();if(!spot){toast('<b>No jetty here</b><span>Steer the boat alongside a jetty or pier, then step off.</span>');return false}
   const b=this.bt;this.riding=false;this.boating=false;this.speed=0;b.body.setVelocity(0,0);b.body.setImmovable(true);this.pl.body.enable=true;this.pl.body.reset(spot[0],spot[1]);this.pl.setScale(1).setDepth(5);this.cameras.main.startFollow(this.pl,true,.12,.12);this.routeT=0;return true}
  this.riding=false;this.speed=0;const sc=this.sc;sc.body.setVelocity(0,0);sc.body.setImmovable(true);
  const px=sc.x+Math.cos(this.heading)*26,py=sc.y+Math.sin(this.heading)*26;this.pl.body.enable=true;this.pl.body.reset(px,py);this.pl.setScale(1).setDepth(5);this.cameras.main.startFollow(this.pl,true,.12,.12);this.routeT=0;return true}
}
window.__cow={get scene(){return scene},setJoy:(x,y)=>{joy={x,y}},route:()=>route,save:()=>S,nav:NAVW,navd:NAVD,surf:SURF,road:ROAD,COLS,T,jobs:()=>JOBS,openJob:j=>openJob(typeof j==='string'?jobById(j):j),cur:()=>job,flag:n=>flag(n),CF:()=>CF,VEH,CO:()=>CO,startCallout:id=>startCallout(jobById(id)),jobById,les:id=>lesById(id),brief:id=>briefLesson(lesById(id)),ready:t=>readiness(t),lock:id=>lockReason(jobById(id)),BERTH,navb:NAVB,onIsle,boatTo:(x,y)=>{const b=scene.bt;b.body.reset(x,y)}};
window.__game=new Phaser.Game({type:Phaser.AUTO,parent:'game',backgroundColor:'#05080d',scale:{mode:Phaser.Scale.RESIZE,width:'100%',height:'100%'},physics:{default:'arcade',arcade:{debug:false}},input:{keyboard:false},scene:[City]});
