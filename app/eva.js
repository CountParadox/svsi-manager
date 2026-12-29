// EVA theme graphics: original artwork drawn as SVG and turned into PNGs for units to show.
// Loaded with the theme. evaArt.list names the designs, evaArt.file(id, name, size) makes one.
window.evaArt=(()=>{
  const W=1920,H=1080,A='#f08724',R='#ff2a1c',M='#5ee39b',I='#f4e8dc',K='#050304';
  const esc=s=>String(s).replace(/[&<>"]/g,c=>`&#${c.charCodeAt(0)};`);
  const r=n=>Math.round(n*10)/10;
  // text: f is the face (t condensed, m mono, k mincho), sx squeezes it sideways, max shrinks it to fit
  function T(x,y,size,text,{f='t',fill=I,a='start',ls=0,sx=1,max=0,w=700,o=1}={}){
    const per={t:.46,m:.5,k:1}[f], wide=[...String(text)].reduce((n,c)=>n+(c>'⿿'?1:f==='k'?.58:per)*size+ls,0)*sx;
    if(max&&wide>max){const k=max/wide;size*=k;ls*=k}
    return `<text transform="translate(${x} ${y}) scale(${sx} 1)" font-family="Eva ${{t:'Telop',m:'Mono',k:'Mincho'}[f]}" font-weight="${{t:w,m:400,k:800}[f]}" font-size="${r(size)}" letter-spacing="${r(ls)}" text-anchor="${a}" fill="${fill}" opacity="${o}">${esc(text)}</text>`}
  const box=(x,y,w,h,s,sw=4,fill='none',o=1)=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" fill="${fill}" stroke="${s}" stroke-width="${sw}" opacity="${o}"/>`;
  const line=(d,s,sw=4,o=1)=>`<path d="${d}" fill="none" stroke="${s}" stroke-width="${sw}" opacity="${o}"/>`;
  const hex=(cx,cy,s)=>[0,1,2,3,4,5].map(i=>`${r(cx+s*Math.cos(i*Math.PI/3))},${r(cy+s*Math.sin(i*Math.PI/3))}`).join(' ');
  function field(s,fn){let g='';const dx=s*1.5,dy=s*Math.sqrt(3);
    for(let c=-1;c*dx<W+s;c++)for(let q=-1;q*dy<H+dy;q++){const x=c*dx,y=q*dy+(c&1?dy/2:0);g+=fn(x,y,c,q)||''}return g}
  const noise=(a,b)=>{const v=Math.sin(a*127.1+b*311.7)*43758.5453;return v-Math.floor(v)};
  const hazard=(y,h=54,id='hz')=>`<rect y="${y}" width="${W}" height="${h}" fill="url(#${id})"/>`;
  const frame=(c,body,extra='')=>`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}"><style>/*fonts*/</style><defs>
    <pattern id="hz" width="60" height="60" patternUnits="userSpaceOnUse" patternTransform="rotate(28)"><rect width="60" height="60" fill="#2c0d06"/><rect width="31" height="60" fill="#eaa626"/></pattern>
    <pattern id="hr" width="60" height="60" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="60" height="60" fill="${K}"/><rect width="30" height="60" fill="#d81a10"/></pattern>
    <filter id="glow" x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="14" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
    <radialGradient id="vg"><stop offset=".45" stop-opacity="0"/><stop offset="1" stop-opacity=".85"/></radialGradient>${extra}</defs>
    <rect width="${W}" height="${H}" fill="${c}"/>${body}</svg>`;

  const art={
    'no-signal':['No signal',n=>frame(K,
      field(92,(x,y,c,q)=>{const d=Math.hypot((x-960)/960,(y-540)/540),v=noise(c,q),lit=v>.35+d*.42;
        return `<polygon points="${hex(x,y,86)}" fill="${lit?'#c8170d':'#1a0403'}" stroke="#6d0d07" stroke-width="3" opacity="${r(lit?.95-d*.35:.8)}"/>`+(lit&&v>.72?`<path d="M${r(x)} ${r(y-58)}l24 38h-48zM${r(x)} ${r(y+58)}l24-38h-48z" fill="${K}"/>`:'')})+
      `<rect width="${W}" height="${H}" fill="url(#vg)"/>`+box(330,290,1260,500,R,6,K)+box(350,310,1220,460,R,2)+
      `<rect x="350" y="310" width="1220" height="34" fill="url(#hr)"/><rect x="350" y="736" width="1220" height="34" fill="url(#hr)"/>`+
      `<g filter="url(#glow)">${T(960,545,200,'信号途絶',{f:'k',fill:R,a:'middle',sx:.86})}</g>`+
      T(960,668,104,'NO SIGNAL',{fill:I,a:'middle',ls:26})+T(960,716,30,n,{f:'m',fill:R,a:'middle',ls:4,max:1140}))],

    'no-source':['No source',n=>{
      const wave=(k,c,o)=>{let d='';for(let x=0;x<=W;x+=12){const e=Math.min(1,Math.abs(x-960)/760)**2.2;d+=(x?'L':'M')+x+' '+r(400+Math.sin(x/(70+k*9)+k*1.3)*150*e)}return line(d,c,5,o)};
      const plug=(m)=>`<g transform="translate(960 400) scale(${m} 1)"><path d="M150-118h250l60 60v116l-60 60H150z" fill="${K}" stroke="${A}" stroke-width="6"/><path d="M210-118h70v236h-70z" fill="url(#hz)"/><path d="M460-26h560v52H460z" fill="${K}" stroke="${A}" stroke-width="6"/>${[-70,-14,42].map(y=>`<rect x="104" y="${y}" width="46" height="28" fill="${A}"/>`).join('')}</g>`;
      return frame(K,field(60,(x,y)=>`<polygon points="${hex(x,y,59)}" fill="none" stroke="${A}" stroke-opacity=".1" stroke-width="2"/>`)+hazard(0)+hazard(H-54)+
        [0,1,2,3,4].map(k=>wave(k,k%2?M:A,.28)).join('')+plug(1)+plug(-1)+line('M960 262V538',R,4)+`<path d="M960 236l22-30h-44zM960 564l22 30h-44z" fill="${R}"/>`+
        `<g filter="url(#glow)">${T(120,800,170,'映像源未接続',{f:'k',fill:I,sx:.8})}</g>`+T(124,920,96,'NO SOURCE',{fill:A,ls:18})+
        T(1796,800,40,'CONNECT A SOURCE',{fill:A,a:'end',ls:6})+T(1796,850,30,'AWAITING INPUT',{f:'m',fill:I,a:'end',o:.75})+T(1796,920,44,n,{fill:M,a:'end',ls:4,max:760}))}],

    'local-content':['Local content',n=>frame(K,
      `<defs><linearGradient id="bm"><stop stop-color="#ff7a14"/><stop offset=".5" stop-color="#f8ee18"/><stop offset="1" stop-color="#38f078"/></linearGradient></defs>`+
      box(70,70,1780,940,'#f8ee18',6)+`<rect x="70" y="70" width="1780" height="52" fill="url(#bm)"/>`+
      T(130,360,220,'内部映像',{f:'k',fill:'#f8ee18',sx:.92})+T(136,540,150,'LOCAL CONTENT',{fill:I,ls:10,max:1020})+T(138,620,38,'PLAYING FROM INTERNAL STORAGE',{f:'m',fill:'#f8ee18',ls:2})+
      `<rect x="130" y="720" width="1050" height="170" fill="url(#bm)"/>`+['VIDEO','IMAGE','LOCAL','STREAM','LIVE'].map((t,i)=>`<rect x="${146+i*206}" y="736" width="194" height="138" fill="#060203"/>`+T(243+i*206,800,44,t,{fill:i===2?'#38f078':'#5b5410',a:'middle',ls:3})+`<rect x="${166+i*206}" y="826" width="154" height="26" fill="${i===2?'#38f078':'#1b1a08'}"/>`).join('')+
      T(134,956,44,n,{fill:I,ls:5,max:1040})+
      box(1270,190,510,330,'#f8ee18',6)+T(1310,390,190,'内部',{f:'k',fill:'#f8ee18'})+T(1316,474,64,'INTERNAL',{fill:'#f8ee18',ls:12})+
      box(1270,560,510,330,'#4c420c',6)+T(1310,760,190,'外部',{f:'k',fill:'#4c420c'})+T(1316,844,64,'EXTERNAL',{fill:'#4c420c',ls:12}))],

    'standby':['Standby',n=>{
      const p=(d,cx,cy,t,k)=>`<path d="${d}" fill="${M}" stroke="${A}" stroke-width="8"/>`+T(cx,cy,104,t,{fill:'#04140b',a:'middle',ls:4})+T(cx,cy+62,46,k,{f:'k',fill:'#04140b',a:'middle'});
      return frame('#040706',field(48,(x,y)=>`<polygon points="${hex(x,y,47)}" fill="none" stroke="${M}" stroke-opacity=".08" stroke-width="2"/>`)+hazard(0,40)+hazard(H-40,40)+
        line('M960 500V620M700 760H610M1220 760H1310M690 480L800 620M1230 480L1120 620',A,14)+
        p('M620 110H1300V350L1160 490H760L620 350Z',960,290,'VIDEO','映像')+p('M110 560H520L690 730V960H110Z',385,790,'AUDIO','音声')+p('M1810 560H1400L1230 730V960H1810Z',1535,790,'CONTROL','制御')+
        `<g filter="url(#glow)">${T(960,770,150,'待機中',{f:'k',fill:A,a:'middle',sx:.92})}</g>`+T(960,890,84,'STANDBY',{fill:I,a:'middle',ls:16})+T(960,960,34,n,{f:'m',fill:M,a:'middle',ls:3,max:480})+
        T(110,170,34,'AV DISTRIBUTION SYSTEM',{fill:A,ls:4})+T(110,214,28,'ALL CHANNELS READY',{f:'m',fill:A,o:.8})+T(1810,170,34,'配信系統',{f:'k',fill:A,a:'end'}))}],

    'sound-only':['Sound only',n=>frame('#030304',
      `<defs><linearGradient id="mo" x2="0" y2="1"><stop stop-color="#17171c"/><stop offset="1" stop-color="#08080a"/></linearGradient></defs>`+
      `<path d="M610 60H1310V1020H610Z" fill="url(#mo)" stroke="#34343c" stroke-width="3"/><path d="M1310 60l56 30v900l-56 30z" fill="#050506" stroke="#222228" stroke-width="3"/>`+
      T(960,250,64,'音声のみ',{f:'k',fill:'#e6e4de',a:'middle',ls:12})+line('M700 330H1220',R,5)+`<g filter="url(#glow)">${T(960,560,190,'SOUND',{fill:R,a:'middle',ls:14})+T(960,750,190,'ONLY',{fill:R,a:'middle',ls:14})}</g>`+line('M700 830H1220',R,5)+T(960,920,56,n,{fill:'#e6e4de',a:'middle',ls:6,max:600}))],

    'title-card':['Title card',n=>frame('#000',
      T(150,330,290,'映像、',{f:'k',fill:'#fff',sx:.8})+T(800,620,290,'不在',{f:'k',fill:'#fff',sx:.8})+
      T(156,800,58,'EPISODE:00',{f:'k',fill:'#fff',sx:.84})+T(156,900,86,'The Picture Never Came',{f:'k',fill:'#fff',sx:.8,max:1600})+T(1770,1000,44,n,{f:'k',fill:'#fff',a:'end',sx:.84,max:1000}))],

    'restricted':['Restricted',n=>frame(K,
      field(74,(x,y,c,q)=>`<polygon points="${hex(x,y,71)}" fill="${noise(c,q)>.86?'#3a0704':'none'}" stroke="${R}" stroke-opacity=".16" stroke-width="2"/>`)+
      hazard(0,110,'hr')+hazard(H-110,110,'hr')+line(`M0 128H${W}M0 ${H-128}H${W}`,R,5)+
      `<g filter="url(#glow)">${T(960,540,340,'機密',{f:'k',fill:R,a:'middle',ls:40})}</g>`+T(960,730,130,'CONTENT PROTECTED',{fill:I,a:'middle',ls:12,max:1640})+T(960,810,40,'THIS SOURCE CAN’T BE SHOWN HERE',{f:'m',fill:R,a:'middle',ls:2})+T(960,890,44,n,{fill:A,a:'middle',ls:5,max:1400}))],
  };

  let fonts;
  async function draw(id,name,width){
    fonts??=fetch('/eva.css').then(x=>x.text()).then(t=>t.match(/@font-face\{[^}]*\}/g).join(''));
    const svg=art[id][1](name).replace('/*fonts*/',await fonts), img=new Image();
    img.src=URL.createObjectURL(new Blob([svg],{type:'image/svg+xml'}));
    await img.decode();
    const c=document.createElement('canvas'); c.width=width; c.height=width*9/16;
    // Some browsers only have the embedded fonts ready on a later draw
    c.getContext('2d').drawImage(img,0,0,c.width,c.height); await new Promise(r=>setTimeout(r,150));
    c.getContext('2d').drawImage(img,0,0,c.width,c.height); URL.revokeObjectURL(img.src);
    return c;
  }
  return {list:Object.entries(art).map(([id,[title]])=>[id,title]),
    thumb:async(id,name)=>(await draw(id,name,480)).toDataURL('image/jpeg',.85),
    file:async(id,name,size)=>{const c=await draw(id,name,+size.split('x')[0]);
      const b=await new Promise(r=>c.toBlob(r,'image/png'));return new File([b],`EVA_${id}.png`,{type:'image/png'})}};
})();
