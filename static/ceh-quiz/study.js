/* CEH 背題模式：直接顯示正解與詳解，分組瀏覽，手機左右滑換題。
   共用主頁面的 DATA、DOMQ、DMAP、DOMS、TIERS、S、mark()、esc()、save()、domName() 等全域值，要在主程式之後載入。 */
(function(){
'use strict';
const KLS='cehstudy_v1';
const DOM_ORDER=['D1','D2','D3','D4','D5','D6','D7','D8','D9'];
const TIER_KEYS=['short','mid','long'];
const SIZES=[[10,'10 題'],[20,'20 題'],[30,'30 題'],[50,'50 題'],[0,'不分組']];
const DEF={dom:'all',tiers:[],size:20,only:false,exp:false,rnd:false,shuf:false,seed:1,rote:0,rcat:'all',conf:false,aud:false};   // tiers 空陣列＝全部長度

let K=kload();
function kload(){
  try{const o=JSON.parse(localStorage.getItem(KLS));
    if(o&&o.seen) return {...DEF,at:{},pos:{},...o};}catch(e){}
  return {...DEF,at:{},pos:{},seen:{}};
}
// 舊版只存單一長度 K.tier，換成可複選的 K.tiers
if(K.tier!==undefined){ if(K.tier!=='all') K.tiers=[K.tier]; delete K.tier; }
if(!Array.isArray(K.tiers)) K.tiers=[];
function ksave(){ try{localStorage.setItem(KLS,JSON.stringify(K));}catch(e){} }
const $=id=>document.getElementById(id);
const dlabel=c=>(DOMS.find(d=>d[0]===c)||[,'其他'])[1];
const isPhone=()=>matchMedia('(max-width:720px)').matches;
// 必背題庫（rote.js）：{題號:[分類, 等級, 要背的重點]}；等級 2＝純記憶，1＝情境能縮小範圍但最後靠記憶
const RT=window.ROTE||{};
const RCATS=[['law','法規標準'],['model','模型分類'],['crypto','密碼學'],['spec','規格數字'],['tool','工具'],['term','名詞']];
const rcLabel=c=>(RCATS.find(x=>x[0]===c)||[,''])[1];
// 題組資料：易混淆題組（conf.js）與答案矛盾題（clash.js），格式都是 [{t:組名, tip:總整理, m:[[題號, 辨別句], ...]}]
// 答案矛盾題另有 k（'X' 同題同選項不同答、'V' 看選項決定）與 p（較站得住的那題）
function mkSet(arr){ const map={}, clue={}; arr.forEach((g,i)=>g.m.forEach(([n,k])=>{ map[n]=i; clue[n]=k; }));
  return {G:arr,map,clue,qn:Object.keys(map).length}; }
const CS=mkSet(window.CONF||[]), XS=mkSet(window.CLASH||[]);
const CF=CS.G, CK=CS.clue, CQN=CS.qn;
// K.conf：false＝不限，true＝只看易混淆題，'x'＝只看答案矛盾題
const act=()=>K.conf==='x'?XS:K.conf?CS:null;
const AUDN=Object.keys(AUD).length;
const setLabel=()=>K.conf==='x'?'答案矛盾':K.conf?'易混淆':'';
const inRote=q=>{ const r=RT[q.n]; return !!r && r[1]>=K.rote && (K.rcat==='all'||r[0]===K.rcat); };
// 易混淆：列出同組每一題的辨別句，本題標出來；點別題的題號展開那題的題幹與正解
function grpBox(q,St,x){
  const ci=St.map[q.n]; if(ci===undefined) return '';
  const g=St.G[ci];
  return `<div class="scf${x?' scx':''}"><div class="scf-h"><b>${x?'答案矛盾':'易混淆'}</b><span>${esc(g.t)}</span><em>${x?(g.k==='X'?'同題不同答':'看選項決定'):`同組 ${g.m.length} 題`}</em></div>
    ${g.tip?`<p class="scf-tip">${esc(g.tip)}</p>`:''}
    <ul class="scf-l">${g.m.map(([n,k])=>{ const o=QM.get(n), me=n===q.n, pk=x&&g.p===n;
      return `<li${me?' class="me"':''}><button class="scf-n" data-sact="peek"${me?' disabled':''}>Q${n}${me?'<small>本題</small>':''}</button><span class="scf-k">${pk?'<i class="scf-pk">較合理</i>':''}${esc(k)}</span>${me?'':`
        <div class="scf-p"><p class="scf-q">${esc(o.q)}</p><p class="scf-a"><b translate="no">${o.a.map(i=>LET[i]).join('/')}</b>${o.a.map(i=>esc(o.o[i])).join('　/　')}</p></div>`}</li>`; }).join('')}</ul></div>`;
}
const confBox=q=>grpBox(q,XS,true)+grpBox(q,CS,false);
function skey(q,cls){ const r=RT[q.n]; if(!r) return '';
  return `<div class="${cls||'skey'}"><b>${r[1]>1?'純背':'要背'}</b><span>${esc(r[2])}</span><em>${rcLabel(r[0])}</em></div>`; }

const app=$('studyApp');
app.innerHTML=`
<div class="bar"><div class="bar-in">
  <div class="brand"><b>背題</b><span id="ssub"></span></div>
  <div class="modes" role="group" aria-label="模式">
    <button data-go="practice" aria-pressed="false">練習</button>
    <button data-go="rev" aria-pressed="false"><span><span class="lg">記憶</span>複習</span></button>
    <a href="#study" aria-pressed="true">背題</a>
    <a href="#terms">名詞</a>
    <a href="#exam">模擬考</a>
  </div>
  <div class="mbtns" id="smb"></div>
</div><div class="rail"><div id="srail"></div></div></div>
<div class="wrap" id="swrap">
  <main><div id="smain"></div><div class="nav" id="snav"></div></main>
  <aside class="sside" id="sside"></aside>
</div>
<div class="scrim sscrim" data-sact="close"></div>`;

/* ---------- 範圍與分組 ---------- */
let G=[], gi=0, deck=[], pos=0, anim='';
const scopeKey=()=>K.dom+'|'+(K.tiers.length?K.tiers.join('+'):'all')+(K.rote?'|m'+K.rote+K.rcat:'')+(K.aud?'|a':'')+(K.conf?'|'+(K.conf==='x'?'x':'c'):'')+'|'+K.size+(K.shuf?'|r'+K.seed:'');
const gkey=()=>scopeKey()+'|'+gi;
function scope(){
  let d=DATA;
  if(K.dom==='wrong') d=d.filter(q=>S.wrong[q.n]);
  else if(K.dom!=='all') d=d.filter(q=>DMAP[q.n]===K.dom);
  if(K.tiers.length) d=d.filter(q=>K.tiers.includes(q.t));
  if(K.rote) d=d.filter(inRote);
  if(K.aud) d=d.filter(q=>AUD[q.n]);
  if(K.conf){
    // 一組裡只要有一題符合範圍，整組都帶進來，而且排在一起方便比對；隨機時打亂的是組的順序
    const A=act();
    let gs=[...new Set(d.filter(q=>A.map[q.n]!==undefined).map(q=>A.map[q.n]))].sort((a,b)=>a-b);
    if(K.shuf) gs=shuffled(gs,(K.conf==='x'?'clash':'conf')+K.seed);
    return gs.flatMap(i=>A.G[i].m.map(([n])=>QM.get(n)));
  }
  // 隨機：整個範圍先洗牌再分組，每組都是混在一起的題目；同一個 seed 洗出來的順序固定
  if(K.shuf){ d=d.slice(); let seed=hash('shuf'+K.seed);
    for(let i=d.length-1;i>0;i--){ seed=(seed*1103515245+12345)&0x7fffffff;
      const j=seed%(i+1); [d[i],d[j]]=[d[j],d[i]]; } }
  return d;
}
function shuffled(a,key){ a=a.slice(); let seed=hash(key);
  for(let i=a.length-1;i>0;i--){ seed=(seed*1103515245+12345)&0x7fffffff;
    const j=seed%(i+1); [a[i],a[j]]=[a[j],a[i]]; } return a; }
function build(){
  const s=scope(), n=K.size||s.length||1;
  G=[];
  if(K.conf){ // 易混淆題組不拆開：湊到每組題數後，在題組的交界才換下一組
    let cur=[], last=null;
    for(const q of s){ const c=act().map[q.n]; if(c!==last && cur.length>=n){ G.push(cur); cur=[]; } last=c; cur.push(q); }
    if(cur.length) G.push(cur);
  } else for(let i=0;i<s.length;i+=n) G.push(s.slice(i,i+n));
  gi=Math.min(K.at[scopeKey()]||0, Math.max(0,G.length-1));
  loadGroup();
}
// 這一組的題目在進組時固定下來，看的途中取消錯題也不會讓題目跳掉
function loadGroup(){
  const d=(G[gi]||[]).slice();
  if(K.rnd){ let seed=hash(gkey());
    for(let i=d.length-1;i>0;i--){ seed=(seed*1103515245+12345)&0x7fffffff;
      const j=seed%(i+1); [d[i],d[j]]=[d[j],d[i]]; } }
  deck=d; K.at[scopeKey()]=gi;
  pos=K.pos[gkey()]||0; if(pos>=deck.length) pos=0;
}
function move(d){
  if(d>0){
    if(pos<deck.length) pos++;
    else if(gi<G.length-1){ gi++; loadGroup(); pos=0; }
    else return false;
  } else {
    if(pos>0) pos--;
    else if(gi>0){ gi--; loadGroup(); pos=Math.max(0,deck.length-1); }
    else return false;
  }
  K.pos[gkey()]=pos; ksave(); return true;
}
function canGo(d){
  if(view==='quiz'){ const Z=K.quiz; return d>0 ? Z.i<Z.qs.length-1 : Z.i>0; }
  if(view!=='study') return false;
  return d>0 ? !(pos>=deck.length&&gi>=G.length-1) : !(pos===0&&gi===0);
}
function go(d){
  if(view==='quiz'){
    if(!canGo(d)) return false;
    K.quiz.i+=d; ksave(); anim=d>0?'in-r':'in-l'; drawMain(); anim='';
    if($('smain').getBoundingClientRect().top<0) window.scrollTo({top:0});
    return true;
  }
  if(view!=='study') return false;
  const g0=gi;
  if(!move(d)) return false;
  anim=d>0?'in-r':'in-l'; drawMain(); anim='';
  if(gi!==g0) drawSide(); else syncRow();
  if($('smain').getBoundingClientRect().top<0) window.scrollTo({top:0});
  return true;
}

/* ---------- 背完馬上測驗 ----------
   K.quiz = {label, gi, gk, qs:[題號], i, ans:{題號:選項}, done}
   view：study 背題 / quiz 測驗中 / result 成績 */
const QM=new Map(DATA.map(q=>[q.n,q]));
let view='study';
function setView(v){ view=v; K.view=v; ksave(); drawMB(); }
function startQuiz(ns,label){
  const qs=ns.slice();
  for(let i=qs.length-1;i>0;i--){ const j=Math.floor(Math.random()*(i+1)); [qs[i],qs[j]]=[qs[j],qs[i]]; }
  K.quiz={label,gi,gk:gkey(),qs,i:0,ans:{},done:false};
  closeSheet(); setView('quiz'); anim='in-r'; drawMain(); anim=''; drawSide(); window.scrollTo({top:0});
}
function quizGroup(){ startQuiz(deck.map(q=>q.n),(K.aud?'答案複查 · ':'')+(K.conf?setLabel()+' · ':'')+(K.rote?(K.rote>1?"純背":"必背")+(K.rcat!=="all"?" "+rcLabel(K.rcat):"")+" · ":"")+`第 ${gi+1} 組`); }
const isWrong=(Z,n)=>{ const g=Z.ans[n]; return g===undefined||!QM.get(n).a.includes(g); };
function qStats(){
  const Z=K.quiz; let ok=0,done=0;
  for(const n of Z.qs){ if(Z.ans[n]===undefined) continue; done++; if(!isWrong(Z,n)) ok++; }
  return {ok,done,n:Z.qs.length};
}
function answer(i){
  const Z=K.quiz, n=Z.qs[Z.i], q=QM.get(n);
  if(Z.ans[n]!==undefined||i>=q.o.length) return;
  Z.ans[n]=i;
  // 跟練習一樣：答錯收進錯題本、答對移出，並排進記憶曲線
  const right=q.a.includes(i);
  S.ans[n]=i;
  if(right) delete S.wrong[n]; else S.wrong[n]={c:domName(n)};
  srsGrade(n,right?'ok':'no'); save(); ksave();
  drawMain();
}
function finishQuiz(){
  const {done,n}=qStats();
  if(done<n && !confirm(`還有 ${n-done} 題沒作答，直接看結果？沒答的算錯。`)) return;
  K.quiz.done=true; setView('result'); anim='in-r'; drawMain(); anim=''; drawSide(); window.scrollTo({top:0});
}
function backToStudy(){
  const Z=K.quiz;
  if(Z && Z.gk!==gkey() && G[Z.gi]){ gi=Z.gi; loadGroup(); }
  pos=0; K.pos[gkey()]=0; setView('study'); anim='in-l'; drawMain(); anim=''; drawSide(); window.scrollTo({top:0});
}
function drawMB(){
  document.body.classList.toggle('s-quiz',view!=='study');
  $('smb').innerHTML = view==='study'
    ? '<button class="ic" data-sact="quiz">測驗</button><button class="ic" data-sact="nav">組別</button>'
    : '<button class="ic" data-sact="qback">回背題</button>';
}
function drawQuiz(){
  const Z=K.quiz, q=QM.get(Z.qs[Z.i]), given=Z.ans[q.n], done=given!==undefined;
  const st=qStats(), tl=TIERS.find(t=>t.k===q.t)||TIERS[0], sol=q.a.map(x=>LET[x]).join(' / ');
  $('ssub').textContent=`測驗 · ${Z.label} · ${Z.i+1} / ${st.n} · 答對 ${st.ok}`;
  $('srail').style.width=(st.done/st.n*100)+'%';
  const right=done&&q.a.includes(given);
  $('smain').innerHTML=`<div class="card scard qcard ${anim}" data-d="${DMAP[q.n]||''}">
    <div class="meta">
      <span class="qno">Q${q.n}</span><span class="dot"></span>
      <span class="cat">${esc(dlabel(DMAP[q.n])||q.c)}<span class="ce"> · ${esc(q.ce)}</span></span><span class="dot"></span>
      <span class="gauge ${tl.g}" title="${tl.label}"><i></i><i></i><i></i></span>
      ${audBadge(q.n)}<span class="qtag">測驗</span>
    </div>
    <div class="stem">${mark(q.q)}</div>
    <div class="opts">${q.o.map((t,i)=>done
      ? `<div class="opt ${q.a.includes(i)?'ok':i===given?'no':'dim'}"><span class="k" translate="no">${LET[i]}</span><span class="tx">${esc(t)}</span></div>`
      : `<button class="opt" type="button" data-sact="qa" data-i="${i}"><span class="k" translate="no">${LET[i]}</span><span class="tx">${esc(t)}</span></button>`).join('')}</div>
    ${done?`<div class="qres"><span class="verdict ${right?'y':'n'}">${right?'答對':'答錯'}<b translate="no">${right?'':'你選 '+LET[given]+' · '}正解 ${sol}</b></span></div>
    ${audNote(q)}${skey(q)}${confBox(q)}
    <div class="sx${K.exp?' open':''}" id="sx">
      <button class="sx-t" data-sact="exp"><span>詳解</span><span class="sx-ans" translate="no">正解 ${sol}</span><i aria-hidden="true">▾</i></button>
      <div class="sx-b"><div class="body">${esc(q.e)}</div></div>
    </div>`:''}
  </div>`;
  const last=Z.i===st.n-1;
  $('snav').innerHTML=`
    <button class="btn" data-sact="prev"${Z.i===0?' disabled':''}>上一題</button>
    <button class="btn pri" data-sact="${last?'qfin':'next'}">${last?'看結果':'下一題'}</button>
    <button class="btn mid" data-sact="qfin">交卷</button>
    <span class="keys">已答 ${st.done} / ${st.n}<em>A–H 作答　Enter 下一題　空白鍵 詳解</em></span>`;
}
function drawResult(){
  const Z=K.quiz, st=qStats(), pct=Math.round(st.ok/st.n*100);
  const wrong=Z.qs.filter(n=>isWrong(Z,n));
  const hasNext=Z.gi<G.length-1;
  $('ssub').textContent=`測驗結果 · ${Z.label}`;
  $('srail').style.width='100%';
  $('smain').innerHTML=`<div class="card scard qsum ${anim}">
    <div class="qscore ${pct>=70?'y':'n'}"><div class="big">${pct}%</div>
      <div><b>${Z.label}</b><p class="empty">答對 ${st.ok} / ${st.n}${st.done<st.n?` · 沒作答 ${st.n-st.done}`:''}${wrong.length?'。答錯的題目已收進錯題本。':'，全部答對！'}</p></div></div>
    <div class="sendb qacts">
      ${wrong.length?`<button class="btn pri" data-sact="qretry">只測答錯的 ${wrong.length} 題</button>`:''}
      <button class="btn${wrong.length?'':' pri'}" data-sact="qagain">整組再測一次</button>
      <button class="btn" data-sact="qback">回去背這組</button>
      ${hasNext?'<button class="btn" data-sact="qnext">背下一組</button>':''}
    </div>
    ${wrong.length?`<h4 class="qwh">答錯的題目</h4><div class="qwl">${wrong.map(n=>{ const q=QM.get(n), g=Z.ans[n];
      return `<div class="qw"><div class="qw-h"><span class="qno">Q${n}</span>${audBadge(n)}<span class="qw-s">${esc(q.q)}</span></div>
        ${g===undefined?'<p class="qw-y">沒作答</p>':`<p class="qw-y"><b translate="no">${LET[g]}</b>${esc(q.o[g])}</p>`}
        <p class="qw-a"><b translate="no">${q.a.map(x=>LET[x]).join('/')}</b>${q.a.map(x=>esc(q.o[x])).join('　/　')}</p>
        ${RT[n]?`<p class="qw-k">${esc(RT[n][2])}</p>`:''}${XS.clue[n]?`<p class="qw-c qw-x">${esc(XS.clue[n])}</p>`:''}${CK[n]?`<p class="qw-c">${esc(CK[n])}</p>`:''}</div>`; }).join('')}</div>`:''}
  </div>`;
  $('snav').innerHTML='';
}

/* ---------- 題目卡 ---------- */
function head(){
  const sl = (K.dom==='wrong'?'錯題本':K.dom==='all'?'全部':dlabel(K.dom))
    + (K.tiers.length?' · '+K.tiers.map(k=>TIERS.find(t=>t.k===k).label).join('＋'):'')
    + (K.rote?' · '+(K.rote>1?'純背':'必背')+(K.rcat!=='all'?' '+rcLabel(K.rcat):''):'')
    + (K.aud?' · 答案複查':'')+(K.conf?' · '+setLabel():'')
    + (K.shuf?' · 隨機':'');
  const len=deck.length;
  $('ssub').textContent = len
    ? `${sl} · 第 ${gi+1} / ${G.length} 組 · ${Math.min(pos+1,len)} / ${len}`
    : sl+' · 0 題';
  $('srail').style.width = len ? (Math.min(pos+1,len)/len*100)+'%' : '0';
}
function drawMain(){
  if(view==='quiz'&&K.quiz) return drawQuiz();
  if(view==='result'&&K.quiz) return drawResult();
  const m=$('smain');
  head();
  if(!deck.length){
    m.innerHTML=`<div class="card done"><div class="big">0</div>
      <p class="empty" style="font-size:14px;margin-top:12px">${K.dom==='wrong'
        ?'錯題本是空的。在練習或模擬考答錯、或在這裡按「標成錯題」的題目會收進來。'
        :K.conf==='x'?'這個範圍裡沒有答案矛盾題，把領域或長度切回「全部」。'
        :K.conf?'這個範圍裡沒有易混淆題組，換一個領域或長度。'
        :K.rote?'這個領域／長度裡沒有這類必背題，換一個分類或把領域切回「全部」。'
        :'這個範圍沒有題目，換一個領域或長度。'}</p></div>`;
    $('snav').innerHTML=''; return;
  }
  if(pos>=deck.length) return drawEnd();
  const q=deck[pos];
  if(!K.seen[q.n]){ K.seen[q.n]=1; }
  K.pos[gkey()]=pos; ksave();
  const tl=TIERS.find(t=>t.k===q.t)||TIERS[0];
  const sol=q.a.map(x=>LET[x]).join(' / ');
  const shown=q.o.map((t,i)=>[t,i]).filter(([,i])=>!K.only||q.a.includes(i));
  const hidden=q.o.length-shown.length;
  m.innerHTML=`<div class="card scard ${anim}" data-d="${DMAP[q.n]||''}">
    <div class="meta">
      <span class="qno">Q${q.n}</span><span class="dot"></span>
      <span class="cat">${esc(dlabel(DMAP[q.n])||q.c)}<span class="ce"> · ${esc(q.ce)}</span></span><span class="dot"></span>
      <span class="gauge ${tl.g}" title="${tl.label}"><i></i><i></i><i></i></span>
      ${audBadge(q.n)}
      ${q.s?`<span class="snapbadge">${q.s==='tool'?'工具題':'名詞題'}</span>`:''}
      ${flagBtn(q)}
    </div>
    <div class="sans"><b translate="no">正解 ${sol}</b><span>${q.a.map(i=>esc(q.o[i])).join('　/　')}</span></div>
    ${audNote(q)}${skey(q)}
    <div class="stem">${mark(q.q)}</div>
    <div class="opts">${shown.map(([t,i])=>`<div class="opt ${q.a.includes(i)?'ok':'dim'}">
      <span class="k" translate="no">${LET[i]}</span><span class="tx">${esc(t)}</span></div>`).join('')}</div>
    ${hidden?`<p class="shid">另外 ${hidden} 個選項已隱藏</p>`:''}
    ${confBox(q)}
    <div class="sx${K.exp?' open':''}" id="sx">
      <button class="sx-t" data-sact="exp"><span>詳解</span><span class="sx-ans" translate="no">正解 ${sol}</span><i aria-hidden="true">▾</i></button>
      <div class="sx-b"><div class="body">${esc(q.e)}</div></div>
    </div>
  </div>`;
  drawNav();
}
function flagBtn(q){
  const on=!!S.wrong[q.n];
  return `<button class="flag" data-sact="flag" data-on="${on?1:0}">${on?'已在錯題本':'標成錯題'}</button>`;
}
function drawEnd(){
  const len=deck.length, w=deck.filter(q=>S.wrong[q.n]).length, last=gi>=G.length-1;
  $('smain').innerHTML=`<div class="card done sdone scard ${anim}">
    <div class="big">✓</div>
    <h3>第 ${gi+1} 組看完了</h3>
    <p class="empty">這組 ${len} 題，其中 ${w} 題在錯題本。${last?'這是最後一組。':'往左滑或按「下一組」繼續。'}趁記憶還新，馬上測一次。</p>
    <div class="sendb">
      <button class="btn pri" data-sact="quiz">馬上測驗這組 ${len} 題</button>
      ${last?'':'<button class="btn" data-sact="next">下一組</button>'}
      <button class="btn" data-sact="again">這組從頭再看</button>
    </div></div>`;
  drawNav();
}
function drawNav(){
  const end=pos>=deck.length, len=deck.length;
  $('snav').innerHTML=`
    <button class="btn" data-sact="prev"${pos===0&&gi===0?' disabled':''}>上一題</button>
    ${end
      ? `<button class="btn mid" data-sact="next"${gi>=G.length-1?' disabled':''}>下一組</button>
    <button class="btn pri" data-sact="quiz">測驗這組</button>`
      : `<button class="btn pri" data-sact="next">下一題</button>
    <button class="btn mid" data-sact="exp">${K.exp?'收起詳解':'看詳解'}</button>`}
    <span class="keys">第 ${gi+1} 組 · ${Math.min(pos+1,len)} / ${len}<em>← → 換題　空白鍵 詳解　M 錯題</em></span>`;
}
function setExp(on){
  K.exp=on; ksave();
  const sx=$('sx'); if(sx) sx.classList.toggle('open',on);
  const b=document.querySelector('#snav .mid'); if(b) b.textContent=on?'收起詳解':'看詳解';
  const t=document.querySelector('[data-sact="exp"][data-k]'); if(t) t.setAttribute('aria-pressed',String(on));
  if(on && sx) sx.scrollIntoView({block:isPhone()?'start':'nearest',behavior:'smooth'});
}

/* ---------- 側欄 / 手機的組別抽屜 ---------- */
function chip(k,v,label,n,on,extra){
  return `<button class="chip" data-sact="${k}" data-v="${v}" aria-pressed="${on}"${extra||''}>${label}${n!==undefined?`<em>${n}</em>`:''}</button>`;
}
function drawSide(){
  const s=$('sside'), st=s.scrollTop;
  const wn=Object.keys(S.wrong).length;
  // 開了必背時，領域和長度的題數都只算必背題
  // 開了易混淆時，符合的題目會把整個題組帶進來，題數也照整組算
  const A=act();
  const pool=DATA.filter(q=>(!K.rote||inRote(q))&&(!K.aud||AUD[q.n])&&(!A||A.map[q.n]!==undefined));
  const cnt=a=>A?[...new Set(a.map(q=>A.map[q.n]))].reduce((t,i)=>t+A.G[i].m.length,0):a.length;
  const doms=[chip('dom','all','全部',cnt(pool),K.dom==='all')]
    .concat(DOM_ORDER.map(c=>chip('dom',c,`<i class="dd"></i>${esc(dlabel(c))}`,cnt(pool.filter(q=>DMAP[q.n]===c)),K.dom===c,` data-d="${c}"`)))
    .concat(chip('dom','wrong','錯題本',K.rote||K.conf||K.aud?cnt(pool.filter(q=>S.wrong[q.n])):wn,K.dom==='wrong'));
  // 長度的題數跟著目前選的領域算
  const inDom = K.dom==='wrong'?pool.filter(q=>S.wrong[q.n]):K.dom==='all'?pool:pool.filter(q=>DMAP[q.n]===K.dom);
  // 必背分類的題數跟著領域與長度算
  const rbase=(K.dom==='wrong'?DATA.filter(q=>S.wrong[q.n]):K.dom==='all'?DATA:DATA.filter(q=>DMAP[q.n]===K.dom))
    .filter(q=>RT[q.n]&&(!K.tiers.length||K.tiers.includes(q.t)));
  const rlv=rbase.filter(q=>RT[q.n][1]>=(K.rote||1));
  const rote=[chip('rote','0','全部題目',undefined,!K.rote),
    chip('rote','1','必背題',rbase.length,K.rote===1),
    chip('rote','2','只看純背',rbase.filter(q=>RT[q.n][1]>1).length,K.rote===2)];
  const rcats=[chip('rcat','all','全部分類',rlv.length,K.rcat==='all')]
    .concat(RCATS.map(([c,l])=>chip('rcat',c,l,rlv.filter(q=>RT[q.n][0]===c).length,K.rcat===c)));
  const tiers=[chip('tier','all','全部長度',undefined,!K.tiers.length)]
    .concat(TIER_KEYS.map(k=>{ const t=TIERS.find(x=>x.k===k);
      return chip('tier',k,t.label,cnt(inDom.filter(q=>q.t===k)),K.tiers.includes(k)); }));
  const sizes=SIZES.map(([v,l])=>chip('size',v,l,undefined,K.size===v));
  const seenAll=Object.keys(K.seen).length;
  const theme=($('theme')||{}).textContent||'主題';
  s.innerHTML=`
    <div class="sheet-h"><b>組別與設定</b><button class="ic" data-sact="close">完成</button></div>
    <div class="panel"><h4>必背題庫</h4><div class="chips">${rote.join('')}</div>
      ${K.rote?`<div class="chips">${rcats.join('')}</div>`:''}
      <p class="empty rnote">答案取決於教材或法規、標準的特定名詞與數字，光靠滲透測試經驗推不出來的題目。「純背」是完全只能靠記憶的那些。</p></div>
    <div class="panel"><h4>答案複查</h4><div class="chips">${chip('aud',K.aud?'0':'1','只看更正與爭議題',AUDN,K.aud)}</div>
      <p class="empty rnote">逐題重新作答、和題庫答案比對後，判定題庫答錯的題目已直接改成正確答案（卡片上標「已更正答案」），兩個答案都說得通的標「答案有爭議」。</p></div>
    <div class="panel"><h4>易混淆題組 <span class="sgc">${CF.length} 組</span></h4><div class="chips">${chip('conf',K.conf===true?'0':'1','只看易混淆題',CQN,K.conf===true)}</div>
      <p class="empty rnote">選項或題幹和別題很像、答案卻不一樣的題目。同一組排在一起，卡片下方列出每題的辨別句，點題號可以展開那題對照。</p></div>
    <div class="panel"><h4>答案矛盾題 <span class="sgc">${XS.G.length} 組</span></h4><div class="chips">${chip('conf',K.conf==='x'?'0':'x','只看答案矛盾題',XS.qn,K.conf==='x')}</div>
      <p class="empty rnote">題庫裡同一題出現兩次、答案卻不同的題目：有的題幹選項一字不差，有的是同一題換了選項。卡片會標出哪個答案較站得住，兩個都要記。</p></div>
    <div class="panel"><h4>範圍</h4><div class="chips">${doms.join('')}</div><div class="chips">${tiers.join('')}</div>
      <div class="chips">${chip('shuf','0','依題號',undefined,!K.shuf)}${chip('shuf','1','隨機',undefined,K.shuf)}${K.shuf?'<button class="chip" data-sact="reshuf">重新洗牌</button>':''}</div></div>
    <div class="panel"><h4>每組題數</h4><div class="chips">${sizes.join('')}</div></div>
    <div class="panel"><h4>組別 <span class="sgc">${G.length} 組</span></h4>
      <div class="sgl" id="sgl">${G.length?G.map((g,i)=>rowHtml(g,i)).join(''):'<p class="empty">這個範圍沒有題目。</p>'}</div>
      ${deck.length?`<button class="btn pri sqz" data-sact="quiz">測驗第 ${gi+1} 組（${deck.length} 題）</button>`:''}</div>
    <div class="panel"><h4>顯示</h4><div class="stg">
      <button class="ic" data-sact="only" aria-pressed="${K.only}">只看正解選項</button>
      <button class="ic" data-sact="exp" data-k="1" aria-pressed="${K.exp}">詳解一直展開</button>
      <button class="ic" data-sact="rnd" aria-pressed="${K.rnd}">組內隨機順序</button>
      <button class="ic" data-sact="hl" aria-pressed="${S.hl!==false}">重點標記</button>
      <button class="ic" data-sact="theme">${esc(theme)}</button>
    </div></div>
    <div class="panel"><h4>進度</h4>
      <div class="stat"><span>看過的題目</span><b>${seenAll} / ${DATA.length}</b></div>
      <div class="stat"><span>錯題本</span><b>${wn}</b></div>
      <p class="empty" style="margin:8px 0 10px">「標成錯題」和練習頁共用同一份錯題本，可以回練習用「只練錯題」測自己。</p>
      <button class="lnk" data-sact="reset" style="background:none;padding:0">清除看過紀錄</button>
    </div>`;
  s.scrollTop=st;
}
function confTitles(g){
  const A=act(); const t=[...new Set(g.map(q=>A.map[q.n]))].map(i=>A.G[i].t);
  return t.length>2?t.slice(0,2).join('、')+` 等 ${t.length} 組`:t.join('、');
}
function rowHtml(g,i){
  const seen=g.filter(q=>K.seen[q.n]).length;
  const lo=Math.min(...g.map(q=>q.n)), hi=Math.max(...g.map(q=>q.n));
  return `<button class="sg${i===gi?' cur':''}${seen===g.length?' full':''}" data-sact="grp" data-i="${i}">
    <span class="n">第 ${i+1} 組</span><span class="r">${K.conf?esc(confTitles(g)):K.shuf?'隨機 '+g.length+' 題':`Q${lo}–${hi}`}</span><span class="p">${seen}/${g.length}</span>
    <span class="t"><i style="width:${seen/g.length*100}%"></i></span></button>`;
}
function syncRow(){
  const el=document.querySelector(`#sgl .sg[data-i="${gi}"]`); if(!el||!G[gi]) return;
  const tmp=document.createElement('div'); tmp.innerHTML=rowHtml(G[gi],gi).trim();
  el.replaceWith(tmp.firstChild);
}
function openSheet(){
  drawSide(); document.body.classList.add('s-nav');
  // 只捲動組別清單本身，不要把整個抽屜捲走
  const l=$('sgl'), c=l&&l.querySelector('.sg.cur');
  if(c) requestAnimationFrame(()=>{ l.scrollTop=c.offsetTop-l.clientHeight/2+c.offsetHeight/2; });
}
function closeSheet(){ document.body.classList.remove('s-nav'); }

/* ---------- 操作 ---------- */
function rescope(){ if(view!=='study') setView('study'); build(); drawSide(); drawMain(); window.scrollTo({top:0}); }
app.addEventListener('click',e=>{
  const b=e.target.closest('[data-sact],[data-go]'); if(!b||b.disabled) return;
  if(b.dataset.go){ const m=b.dataset.go; location.hash=''; if(typeof setMode==='function') setMode(m); return; }
  const v=b.dataset.v, q=deck[pos];
  switch(b.dataset.sact){
    case 'quiz': if(deck.length) quizGroup(); break;
    case 'qa': answer(+b.dataset.i); break;
    case 'qfin': finishQuiz(); break;
    case 'qback':
      if(view==='quiz' && qStats().done<K.quiz.qs.length && !confirm('離開這次測驗？已作答的題目會保留在錯題本與記憶曲線。')) break;
      backToStudy(); break;
    case 'qretry': { const Z=K.quiz;
      startQuiz(Z.qs.filter(n=>isWrong(Z,n)), Z.label.replace(/ · 錯題重測$/,'')+' · 錯題重測'); break; }
    case 'qagain': { const Z=K.quiz;
      if(Z.gk!==gkey() && G[Z.gi]){ gi=Z.gi; loadGroup(); }
      startQuiz(deck.map(q=>q.n), Z.label.replace(/ · 錯題重測$/,'')); break; }
    case 'qnext': { const Z=K.quiz; gi=Math.min(Z.gi+1,G.length-1); loadGroup(); pos=0; K.pos[gkey()]=0;
      setView('study'); anim='in-r'; drawMain(); anim=''; drawSide(); window.scrollTo({top:0}); break; }
    case 'prev': go(-1); break;
    case 'next': go(1); break;
    case 'exp': setExp(!K.exp); break;
    case 'nav': openSheet(); break;
    case 'close': closeSheet(); break;
    case 'flag':
      if(!q) break;
      if(S.wrong[q.n]) delete S.wrong[q.n]; else S.wrong[q.n]={c:domName(q.n)};
      save(); b.outerHTML=flagBtn(q); drawSide(); break;
    case 'dom': K.dom=v; ksave(); rescope(); break;
    case 'rote': K.rote=+v; if(!K.rote) K.rcat='all'; ksave(); rescope(); break;
    case 'rcat': K.rcat=v; ksave(); rescope(); break;
    case 'aud': K.aud=v==='1'; ksave(); rescope(); break;
    case 'conf': K.conf=v==='x'?'x':v==='1'; ksave(); rescope(); break;
    case 'peek': b.closest('li').classList.toggle('open'); break;
    case 'shuf': K.shuf=v==='1'; ksave(); rescope(); break;
    case 'reshuf': {
      // 換一個 seed 重新洗；舊順序的進度用不到了，一併清掉
      const old='|r'+K.seed;
      for(const m of [K.at,K.pos]) for(const k of Object.keys(m)) if(k.endsWith(old)||k.includes(old+'|')) delete m[k];
      K.seed=(K.seed%1e6)+1+Math.floor(Math.random()*1e5); ksave(); rescope(); break; }
    case 'tier':
      // 長度可以複選；三種都選等於全部長度
      if(v==='all') K.tiers=[];
      else { const on=K.tiers.includes(v);
        K.tiers = on ? K.tiers.filter(x=>x!==v) : TIER_KEYS.filter(x=>x===v||K.tiers.includes(x));
        if(K.tiers.length===TIER_KEYS.length) K.tiers=[]; }
      ksave(); rescope(); break;
    case 'size': K.size=+v; ksave(); rescope(); break;
    case 'grp':
      if(view!=='study') setView('study');
      gi=+b.dataset.i; loadGroup(); ksave(); closeSheet();
      anim='in-r'; drawMain(); anim=''; drawSide(); window.scrollTo({top:0}); break;
    case 'again': pos=0; K.pos[gkey()]=0; ksave(); anim='in-l'; drawMain(); anim=''; break;
    case 'only': K.only=!K.only; ksave(); drawSide(); drawMain(); break;
    case 'rnd': { const cur=q&&q.n; K.rnd=!K.rnd; ksave(); loadGroup();
      const i=deck.findIndex(x=>x.n===cur); if(i>=0) pos=i; drawSide(); drawMain(); break; }
    case 'hl': S.hl=(S.hl===false); save(); drawSide(); drawMain(); break;
    case 'theme': { const t=$('theme'); if(t) t.click(); drawSide(); break; }
    case 'reset':
      if(confirm('清除背題的「看過」紀錄？錯題本和練習紀錄不受影響。')){
        K.seen={}; K.pos={}; K.at={}; ksave(); rescope(); }
      break;
  }
});

addEventListener('keydown',e=>{
  if(!document.body.classList.contains('mode-study')) return;
  if(e.key==='Escape'){ closeSheet(); return; }
  if(e.target.tagName==='INPUT'||e.metaKey||e.ctrlKey||e.altKey) return;
  if(document.body.classList.contains('s-nav')) return;
  if(view==='quiz'){
    const Z=K.quiz, done=Z.ans[Z.qs[Z.i]]!==undefined;
    if(e.key==='ArrowRight'){ e.preventDefault(); go(1); }
    else if(e.key==='ArrowLeft'){ e.preventDefault(); go(-1); }
    else if(e.key==='Enter'){ e.preventDefault(); if(Z.i<Z.qs.length-1) go(1); else finishQuiz(); }
    else if(e.key===' '){ e.preventDefault(); if(done) setExp(!K.exp); }
    else { const i=LET.indexOf(e.key.toUpperCase()); if(i>=0&&!done){ e.preventDefault(); answer(i); } }
    return;
  }
  if(view!=='study') return;
  if(e.key==='ArrowRight'){ e.preventDefault(); go(1); }
  else if(e.key==='ArrowLeft'){ e.preventDefault(); go(-1); }
  else if(e.key===' '||e.key==='Enter'){ e.preventDefault(); if(pos<deck.length) setExp(!K.exp); else go(1); }
  else if(e.key.toLowerCase()==='m'){ const f=document.querySelector('#smain [data-sact="flag"]'); if(f) f.click(); }
});

/* ---------- 左右滑動換題：卡片跟著手指走，放開後滑出去 ---------- */
(function(){
  const m=$('smain');
  let x0=null,y0=0,t0=0,axis=null,card=null;
  m.addEventListener('touchstart',e=>{
    if(e.touches.length!==1){x0=null;return;}
    x0=e.touches[0].clientX; y0=e.touches[0].clientY; t0=Date.now(); axis=null;
    card=view==='result'?null:m.querySelector('.scard');
  },{passive:true});
  m.addEventListener('touchmove',e=>{
    if(x0===null||!card) return;
    const dx=e.touches[0].clientX-x0, dy=e.touches[0].clientY-y0;
    if(!axis){ if(Math.abs(dx)<10&&Math.abs(dy)<10) return;
      axis=Math.abs(dx)>Math.abs(dy)*1.3?'x':'y'; }
    if(axis!=='x') return;
    // 到頭或到底時阻力變大，提示沒有下一張
    const edge=!canGo(dx<0?1:-1);
    card.style.transition='none';
    card.style.transform=`translateX(${edge?dx/4:dx}px) rotate(${(edge?dx/4:dx)/40}deg)`;
  },{passive:true});
  m.addEventListener('touchend',e=>{
    if(x0===null) return;
    const dx=e.changedTouches[0].clientX-x0, dt=Date.now()-t0, c=card;
    const isX=axis==='x'; x0=null; axis=null; card=null;
    if(!c||!isX) return;
    const fling=Math.abs(dx)>80||(Math.abs(dx)>35&&dt<260);
    const d=dx<0?1:-1;
    const can=canGo(d);
    if(fling&&can&&!String(getSelection())){
      c.style.transition='transform .16s ease-in,opacity .16s ease-in';
      c.style.transform=`translateX(${dx<0?-115:115}%)`; c.style.opacity='0';
      setTimeout(()=>go(d),150);
    } else {
      c.style.transition='transform .22s ease'; c.style.transform='';
    }
  },{passive:true});
  m.addEventListener('touchcancel',()=>{ if(card){card.style.transform='';} x0=null; card=null; },{passive:true});
})();

/* ---------- routing：#study 進入背題 ---------- */
function route(){
  const on=location.hash==='#study';
  document.body.classList.toggle('mode-study',on);
  if(on){
    if(typeof closeSheets==='function') closeSheets();
    build();
    view = K.quiz && ((K.view==='quiz'&&!K.quiz.done) || K.view==='result') ? K.view : 'study';
    drawMB(); drawSide(); drawMain(); window.scrollTo(0,0);
  } else closeSheet();
}
addEventListener('hashchange',route);
route();
})();
