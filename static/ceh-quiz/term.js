/* CEH 名詞辨析：把題庫選項裡出現的名詞一句話講清楚，容易混在一起的放成同一族，可以瀏覽也可以測驗。
   資料在 glos.js（window.GLOS）；共用主頁面的 DATA、DMAP、DOMS、esc()、LET、AUD 等全域值，要在主程式之後載入。 */
(function(){
'use strict';
const KLS='cehterm_v1';
// 弱項優先：依上次考試各領域的正確率由低到高排
const WEAK=['D1','D8','D5','D2','D4'];
const ORDER=[...WEAK,'D3','D7','D9','D6'];
const DEF={dom:'weak',show:'all',x:true,hide:false,dir:'d2t',size:20,q:'',st:{}};
let K=kload();
function kload(){
  try{const o=JSON.parse(localStorage.getItem(KLS)); if(o&&o.st) return {...DEF,...o};}catch(e){}
  return {...DEF,st:{}};
}
function ksave(){ try{localStorage.setItem(KLS,JSON.stringify(K));}catch(e){} }
const $=id=>document.getElementById(id);
const dlabel=c=>(DOMS.find(d=>d[0]===c)||[,'其他'])[1];
const QM=new Map(DATA.map(q=>[q.n,q]));

/* ---------- 資料：族 → 名詞；每個名詞給一個 id 方便存狀態 ---------- */
const FAM=(window.GLOS||[]).map((g,fi)=>({fi,d:g.d,f:g.f,tip:g.tip||'',
  m:g.m.map(([t,d,v,q,a,x])=>({t,d,v:v||'',q:q||[],a:a||[],x:!!x,fi,id:g.d+'|'+t}))}))
  .sort((a,b)=>ORDER.indexOf(a.d)-ORDER.indexOf(b.d)||a.fi-b.fi);
const ALL=FAM.flatMap(g=>g.m);
const FM=new Map(FAM.map(g=>[g.fi,g]));
const domOf=t=>FM.get(t.fi).d;
const DOMS_IN=ORDER.filter(c=>FAM.some(g=>g.d===c));
// 狀態：1＝熟，2＝不熟；沒有＝還沒標
const stOf=t=>K.st[t.id]||0;

function inScope(t){
  const d=domOf(t);
  if(K.dom==='weak'){ if(!WEAK.includes(d)) return false; }
  else if(K.dom!=='all' && d!==K.dom) return false;
  if(!K.x && t.x) return false;
  if(K.show==='new' && stOf(t)===1) return false;
  if(K.show==='bad' && stOf(t)!==2) return false;
  return true;
}
function matchQ(t){ const s=K.q.trim().toLowerCase(); if(!s) return true;
  return t.t.toLowerCase().includes(s)||t.d.toLowerCase().includes(s)||t.v.toLowerCase().includes(s); }
// 目前範圍裡的族（只留有名詞的）
function scopeFams(){
  return FAM.map(g=>({...g,m:g.m.filter(t=>inScope(t)&&matchQ(t))})).filter(g=>g.m.length);
}

/* ---------- 畫面骨架 ---------- */
const app=$('termApp');
app.innerHTML=`
<div class="bar"><div class="bar-in">
  <div class="brand"><b>名詞辨析</b><span id="tsub"></span></div>
  <div class="modes" role="group" aria-label="模式">
    <button data-go="practice" aria-pressed="false">練習</button>
    <button data-go="rev" aria-pressed="false"><span><span class="lg">記憶</span>複習</span></button>
    <a href="#study" aria-pressed="false">背題</a>
    <a href="#terms" aria-pressed="true">名詞</a>
    <a href="#exam">模擬考</a>
  </div>
  <div class="mbtns" id="tmb"></div>
</div><div class="rail"><div id="trail"></div></div></div>
<div class="wrap" id="twrap">
  <main><div id="tmain"></div><div class="nav" id="tnav"></div></main>
  <aside class="tside" id="tside"></aside>
</div>
<div class="scrim tscrim" data-tact="close"></div>`;

let view='list';   // list | quiz | result
function setView(v){ view=v; K.view=v; ksave(); drawMB(); }

/* ---------- 名詞表 ---------- */
function stBtns(t){ const s=stOf(t);
  return `<span class="tst"><button data-tact="st" data-v="1" aria-pressed="${s===1}">熟</button><button data-tact="st" data-v="2" aria-pressed="${s===2}">不熟</button></span>`; }
function refs(t){
  if(!t.q.length) return '';
  return `<button class="tref" data-tact="refs">題庫 ${t.q.length} 題${t.a.length?`<em>${t.a.length} 題是正解</em>`:''}</button>
    <div class="trl"></div>`;
}
// 題庫例題等展開時才畫，近千個名詞一次全畫太重
function refList(t){
  return t.q.map(n=>{ const q=QM.get(n); if(!q) return '';
      const isA=t.a.includes(n);
      return `<div class="trq${isA?' ans':''}"><span class="qno">Q${n}</span>${isA?'<i>正解</i>':'<i class="d">干擾項</i>'}<p>${esc(q.q)}</p>
        <p class="tra"><b translate="no">${q.a.map(i=>LET[i]).join('/')}</b>${q.a.map(i=>esc(q.o[i])).join('　/　')}</p></div>`; }).join('');
}
function termRow(t){
  return `<div class="tr s${stOf(t)}" data-id="${esc(t.id)}">
    <div class="tr-h"><b class="tt">${esc(t.t)}</b>${t.x?'<span class="tx">教材補充</span>':''}${stBtns(t)}</div>
    <p class="td${K.hide?' hid':''}"${K.hide?' data-tact="peek"':''}>${esc(t.d)}</p>
    ${t.v?`<p class="tv${K.hide?' hid':''}">${esc(t.v)}</p>`:''}
    ${refs(t)}
  </div>`;
}
function famN(g){ const bad=g.m.filter(t=>stOf(t)===2).length, ok=g.m.filter(t=>stOf(t)===1).length;
  return `${g.m.length} 個${ok?` · 熟 ${ok}`:''}${bad?` · <s>不熟 ${bad}</s>`:''}`; }
function famCard(g){
  return `<section class="card tfam" data-d="${g.d}" data-fi="${g.fi}">
    <div class="tf-h"><i class="dd"></i><b>${esc(g.f)}</b><span class="tf-d">${esc(dlabel(g.d))}</span>
      <span class="tf-n">${famN(g)}</span>
      ${g.m.length>1?`<button class="ic tf-q" data-tact="fquiz">測這族</button>`:''}</div>
    ${g.tip?`<p class="tf-tip">${esc(g.tip)}</p>`:''}
    <div class="tf-l">${g.m.map(termRow).join('')}</div>
  </section>`;
}
function drawList(){
  const fs=scopeFams(), n=fs.reduce((s,g)=>s+g.m.length,0);
  $('tsub').textContent=`${scopeName()} · ${fs.length} 族 · ${n} 個名詞`;
  const known=ALL.filter(t=>stOf(t)===1).length;
  $('trail').style.width=(known/ALL.length*100)+'%';
  $('tmain').innerHTML=`
    <div class="tsearch"><input id="tq" type="search" placeholder="搜尋名詞或定義，例如 hijacking、zone transfer" value="${esc(K.q)}" autocomplete="off" spellcheck="false"></div>
    ${fs.length?fs.map(famCard).join(''):`<div class="card tnone"><p class="empty">${K.q?'找不到符合的名詞。':K.show==='bad'?'這個範圍沒有標成「不熟」的名詞。測驗答錯或按「不熟」的名詞會出現在這裡。':K.show==='new'?'這個範圍的名詞都標成熟了。':'這個範圍沒有名詞。'}</p></div>`}`;
  $('tnav').innerHTML=n>1?`<button class="btn pri" data-tact="quiz">測驗這個範圍（${Math.min(n,K.size||n)} 題）</button>`:'';
}
function scopeName(){
  return (K.dom==='weak'?'弱項領域':K.dom==='all'?'全部領域':dlabel(K.dom))
    +(K.show==='new'?' · 未熟':K.show==='bad'?' · 不熟':'')+(K.x?'':' · 不含補充');
}

/* ---------- 測驗：給定義選名詞（或反過來），干擾選項從同一族挑 ---------- */
function shuffle(a){ a=a.slice(); for(let i=a.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[a[i],a[j]]=[a[j],a[i]];} return a; }
const TM=new Map(ALL.map(t=>[t.id,t]));
function mkQ(t){
  const g=FM.get(t.fi);
  // 同族先挑，不夠四個再從同領域補；定義一樣的不要同時出現
  let pool=shuffle(g.m.filter(x=>x.id!==t.id&&x.d!==t.d));
  if(pool.length<3) pool=pool.concat(shuffle(ALL.filter(x=>x.fi!==t.fi&&domOf(x)===g.d&&x.d!==t.d)).slice(0,3-pool.length));
  return {id:t.id,o:shuffle([t.id,...pool.slice(0,3).map(x=>x.id)])};
}
function startQuiz(ts,label){
  const list=shuffle(ts).slice(0,K.size||ts.length);
  K.quiz={qs:list.map(mkQ),i:0,ans:{},label,dir:K.dir};
  setView('quiz'); draw(); window.scrollTo({top:0});
}
function qStats(){ const Z=K.quiz, done=Object.keys(Z.ans).length;
  return {n:Z.qs.length,done,ok:Z.qs.filter(q=>Z.ans[q.id]===q.id).length}; }
function answer(id){
  const Z=K.quiz, q=Z.qs[Z.i]; if(Z.ans[q.id]!==undefined) return;
  Z.ans[q.id]=id;
  K.st[q.id]= id===q.id ? (K.st[q.id]===2?2:1) : 2;
  // 答錯時選到的那個也算不熟：兩個都要分清楚
  if(id!==q.id) K.st[id]=2;
  ksave(); drawQuiz();
}
function drawQuiz(){
  const Z=K.quiz, q=Z.qs[Z.i], t=q&&TM.get(q.id);
  if(!t){ setView('list'); return draw(); }
  const g=FM.get(t.fi);
  const st=qStats(), given=Z.ans[q.id], done=given!==undefined, right=given===q.id, d2t=Z.dir==='d2t';
  $('tsub').textContent=`測驗 · ${Z.label} · ${Z.i+1} / ${st.n} · 答對 ${st.ok}`;
  $('trail').style.width=(st.done/st.n*100)+'%';
  const optTx=o=>{ const x=TM.get(o); return d2t?esc(x.t):esc(x.d); };
  const gv=done&&!right?TM.get(given):null;
  $('tmain').innerHTML=`<div class="card tquiz" data-d="${g.d}">
    <div class="meta"><span class="qno">${Z.i+1} / ${st.n}</span><span class="dot"></span><span class="cat">${esc(dlabel(g.d))} · ${esc(g.f)}</span>${t.x?'<span class="tx">教材補充</span>':''}<span class="qtag">${d2t?'看定義選名詞':'看名詞選定義'}</span></div>
    <div class="tq-s">${d2t?esc(t.d):`<b>${esc(t.t)}</b>`}</div>
    <div class="opts">${q.o.map((o,i)=>{ const x=TM.get(o);
      return done
      ? `<div class="opt ${o===q.id?'ok':o===given?'no':'dim'}"><span class="k" translate="no">${LET[i]}</span><span class="tx2">${optTx(o)}${d2t&&o===given&&!right?`<small>${esc(x.d)}</small>`:''}${!d2t&&(o===q.id||o===given)?`<small>${esc(x.t)}</small>`:''}</span></div>`
      : `<button class="opt" type="button" data-tact="qa" data-o="${esc(o)}"><span class="k" translate="no">${LET[i]}</span><span class="tx2">${optTx(o)}</span></button>`; }).join('')}</div>
    ${done?`<div class="tq-r"><span class="verdict ${right?'y':'n'}"><span class="vt">${right?'答對':'答錯'}</span>${right?'':`<b>正解 ${esc(t.t)}</b>`}</span>
      ${t.v?`<p class="tv"><b>${esc(t.t)}</b>${esc(t.v)}</p>`:''}${gv&&gv.v?`<p class="tv"><b>${esc(gv.t)}</b>${esc(gv.v)}</p>`:''}
      ${g.tip?`<p class="tf-tip">${esc(g.tip)}</p>`:''}</div>`:''}
  </div>`;
  const last=Z.i===st.n-1;
  $('tnav').innerHTML=`<button class="btn" data-tact="prev"${Z.i===0?' disabled':''}>上一題</button>
    <button class="btn pri" data-tact="${last?'qfin':'next'}">${last?'看結果':'下一題'}</button>
    <span class="keys">已答 ${st.done} / ${st.n}<em>A–D 作答　Enter 下一題</em></span>`;
}
function drawResult(){
  const Z=K.quiz, st=qStats(), pct=Math.round(st.ok/st.n*100);
  const wrong=Z.qs.filter(q=>Z.ans[q.id]!==q.id);
  $('tsub').textContent=`測驗結果 · ${Z.label}`; $('trail').style.width='100%';
  $('tmain').innerHTML=`<div class="card qsum">
    <div class="qscore ${pct>=70?'y':'n'}"><div class="big">${pct}%</div>
      <div><b>${esc(Z.label)}</b><p class="empty">答對 ${st.ok} / ${st.n}${st.done<st.n?` · 沒作答 ${st.n-st.done}`:''}${wrong.length?'。答錯的名詞（連同你選錯的那個）已標成「不熟」。':'，全部答對！'}</p></div></div>
    <div class="sendb qacts">
      ${wrong.length?`<button class="btn pri" data-tact="qretry">只測答錯的 ${wrong.length} 個</button>`:''}
      <button class="btn${wrong.length?'':' pri'}" data-tact="qagain">換一批再測</button>
      <button class="btn" data-tact="qback">回名詞表</button>
    </div>
    ${wrong.length?`<h4 class="qwh">答錯的名詞</h4><div class="qwl">${wrong.map(q=>{ const t=TM.get(q.id), g=Z.ans[q.id]!==undefined?TM.get(Z.ans[q.id]):null;
      return `<div class="qw"><p class="qw-a"><b>${esc(t.t)}</b>${esc(t.d)}</p>
        ${g?`<p class="qw-y"><b>${esc(g.t)}</b>${esc(g.d)}</p>`:'<p class="qw-y">沒作答</p>'}
        ${t.v?`<p class="qw-c tqv">${esc(t.v)}</p>`:''}</div>`; }).join('')}</div>`:''}
  </div>`;
  $('tnav').innerHTML='';
}

/* ---------- 側欄 / 手機抽屜 ---------- */
function chip(k,v,label,n,on,extra){
  return `<button class="chip" data-tact="${k}" data-v="${v}" aria-pressed="${on}"${extra||''}>${label}${n!==undefined?`<em>${n}</em>`:''}</button>`;
}
function drawSide(){
  const s=$('tside'), top=s.scrollTop;
  const base=t=>(K.x||!t.x);
  const cntD=c=>ALL.filter(t=>base(t)&&domOf(t)===c).length;
  const doms=[chip('dom','weak','弱項領域',WEAK.filter(c=>DOMS_IN.includes(c)).reduce((s,c)=>s+cntD(c),0),K.dom==='weak'),
    chip('dom','all','全部',ALL.filter(base).length,K.dom==='all')]
    .concat(DOMS_IN.map(c=>chip('dom',c,`<i class="dd"></i>${esc(dlabel(c))}`,cntD(c),K.dom===c,` data-d="${c}"`)));
  const inD=ALL.filter(t=>base(t)&&(K.dom==='all'||(K.dom==='weak'?WEAK:[K.dom]).includes(domOf(t))));
  const shows=[chip('show','all','全部',inD.length,K.show==='all'),
    chip('show','new','還沒熟的',inD.filter(t=>stOf(t)!==1).length,K.show==='new'),
    chip('show','bad','不熟',inD.filter(t=>stOf(t)===2).length,K.show==='bad')];
  const sizes=[[10,'10 題'],[20,'20 題'],[40,'40 題'],[0,'全部']].map(([v,l])=>chip('size',v,l,undefined,K.size===v));
  const xn=ALL.filter(t=>t.x).length, known=ALL.filter(t=>stOf(t)===1).length, bad=ALL.filter(t=>stOf(t)===2).length;
  const theme=($('theme')||{}).textContent||'主題';
  s.innerHTML=`
    <div class="sheet-h"><b>範圍與設定</b><button class="ic" data-tact="close">完成</button></div>
    <div class="panel"><h4>範圍</h4><div class="chips">${doms.join('')}</div>
      <p class="empty rnote">「弱項領域」是上次考試正確率最低的五個：資安概論、雲端、Web、偵察、網路與邊界。</p></div>
    <div class="panel"><h4>顯示</h4><div class="chips">${shows.join('')}</div>
      <div class="chips">${chip('x',K.x?'0':'1','含教材補充',xn,K.x)}</div>
      <p class="empty rnote">「教材補充」是題庫沒出現、但官方教材常考的名詞（多半在資安概論與雲端），正式考試會出題庫沒有的題目就是考這些。</p></div>
    <div class="panel"><h4>測驗</h4>
      <div class="chips">${chip('dir','d2t','看定義選名詞',undefined,K.dir==='d2t')}${chip('dir','t2d','看名詞選定義',undefined,K.dir==='t2d')}</div>
      <div class="chips">${sizes.join('')}</div>
      <p class="empty rnote">選項都從同一族挑，練的就是考試時分辨長得很像的選項。答錯的名詞和你選錯的那個都會標成「不熟」。</p>
      <button class="btn pri sqz" data-tact="quiz">開始測驗</button></div>
    <div class="panel"><h4>背法</h4><div class="stg">
      <button class="ic" data-tact="hide" aria-pressed="${K.hide}">遮住定義（點一下才顯示）</button>
      <button class="ic" data-tact="theme">${esc(theme)}</button>
    </div></div>
    <div class="panel"><h4>進度</h4>
      <div class="stat"><span>標成熟的</span><b>${known} / ${ALL.length}</b></div>
      <div class="stat"><span>不熟</span><b>${bad}</b></div>
      <button class="lnk" data-tact="reset" style="background:none;padding:0;margin-top:8px">清除熟／不熟紀錄</button>
    </div>`;
  s.scrollTop=top;
}
function drawMB(){
  document.body.classList.toggle('t-quiz',view!=='list');
  $('tmb').innerHTML = view==='list'
    ? '<button class="ic" data-tact="quiz">測驗</button><button class="ic" data-tact="nav">範圍</button>'
    : '<button class="ic" data-tact="qback">回名詞表</button>';
}
function draw(){ if(view==='quiz') drawQuiz(); else if(view==='result') drawResult(); else drawList(); }
function openSheet(){ drawSide(); document.body.classList.add('t-nav'); }
function closeSheet(){ document.body.classList.remove('t-nav'); }
function rescope(){ if(view!=='list') setView('list'); drawSide(); drawList(); window.scrollTo({top:0}); }
function scopeTerms(){ return scopeFams().flatMap(g=>g.m); }

/* ---------- 操作 ---------- */
app.addEventListener('click',e=>{
  const b=e.target.closest('[data-tact],[data-go]'); if(!b||b.disabled) return;
  if(b.dataset.go){ const m=b.dataset.go; location.hash=''; if(typeof setMode==='function') setMode(m); return; }
  const v=b.dataset.v, row=b.closest('.tr'), t=row&&TM.get(row.dataset.id);
  switch(b.dataset.tact){
    case 'st': { const n=+v; if(K.st[t.id]===n) delete K.st[t.id]; else K.st[t.id]=n; ksave();
      row.className='tr s'+stOf(t); row.querySelector('.tst').outerHTML=stBtns(t);
      const f=b.closest('.tfam'), ms=scopeFams().find(x=>x.fi===+f.dataset.fi);
      if(ms) f.querySelector('.tf-n').innerHTML=famN(ms);
      drawSide(); break; }
    case 'peek': b.classList.toggle('hid'); { const tv=row.querySelector('.tv'); if(tv) tv.classList.toggle('hid',b.classList.contains('hid')); } break;
    case 'refs': { const l=row.querySelector('.trl'); if(!l.innerHTML) l.innerHTML=refList(t); row.classList.toggle('open'); break; }
    case 'fquiz': { const g=scopeFams().find(x=>x.fi===+b.closest('.tfam').dataset.fi); if(g) startQuiz(g.m,g.f); break; }
    case 'quiz': { const ts=scopeTerms(); closeSheet(); if(ts.length>1) startQuiz(ts,scopeName()); break; }
    case 'qa': answer(b.dataset.o); break;
    case 'prev': if(K.quiz.i>0){ K.quiz.i--; ksave(); drawQuiz(); } break;
    case 'next': if(K.quiz.i<K.quiz.qs.length-1){ K.quiz.i++; ksave(); drawQuiz(); window.scrollTo({top:0}); } break;
    case 'qfin': setView('result'); drawResult(); window.scrollTo({top:0}); break;
    case 'qretry': { const Z=K.quiz; startQuiz(Z.qs.filter(q=>Z.ans[q.id]!==q.id).map(q=>TM.get(q.id)).filter(Boolean),Z.label.replace(/ · 錯題重測$/,'')+' · 錯題重測'); break; }
    case 'qagain': { const ts=scopeTerms(); if(ts.length>1) startQuiz(ts,scopeName()); break; }
    case 'qback': setView('list'); drawSide(); drawList(); window.scrollTo({top:0}); break;
    case 'nav': openSheet(); break;
    case 'close': closeSheet(); break;
    case 'dom': K.dom=v; ksave(); rescope(); break;
    case 'show': K.show=v; ksave(); rescope(); break;
    case 'x': K.x=v==='1'; ksave(); rescope(); break;
    case 'dir': K.dir=v; ksave(); drawSide(); break;
    case 'size': K.size=+v; ksave(); drawSide(); if(view==='list') drawList(); break;
    case 'hide': K.hide=!K.hide; ksave(); drawSide(); drawList(); break;
    case 'theme': { const th=$('theme'); if(th) th.click(); drawSide(); break; }
    case 'reset': if(confirm('清除名詞的熟／不熟紀錄？')){ K.st={}; ksave(); rescope(); } break;
  }
});
let qT=0;
app.addEventListener('input',e=>{
  if(e.target.id!=='tq') return;
  K.q=e.target.value; ksave();
  // 打字停一下才重畫（近千個名詞），重畫後保留搜尋框的游標
  clearTimeout(qT); qT=setTimeout(()=>{ const i0=$('tq'), pos=i0.selectionStart; drawList();
    const i=$('tq'); i.focus(); i.setSelectionRange(pos,pos); },220);
});
addEventListener('keydown',e=>{
  if(!document.body.classList.contains('mode-term')) return;
  if(e.key==='Escape'){ closeSheet(); return; }
  if(e.target.tagName==='INPUT'||e.metaKey||e.ctrlKey||e.altKey) return;
  if(view!=='quiz') return;
  const Z=K.quiz, q=Z.qs[Z.i], done=Z.ans[q.id]!==undefined;
  if(e.key==='ArrowRight'||(e.key==='Enter'&&done)){ e.preventDefault(); if(Z.i<Z.qs.length-1){ Z.i++; ksave(); drawQuiz(); } else { setView('result'); drawResult(); } }
  else if(e.key==='ArrowLeft'){ e.preventDefault(); if(Z.i>0){ Z.i--; ksave(); drawQuiz(); } }
  else { const i=LET.indexOf(e.key.toUpperCase()); if(i>=0&&i<q.o.length&&!done){ e.preventDefault(); answer(q.o[i]); } }
});

/* ---------- routing：#terms 進入名詞辨析 ---------- */
function route(){
  const on=location.hash==='#terms';
  document.body.classList.toggle('mode-term',on);
  if(on){
    if(typeof closeSheets==='function') closeSheets();
    view = K.quiz && (K.view==='quiz'||K.view==='result') ? K.view : 'list';
    drawMB(); drawSide(); draw(); window.scrollTo(0,0);
  } else closeSheet();
}
addEventListener('hashchange',route);
route();
})();
