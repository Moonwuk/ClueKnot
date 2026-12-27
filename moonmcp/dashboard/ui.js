"use strict";
const $ = selector => document.querySelector(selector);
const paths = {
  health:"M4 4h16v6H4zM4 14h16v6H4zM8 7h1m-1 10h1",
  activity:"M2 12h5l4-9 4 18 3-9h4",
  notebook:"M5 3h15v18H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2m-2 16q0-2 2-2h15M8 8h7M8 12h4",
  board:"M5 8v8m4 3h7M8 5h8m3 3v8M2 2h6v6H2zM16 2h6v6h-6zM2 16h6v6H2zM16 16h6v6h-6z",
  inspect:"M3 5h12M3 10h6M3 15h4M19 15a5 5 0 1 1-10 0 5 5 0 0 1 10 0Zm-1.5 3.5L22 23",
  snapshots:"M4 5h4l2-2h4l2 2h4a2 2 0 0 1 2 2v12H2V7a2 2 0 0 1 2-2zM16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
  moon:"M20 14A9 9 0 0 1 10 3a9 9 0 1 0 10 11Z",
  sun:"M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2",
  expand:"M9 4H4v5m11-5h5v5M4 15v5h5m6 0h5v-5",
  shrink:"M4 9h5V4m6 0v5h5M4 15h5v5m6 0v-5h5",
  layers:"M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
  home: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  graph: "M12 8a3 3 0 1 1 0-6 3 3 0 1 1 0 6M5 21a3 3 0 1 1 0-6 3 3 0 1 1 0 6M19 21a3 3 0 1 1 0-6 3 3 0 1 1 0 6M10 8l-4 7m8-7 4 7M8 18h8",
  time: "M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v5l3 2",
  diff: "M6 3v15m-4-4 4 4 4-4M18 21V6m4 4-4-4-4 4",
  quality: "M12 3 3 6v5c0 5 5 9 9 11 4-2 9-6 9-11V6zM8 12l3 3 5-6",
  tokens: "M4 20v-6h3v6zM11 20V4h3v16zM18 20V9h3v11z",
  archives: "M3 4h18v5H3zM5 9v11h14V9M10 13h4",
  access: "M8 12a4 4 0 1 0 0-8 4 4 0 1 0 0 8M1 21a7 6 0 0 1 14 0m1-17a4 4 0 0 1 0 8m2 3a6 6 0 0 1 5 6",
  exit: "M10 3H4v18h6M9 12h12l-4-4m4 4-4 4",
  refresh: "M20 9a9 9 0 0 0-16-2M20 4v5h-5M4 15a9 9 0 0 0 16 2M4 20v-5h5",
  open: "M8 4h12v12M20 4 4 20",
  right: "m9 6 6 6-6 6", plus: "M12 4v16M4 12h16", minus: "M4 12h16",
  edit:"M4 20l5-1L21 7l-4-4L5 15zM14 6l4 4",
  center: "M12 17a5 5 0 1 0 0-10 5 5 0 1 0 0 10M12 2v3m0 14v3M2 12h3m14 0h3",
  stack: "M2 8l10-5 10 5-10 5zM2 12l10 5 10-5M2 16l10 5 10-5",
  M: "M6 3h8l5 5v13H5V3h1m8 0v6h5M9 13h6m-6 4h4",
  R: "M3 5h7l3 3h8v12H3zM3 10h18",
  B: "M6 3h12v18l-6-4-6 4z",
  E: "m12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10",
  database: "M3 6a9 3.5 0 1 0 18 0 9 3.5 0 1 0-18 0M3 6v12a9 3.5 0 1 0 18 0V6M3 12a9 3.5 0 1 0 18 0",
  link: "M9 14l6-6M7 10l-3 3a5 5 0 0 0 7 7l3-3m3-3 3-3a5 5 0 0 0-7-7l-3 3",
  search: "M10 17a7 7 0 1 1 0-14 7 7 0 1 1 0 14m5-2 6 6",
  close: "M5 5l14 14M5 19 19 5", check: "m4 13 5 5L20 6",
  pulse: "M2 12h5l4-9 3 18 3-9h5",
};
const icon = (id, w = 18) => '<svg class="icon" width="'+w+'" height="'+w+'" viewBox="0 0 24 24" aria-hidden="true"><path d="'+paths[id]+'"/></svg>';
const tabs = {home:"Обзор", graph:"Граф знаний", time:"Хронология", diff:"Сравнение", snapshots:"Снимки", inspect:"Проверка графа",
  board:"Холст", notebook:"Память", activity:"Операции", health:"Хранилище", quality:"Полнота данных", tokens:"Токены", archives:"Архивы", access:"Доступ"};
const roles = {owner:"Владелец", reader:"Читатель", summary:"Сводка", billing:"Расходы"};
const kinds = {M:"Заметка", E:"Объект", B:"Закладка", R:"Запись"};
const sources = {manual:"Вручную", inferred:"Вывод", extracted:"Извлечение", activity:"События закладок", history:"Исторические рецензии", notes:"Заметки", entities:"Объекты", records:"Записи", marks:"Закладки",
  revisions:"Версии", decisions:"Решения", reviews:"Рецензии", external:"Ответы площадки",
  copies:"Копии в памяти", tags:"Привязки закладок", connections:"Связи закладок", relations:"Связи графа"};
const words = {history:"Историческая рецензия",review:"Пересмотр",marked:"Добавлена метка",unmarked:"Снята метка",
  relation_retired:"Удалена связь",refuted:"Опровергнуто",created:"Создание", revision:"Версия", decisions:"Решение", reviews:"Рецензия", external:"Ответ площадки",
  complete:"Полностью", partial:"Частично", unavailable:"Недоступно", empty:"Пусто", untrusted:"Без доверия", curated:"Доверенная",
  false_positive:"Отклонено", true_positive:"Подтверждено", duplicate:"Дубликат", wont_fix:"Без изменений", unknown:"Не задано",
  confirmed:"Подтверждено", rejected:"Отклонено", insufficient:"Недостаточно данных", submitted:"Отправлено", accepted:"Принято",
  new:"Новая", open:"Открыто", closed:"Закрыто", resolved:"Решено", dismissed:"Отклонено", archived:"В архиве",
  linked:"Связано", pending:"Ожидает", active:"Активно", stale:"Устарело", reviewed:"Рассмотрено"};
const fieldNames = {title:"Заголовок", body:"Текст", tags:"Метки", kind:"Тип", source:"Источник",
  name:"Название", attrs:"Свойства", provenance:"Происхождение"};
const num = n => new Intl.NumberFormat("ru-RU").format(n);
const date = v => v ? v.slice(8,10)+"."+v.slice(5,7)+"."+v.slice(0,4)+" "+v.slice(11,19) : "Без даты";
const code = id => id[0]+"-"+id.slice(1).padStart(3,"0");
const label = id => caption(id)+" · "+code(id);
const esc = v => String(v).replace(/[&<>"']/g, a => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[a]));
const tag = state => '<span class="tag '+state+'">'+words[state]+'</span>';
const empty = text => '<div class="empty">'+text+'</div>';
const opt = (v,text,cur) => '<option value="'+esc(v)+'"'+(String(v)===String(cur)?' selected':'')+'>'+esc(text)+'</option>';
const btn = (act,text,ic="",css="soft") => '<button data-do="'+act+'" class="'+css+'">'+(ic?icon(ic,16):"")+text+'</button>';
const mini = (act,title,ic) => '<button title="'+title+'" aria-label="'+title+'" data-do="'+act+'" class="mini">'+icon(ic,17)+'</button>';
const jump = (id,act="node") => '<button title="'+esc(label(id))+'" aria-label="'+esc(label(id))+'" class="jump '+id[0]+'" data-do="'+act+'" data-id="'+id+'">'+icon(id[0],15)+code(id)+'</button>';

let key="", state=null, journal={}, selected="", view="home", options=[], rows=40, type="", scale=1;
let nodes=new Map(), links=new Map(), generation=0, busy=false, period=14, timelineNode="";
function notice(text="") {
  $("#notice").textContent=text;
  $("#notice").hidden=!text;
}
function logout(message="") {
  generation++; studio.exit(); snapshots.reset(); workspace.reset(); graphReview.bind(null);
  key=""; state=null; journal={}; nodes.clear(); links.clear(); resetGraph(); graphSize.disconnect(); selected=type=timelineNode=""; view="home";
  $("#modal").close(); $("#modal").replaceChildren();
  $("#rail").replaceChildren(); $("#top").replaceChildren(); $("#work").replaceChildren();
  $("#gate").hidden=false; $("#shell").hidden=true; notice();
  $("#key").value=""; $("#error").textContent=message; $("#key").focus();
}
async function request(action, data={}) {
  const session=generation;
  const r=await fetch("/api/"+action,{method:"POST", headers:{"Content-Type":"application/json","Authorization":"Bearer "+key},
    cache:"no-store",credentials:"omit", body:JSON.stringify(data)});
  if(session!==generation) throw Error();
  if(r.status===401) {
    logout("Код недействителен, отозван или истёк.");
    throw Error();
  }
  if(!r.ok) throw Error();
  const result=await r.json();
  if(session!==generation) throw Error();
  return result;
}
async function load() {
  const fresh=await request("view");
  health.reset();
  snapshots.bind(fresh.journal?.location,fresh.role);
  workspace.bind(fresh.journal?.location,fresh.role);
  state=fresh; journal=state.journal||{};
  nodes=new Map((journal.nodes||[]).map(n=>[n.id,n]));
  links=new Map([...nodes.keys()].map(id=>[id,[]]));
  resetGraph();
  graphReview.bind(journal.graph_review);
  for(const [index,[from,to,source]] of (journal.edges||[]).entries()){
    const verb=journal.edge_labels?.[index]||source;
    links.get(from).push({from,to,verb,source,other:to});
    if(from!==to) links.get(to).push({from,to,verb,source,other:from});
  }
  if(!nodes.has(selected)) selected=[...nodes.keys()].sort((a,b)=>links.get(b).length-links.get(a).length)[0]||"";
  visit(selected);
  if(!nodes.has(timelineNode)) timelineNode="";
  options=state.role==="owner"?Object.keys(tabs):state.role==="billing"?["tokens"]:
    state.role==="summary"?["home","quality"]:["home","graph","time","diff","snapshots","inspect","board","quality"];
  if(!options.includes(view)) view=options[0];
  $("#gate").hidden=true; $("#shell").hidden=false;
  notice(); render();
}
$("#login").onsubmit=async e=>{
  e.preventDefault();
  if(busy) return;
  busy=true; key=$("#key").value.trim(); $("#key").value=""; $("#error").textContent="";
  try { await load(); }
  catch { if(key) logout("Панель недоступна. Проверьте процесс сервера."); }
  finally { busy=false; }
};
setInterval(async()=>{
  if(state && !busy) {
    const session=generation;
    try { await request("alive"); }
    catch { if(state && generation===session) logout("Связь с панелью потеряна."); }
  }
}, 15000);
window.addEventListener("pagehide",()=>logout());
function go(target) {
  if(!options.includes(target)) return;
  if(!["graph","home"].includes(target)) studio.exit();
  view=target; rows=40;
  notice(); render(); window.scrollTo(0,0);
}
function render() {
  const section=options.map(k=>(k==="tokens" && options.length>1?'<small>Управление</small>':'')+
    '<button data-do="'+k+'" '+(view===k?'aria-current="page"':'')+'>'+icon(k,19)+tabs[k]+'</button>').join("");
  $("#rail").innerHTML='<div class="brand"><svg><use href="#knot"/></svg>ClueKnot</div>'+
    '<nav aria-label="Разделы"><small>Журнал</small>'+section+'</nav><div class="account">'+
    '<div class="user"><span class="avatar">'+icon("access")+'</span><div>'+roles[state.role]+'<small>Локальный доступ</small></div></div>'+
    btn("logout","Выйти","exit","clear")+'</div>';
  $("#top").innerHTML='<div class="crumb">'+icon("database",17)+(state.demo?"Деможурнал":journal.location?"Журнал "+journal.location.slice(0,6).toUpperCase():"Локальный журнал")+
    ' '+icon("right",13)+'<b>'+tabs[view]+'</b></div><div class="tools">'+(state.demo?'<span class="demo">Демо</span>':'')+
    '<span class="local"><i></i>Локально</span>'+studio.themeButton()+mini("refresh","Обновить данные","refresh")+'</div>';
  const fn={home:overview,graph:graphPage,time:historyPage,diff:compare,snapshots:snapshots.panel,inspect:()=>graphReview.panel()+workspace.integrity(),board:board.panel,notebook:notebook.panel,activity:activity.panel,health:health.panel,quality:quality,tokens:tokens,archives:archives,access:access};
  $("#work").innerHTML='<div class="heading"><h1>'+(view==="home"?"Обзор журнала":tabs[view])+'</h1>'+
    (nodes.size && ["home","graph","time"].includes(view)?'<button data-do="search" class="search">'+icon("search",16)+'Найти запись<kbd>/</kbd></button>':'')+
    '</div>'+fn[view]();
  graphSize.disconnect();
  osiLayout.mount();
  if($("#network")) draw();
  studio.mount();board.mount();activity.mount();health.mount();
}
function stats() {
  const data=journal.totals||{};
  return '<div class="stats">'+[["nodes","Записи графа","stack","M"],["edges","Связи","link","E"],
    ["events","События","time","B"],["versions","Версии","diff","R"]].map(([k,text,ic,t])=>
    '<div class="metric '+t+'"><span class="badge">'+icon(ic,21)+'</span><div><span>'+text+'</span><strong>'+
    (data[k]===undefined||journal.coverage==="unavailable"?"—":num(data[k]))+'</strong></div></div>').join("")+'</div>';
}
function overview(){
  if(!nodes.size) return stats()+quality();
  return stats()+graphArea()+timeline(6);
}
function graphPage(){
  if(!nodes.size) return unavailable();
  return graphArea(true)+'<div class="panel">'+
    '<div class="phead"><h2>Записи графа · '+nodes.size+'</h2>'+btn("inspect","Проверка графа","inspect","clear")+'</div><div class="chips all">'+
    [...nodes.keys()].slice(0,rows).map(id=>entryButton(id)).join("")+'</div>'+
    (rows<nodes.size?btn("more","Показать ещё"):"")+'</div>';
}
function unavailable() {
  return empty(journal.coverage==="empty"?"В журнале пока нет записей.":"Журнал недоступен. Проверьте путь, права и состояние файлов SQLite.");
}
function detail() {
  const n=nodes.get(selected);
  if(!n) return "";
  const related=links.get(n.id), versions=n.versions;
  const changed=journal.events.filter(e=>e.node===n.id);
  return '<section class="panel details"><div class="phead"><h2>Карточка записи</h2>'+
    '<button data-do="quality" class="coverage '+journal.coverage+'">'+icon("quality",15)+words[journal.coverage]+'</button></div>'+
    '<div class="info"><div class="item '+n.id[0]+'"><span class="badge">'+icon(n.id[0],22)+'</span><div><h3>'+esc(label(n.id))+'</h3>'+
    '<span class="sub">'+date(n.at)+(n.at?' UTC':'')+'</span></div>'+mini("rename","Подпись во вкладке","edit")+'</div><div class="kv"><span>Статус</span>'+tag(n.state)+'</div>'+
    '<div class="kv"><span>Источник</span><b>'+sources[n.origin]+'</b></div>'+
    '<div class="kv"><span>Версия в журнале</span><b>'+(n.current?"v"+n.current:"—")+'</b></div>'+
    '<div class="kv"><span>События</span><b>'+changed.length+'</b></div>'+
    graphReview.badge(n.id)+'<div class="related"><h4>Прямые связи · '+related.length+'</h4><div class="neighbors">'+
    relatedList(related)+'</div></div></div>'+
    '<div class="actions">'+btn("record-time","История","time")+btn("record-osi","Карта OSI","layers")+btn("record-snapshots","Снимки","snapshots")+(versions.length>1 || changed.filter(e=>e.kind==="decisions").length>1 ?btn("record-diff","Сравнить","diff"):"")+'</div></section>';
}

function timeline(limit){
  const events=(journal.events||[]).filter(e=>view!=="time"||((!type||type===e.kind)&&(!timelineNode||timelineNode===e.node)));
  const controls=view==="time"?'<div class="filters"><select aria-label="Тип события" id="type">'+opt("","Все события",type)+
    ["created","revision","decisions","reviews","external","history","marked","unmarked","linked","relation_retired","review"].map(k=>opt(k,words[k],type)).join("")+'</select>'+
    '<select aria-label="Запись" id="timeNode">'+opt("","Все записи",timelineNode)+
    [...nodes.keys()].map(id=>opt(id,label(id),timelineNode)).join("")+'</select></div>':btn("time","Вся история","open","clear");
  return '<section class="panel timeline"><div class="phead"><h2>'+(view==="time"?"События · "+events.length:"Последние события")+'</h2>'+controls+'</div>'+
    (events.length?'<div class="scroll"><table><thead><tr><th>Время · UTC</th><th>Запись</th><th>Событие</th><th>Состояние</th><th></th></tr></thead><tbody>'+
    events.slice(0,limit).map(e=>'<tr><td class="muted">'+date(e.at)+'</td><td>'+jump(e.node,"choose")+
    '</td><td>'+words[e.kind]+(e.n?' · v'+e.n:'')+'</td><td>'+(e.before?words[e.before]+' → ':'')+
    (e.state?tag(e.state):'—')+'</td><td><button class="mini" aria-label="Открыть '+code(e.node)+'" data-do="choose" data-id="'+e.node+'">'+icon("right",15)+'</button></td></tr>').join("")+
    '</tbody></table></div>':empty("Нет событий для выбранных условий."))+
    (events.length>limit && view==="time"?btn("more","Показать ещё"):"")+'</section>';
}
function historyPage(){
  if(!nodes.size) return unavailable();
  const events=journal.events.filter(e=>e.node===timelineNode).reverse()
    .sort((a,b)=>Number(!a.at)-Number(!b.at)||(a.at===b.at?Number(b.kind==="created")-Number(a.kind==="created"):0));
  return (timelineNode?'<section class="panel origin"><div class="phead"><h2>История · '+esc(label(timelineNode))+'</h2>'+jump(timelineNode,"choose")+
    '<div class="record-links">'+btn("record-osi","Карта OSI","layers")+btn("record-snapshots","Снимки","snapshots")+'</div>'+
    '</div><div class="flow">'+events.map(e=>'<div class="step '+e.node[0]+'"><b>'+words[e.kind]+(e.n?' v'+e.n:"")+'</b><small>'+date(e.at)+'</small>'+
      (e.kind==="created"?'<small>'+sources[nodes.get(e.node).origin]+'</small>':"")+(e.state?tag(e.state):"")+'</div>').join("")+'</div></section>':"")+timeline(rows);
}
function versions(id){
  const n=nodes.get(id);
  if(n.versions.length || id[0]!=="R") return n.versions;
  return journal.events.filter(e=>e.node===id && e.kind==="decisions").reverse().map((e,i)=>({...e,n:i+1}));
}
function compare(){
  if(!nodes.size) return unavailable();
  const candidates=[...nodes.keys()].filter(k=>versions(k).length>=2);
  if(!candidates.length) return empty("Для сравнения нужны две версии записи или два решения по одной записи.");
  const current=candidates.includes(selected)?selected:candidates[0];
  const list=versions(current);
  const title=current[0]==="R"?"Решение":"Версия";
  const selector=(id,cur)=>'<select aria-label="'+id+'" id="'+id+'">'+list.map(x=>opt(x.n,title+" "+x.n+" · "+date(x.at),cur)).join("")+'</select>';
  const content='<section class="panel pad"><h2>Изменения одной записи</h2><p>Показаны факты изменения полей. Содержимое записей остаётся в журнале.</p>'+
    '<div class="filters">'+entryButton(current)+'<select id="item" aria-label="Запись">'+candidates.map(k=>opt(k,label(k),current)).join("")+'</select>'+
    selector("from",list.at(-2).n)+icon("right")+selector("to",list.at(-1).n)+'</div><div id="changes"></div></section>';
  queueMicrotask(changes);
  return content;
}
function changes(){
  if(!$("#changes")) return;
  const list=versions($("#item").value), a=list.find(v=>v.n===Number($("#from").value)),b=list.find(v=>v.n===Number($("#to").value));
  const row=(field,x,y)=>'<tr><td>'+field+'</td><td>'+x+'</td><td>'+y+'</td><td>'+(x===y?"Без изменений":"Изменено")+'</td></tr>';
  const diff=[row("Статус",words[a.state],words[b.state]),row("Время UTC",date(a.at),date(b.at))];
  if(a.accepted!==undefined) diff.push(row("Версия принята",a.accepted?"Да":"Нет",b.accepted?"Да":"Нет"));
  let summary="";
  if(a.fields && b.fields){
    for(const k of Object.keys(fieldNames)){
      const left=a.fields[k],right=b.fields[k];
      if(left===undefined&&right===undefined) continue;
      diff.push(row(fieldNames[k],left===undefined?"Отсутствует":"Есть",right===undefined?"Отсутствует":left===undefined||left===right?"Есть":"Другое значение"));
    }
  } else if(a.accepted!==undefined) summary="Данные полей неполные. Доступно сравнение метаданных.";
  $("#changes").innerHTML=a.n===b.n?empty("Выберите разные версии."):'<div class="scroll"><table><thead><tr><th>Поле</th><th>№ '+a.n+'</th><th>№ '+b.n+'</th><th>Сравнение</th></tr></thead><tbody>'+diff.join("")+'</tbody></table></div><p>'+summary+'</p>';
}
function quality(){
  const parts=Object.entries(journal.sections||{});
  if(!parts.length) return unavailable();
  const totals=parts.filter(([,v])=>v.coverage==="complete").length;
  return '<section class="panel pad"><div class="phead"><h2>Полностью прочитано · '+totals+' из '+parts.length+'</h2>'+tag(journal.coverage)+'</div>'+
    '<div class="segments">'+parts.map(([k,v])=>'<i class="'+v.coverage+'" title="'+sources[k]+'"></i>').join("")+'</div>'+
    '<p>Здесь измеряется полнота чтения журнала. Из каждого раздела берётся до 600 последних строк. Пустой раздел не считается ошибкой.</p>'+
    '<div class="scroll"><table><thead><tr><th>Раздел</th><th>Прочитано</th><th>Состояние</th><th>Ограничения</th></tr></thead><tbody>'+
    parts.map(([k,v])=>'<tr><td>'+sources[k]+'</td><td>'+(v.error?"—":num(v.count))+'</td><td>'+tag(v.coverage)+'</td><td>'+
      ([v.error?"Ошибка чтения":"",v.limited?"Лимит выборки":"",v.missing?"Пробелы в данных или связях · "+v.missing:""].filter(Boolean).join(" · ")||"—")+'</td></tr>').join("")+
    '</tbody></table></div></section>';
}
function tokens(){
  const data=state.tokens;
  if(data.coverage==="empty") return empty("Сводка существует, но пока пуста.");
  if(!data.rows.length) return empty(data.reason==="invalid"?"Сводка недоступна. Проверьте формат JSON и права файла.":
    "Нет данных о токенах. Подключите локальную сводку клиента в dashboard.usage_file.");
  const list=data.rows.slice(-period), sums=list.reduce((s,d)=>[s[0]+d.input,s[1]+d.output],[0,0]);
  const max=Math.max(1,...list.map(d=>d.input+d.output));
  const bar=460/list.length;
  return '<section class="panel pad"><div class="phead"><h2>Токены по дням</h2><select id="period" aria-label="Период">'+
    [7,14,30,90].map(t=>opt(t,t+" дат",period)).join("")+'</select></div>'+
    '<p>Последние '+list.length+' дат из локальной сводки клиента. Пропущенные дни в сумму не входят.</p>'+
    '<div class="cost"><strong>'+num(sums[0]+sums[1])+'</strong><span class="M"><i></i>Вход · '+num(sums[0])+'</span><span class="E"><i></i>Выход · '+num(sums[1])+'</span></div>'+
    '<svg class="bars" viewBox="0 0 460 114" aria-label="Входные и выходные токены за выбранные даты">'+list.map((d,i)=>{
      const x=bar*i+bar*.17,w=bar*.66,a=90*d.input/max,b=90*d.output/max;
      return '<g><title>'+d.day+' · '+num(d.input+d.output)+'</title><rect x="'+x+'" y="'+(96-a)+'" width="'+w+'" height="'+a+'" fill="#0b8876"/>'+
        '<rect x="'+x+'" y="'+(96-a-b)+'" width="'+w+'" height="'+b+'" fill="#8275d5"/>'+
        (i%Math.ceil(list.length/10)===0?'<text x="'+(x+w/2)+'" y="109">'+d.day.slice(5)+'</text>':"")+'</g>';
    }).join("")+'</svg><div class="scroll"><table><thead><tr><th>Дата · UTC</th><th>Вход</th><th>Выход</th><th>Всего</th></tr></thead><tbody>'+
    list.reverse().map(d=>'<tr><td>'+d.day+'</td><td>'+num(d.input)+'</td><td>'+num(d.output)+'</td><td>'+num(d.input+d.output)+'</td></tr>').join("")+'</tbody></table></div></section>';
}
function archives(){
  const a=state.archives;
  if(a.status!=="ready") return empty(a.status==="disabled"?"Архивы выключены. Укажите отдельный каталог в dashboard.archive_dir.":"Проверьте права 0700 и путь к отдельному каталогу архивов.");
  return '<section class="panel pad"><div class="phead"><h2>Резервные копии · '+a.total+'</h2>'+btn("backup","Создать копию","plus","primary")+'</div>'+
    '<p>Одна копия охватывает весь журнал, включая исходные данные. Для восстановления нужен отдельно сохранённый SHA-256. Рабочие файлы останутся на месте.</p>'+
    (state.demo?'<p class="warn">Демоданные и их копии удаляются при остановке панели.</p>':"")+
    (a.total>100?"Показаны последние 100 копий.":"")+
    (a.copies.length?a.copies.map(c=>'<div class="archive"><div>'+icon("archives")+c+'</div><div><button class="soft" data-do="verify" data-id="'+c+'">Проверить</button><button class="soft" data-do="restore" data-id="'+c+'">Восстановить</button></div></div>').join(""):empty("В этом каталоге пока нет копий журнала."))+'</section>';
}
function access(){
  return '<section class="panel pad"><div class="phead"><h2>Пользователи · '+state.users.length+'</h2>'+btn("grant","Выдать доступ","plus","primary")+'</div>'+
    '<p>Читатель видит обезличенные записи и их связи. Сводка даёт только счётчики и полноту. Расходы открывают только статистику токенов. Права действуют до истечения срока или остановки сервера.</p>'+
    '<div class="scroll"><table><thead><tr><th>Пользователь</th><th>Права</th><th>Осталось</th><th></th></tr></thead><tbody>'+
    state.users.map(u=>'<tr><td>'+esc(u.name)+'</td><td>'+roles[u.role]+'</td><td>'+(u.revoked?"Отозван":u.seconds?Math.ceil(u.seconds/60)+" мин":"Истёк")+'</td><td>'+
    (u.role!=="owner"&&!u.revoked&&u.seconds?'<button class="soft" data-do="revoke" data-id="'+esc(u.name)+'">Отозвать</button>':"")+'</td></tr>').join("")+'</tbody></table></div></section>';
}

const dialog=$("#modal");
dialog.onclose=()=>{ if(!dialog.open) dialog.replaceChildren(); };
function box(title,body){
  dialog.innerHTML='<div class="phead"><h2 id="modal-heading">'+title+'</h2>'+mini("close","Закрыть","close")+'</div>'+body;
  if(!dialog.open) dialog.showModal();
  dialog.querySelector("input")?.focus();
}
function search(){
  box("Найти запись",'<input type="search" id="query" aria-label="Поиск по подписи, типу или номеру" placeholder="Подпись, тип или номер" autocomplete="off"><div class="chips" id="matches"></div>');
  const query=$("#query");
  query.oninput=()=>{
    const normalize=s=>s.toLowerCase().replace(/[- ]/g,"");
    const q=normalize(query.value);
    const results=[...nodes.keys()].filter(k=>normalize([label(k),kinds[k[0]],words[nodes.get(k).state],categoryNames[nodes.get(k).category]].join(" ")).includes(q)||normalize(k)===q);
    const exact=results.findIndex(k=>normalize(k)===q||normalize(code(k))===q);
    if(exact>0) results.unshift(...results.splice(exact,1));
    $("#matches").innerHTML=results.slice(0,100).map(k=>entryButton(k)).join("")||
      empty("По этому запросу нет записей в выборке.");
    if(results.length>100) $("#matches").insertAdjacentHTML("beforeend","<small>Показаны первые 100 совпадений</small>");
  };
  query.oninput();
}
function confirmAction(action,id) {
  const grant=action==="grant", revoke=action==="revoke", backup=action==="backup";
  const title={grant:"Выдать доступ",revoke:"Отозвать доступ",backup:"Создать копию",verify:"Проверить копию",restore:"Восстановить в новую папку"}[action];
  const fields=grant?'<label>Псевдоним<input name="name" required pattern="[A-Za-z0-9_\\-]{1,24}" maxlength="24" placeholder="Латиница, цифры, дефис или _"></label>'+
    '<label>Права<select name="role">'+["summary","reader","billing"].map(r=>opt(r,roles[r],"summary")).join("")+'</select></label>'+
    '<label>Срок в минутах<input name="minutes" type="number" min="1" max="480" required value="30"></label>':
    revoke?'<p>Код пользователя «'+esc(id)+'» перестанет действовать. Уже полученные данные останутся у пользователя.</p>':
    backup?'<p>Копия будет содержать исходные данные всего журнала. Перед копированием закройте все процессы, которые пишут в него.</p>'+
      '<label class="tick"><input type="checkbox" required>Запись в журнал остановлена</label>':
      '<p>'+esc(id)+'</p><label>Сохранённый SHA-256<input required name="pin" maxlength="64" pattern="[0-9a-f]{64}"></label>';
  box(title,'<form id="action" autocomplete="off">'+fields+'<p class="err" role="alert"></p><button class="primary">'+title+'</button></form>');
  const form=$("#action");
  form.onsubmit=async e=>{
    e.preventDefault();
    if(busy) return;
    const data=Object.fromEntries(new FormData(form));
    const args=grant?{...data,minutes:Number(data.minutes)}:revoke?{name:id}:backup?{closed:true}:{copy:id,pin:data.pin};
    busy=true;
    form.querySelector("button").disabled=true;
    const session=generation;
    try{
      const result=await request(action,args);
      const note=grant?"Передайте код пользователю по защищённому каналу. После закрытия окна посмотреть его снова нельзя.":
        revoke?"Доступ отозван.":backup?"Сохраните SHA-256 отдельно от копии. Он нужен для восстановления.":
        action==="restore"?"Журнал восстановлен в новой папке каталога архивов. Рабочий журнал не менялся. "+(result.readback.ok?"Обе базы SQLite прошли quick_check. Таблицы читаются.":"Повторное чтение не подтверждено. Проверьте копию перед использованием."):"Содержимое соответствует сохранённому SHA-256.";
      const value=grant?result.key:backup?result.sha256:"";
      box("Готово",'<p>'+note+'</p>'+(result.name?'<code>'+esc(result.name)+'</code>':"")+
        (value?'<label>'+(grant?"Код доступа":"SHA-256")+'<input id="result" autocomplete="off" readonly value="'+esc(value)+'"></label>':"")+
        btn("close","Закрыть","check","primary"));
      $("#result")?.select();
      try{await load();}catch{if(generation===session) notice("Не удалось обновить страницу.");}
    } catch{
      if(session===generation) form.querySelector(".err").textContent=grant?"Проверьте псевдоним и срок. Имена в одном сеансе должны быть уникальны.":
        revoke?"Проверьте состояние пользователя.":"Проверьте права, состояние журнала и контрольную сумму. Обновите список копий перед повтором.";
    } finally {busy=false; form.querySelector("button").disabled=false;}
  };
}
dialog.addEventListener("cancel",e=>{if(busy) e.preventDefault();});
document.addEventListener("click", async e=>{
  const el=e.target.closest("[data-do]");
  if(!el||!state||busy) return;
  const a=el.dataset.do,id=el.dataset.id;
  if(options.includes(a)) return go(a);
  if(a==="theme") return studio.theme();
  if(a==="expand") return studio.expand();
  if(a==="svg"||a==="png") return studio.exportMap(a);
  if(a.startsWith("board-")) return board.action(a,id);
  if(a.startsWith("notebook-")) return notebook.action(a,id);
  if(a.startsWith("activity-")) return activity.action(a,id);
  if(a.startsWith("health-")) return health.action(a,id);
  if(a.startsWith("desk-")) return workspace.action(a,id);
  if(a.startsWith("review-")) return graphReview.action(a,id);
  if(a.startsWith("snap-")) return snapshots.action(a,id);
  if(a==="record-osi"||a==="record-snapshots"||a==="record-time"){
    const current=id || (view==="time"?timelineNode:selected);
    if(!nodes.has(current)) return;
    if(a==="record-snapshots") return snapshots.focus(current);
    visit(current);
    if(a==="record-time"){
      if(timelineNode!==current) type="";
      timelineNode=current; return go("time");
    }
    graphMode="osi";return go("graph");
  }
  if(a==="logout") return logout();
  if(a==="close") return dialog.close();
  if(a==="search") return search();
  if(a==="rename") return editLabel();
  if(a==="back"||a==="forward") return travel(cursor+(a==="back"?-1:1));
  if(a==="prev-set"||a==="next-set"){
    offset+=(a==="prev-set"?-1:1)*pageSize;
    render(); return;
  }
  if(a==="direct"||a==="context"||a==="osi"){
    graphMode=a; render();
    $('[data-do="'+a+'"]')?.focus({preventScroll:true}); return;
  }
  if(a.startsWith("osi-")) return osi.pick(a,id);
  if(a==="refresh"){
    busy=true;
    try{ await load(); notice("Данные обновлены."); }
    catch{if(state) logout("Связь с панелью потеряна.");}
    finally{busy=false;}
  } else if(a==="more"){ rows+=40;render(); }
  else if(a==="plus"||a==="minus"||a==="center") zoom(a==="plus" ? .25 : a==="minus" ? -.25 : 0);
  else if((a==="node"||a==="choose")&&nodes.has(id)){
    dialog.close(); visit(id);
    if(graphMode==="osi") graphMode="direct";
    if(a==="choose"){ studio.exit(); go("graph"); } else render();
    if(e.detail===0) $(".vertex.root")?.focus({preventScroll:true});
  } else if(a==="record-diff") go("diff");
  else if(["grant","revoke","verify","backup","restore"].includes(a)) confirmAction(a,id);
});
document.addEventListener("change",e=>{
  const {id,value}=e.target;
  if(id.startsWith("board-")) return board.change(e.target);
  if(id.startsWith("notebook-")) return notebook.change(e.target);
  if(id.startsWith("activity-")) return activity.change(e.target);
  if(id.startsWith("health-")) return health.change(e.target);
  if(id.startsWith("desk-")) return workspace.change(e.target);
  if(id.startsWith("snap-")) return snapshots.change(e.target);
  if(id==="osi-type"||id==="osi-filter") return osi.pick(id,value);
  if(id==="from"||id==="to") return changes();
  if(id==="osi-group") return osi.pick("osi-group",value);
  if(id==="osi-select") return osi.pick("osi-edge",value);
  if(id==="trail") return travel(Number(value));
  if(id==="item"){ graphMode="direct";visit(value); }
  else if(id==="period") period=Number(value);
  else if(id==="type") type=value;
  else if(id==="timeNode"){ graphMode="direct";timelineNode=value; visit(value); }
  else return;
  rows=40; render();
});
document.addEventListener("keydown",e=>{
  if(!state||dialog.open||busy) return;
  if(e.key==="Escape") studio.exit();
  if(e.target.matches("input,select")) return;
  if(e.altKey && $("#network") && ["ArrowLeft","ArrowRight"].includes(e.key)){
    e.preventDefault(); travel(cursor+(e.key==="ArrowLeft"?-1:1));
  }else if(e.key==="/" && nodes.size){
    e.preventDefault(); search();
  }else if(e.target.matches(".vertex")&&[" ","Enter"].includes(e.key)){
    e.preventDefault(); e.target.dispatchEvent(new MouseEvent("click",{bubbles:true}));
    $(".vertex.root")?.focus();
  }
});
