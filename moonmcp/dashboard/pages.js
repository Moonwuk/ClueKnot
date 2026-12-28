"use strict";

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
