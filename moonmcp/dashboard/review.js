"use strict";

// Review the complete loaded projection, independent of OSI and viewport filters.
const graphReview=(()=>{
  const labels={solo:"Без соседей",copies:"Возможные дубликаты",edges:"Повторы связей"};
  const icons={solo:"E",copies:"stack",edges:"link"};
  const pageSize=20;
  let section="",kind="",query="",limit=pageSize;
  let items=[];
  function clear(){
    section=kind=query=""; limit=pageSize;
  }
  function bind(data){
    clear(); items=[];
    if(!data) return;
    for(const [id,reason] of Object.entries(data.isolation)){
      items.push({section:"solo",ids:[id],reason});
    }
    for(const ids of data.matches||[]) items.push({section:"copies",ids});
    for(const {index,count} of data.repeated||[]){
      const [a,b]=journal.edges[index];
      items.push({section:"edges",ids:[a,b],count,verb:journal.edge_labels[index]});
    }
  }
  function badge(id){
    const hits=items.filter(item=>item.ids.includes(id));
    if(!hits.length) return "";
    const text=hits.length===1?labels[hits[0].section]:"Проверка графа · "+hits.length;
    return '<button class="review-badge" data-do="review-focus" data-id="'+id+'">'+icon("inspect",16)+text+icon("right",14)+'</button>';
  }
  function reason(item){
    if(item.section==="edges") return "Одна направленная связь · строк в группе "+num(item.count);
    if(item.section==="copies") return item.ids[0][0]==="M"?
      "Совпадают тип, заголовок и текст текущих версий заметок в одном контексте":
      "Совпадают тип и имя объектов в одном контексте";
    if(item.reason==="self") return "Есть только связь с собой";
    if(item.reason==="unresolved") return "Другой конец связи не удалось определить";
    return journal.coverage==="complete"?"Нет входящих и исходящих связей в выборке":"Нет видимых связей в выборке";
  }
  function card(id){
    const n=nodes.get(id);
    return '<div class="review-node">'+entryButton(id)+'<div>'+tag(n.state)+
      '<small>'+date(n.at)+(n.at?" UTC":"")+'</small><small>Связи · '+num(links.get(id).length)+'</small></div></div>';
  }
  function row(item){
    const edge=item.section==="edges";
    const nodesHTML=edge?card(item.ids[0])+'<span class="review-arrow">'+(predicates[item.verb]||"связь")+' →</span>'+card(item.ids[1]):
      item.ids.map(card).join("");
    return '<article class="review-item '+item.section+'"><div class="review-caption">'+
      '<span>'+icon(icons[item.section],16)+labels[item.section]+'</span><b>'+reason(item)+'</b></div>'+
      '<div class="review-pair">'+nodesHTML+'</div></article>';
  }
  function results(){
    const normalize=s=>s.toLowerCase().replace(/[-\s]/g,"");
    const q=normalize(query);
    const matches=items.filter(item=>(!section||item.section===section)&&item.ids.some(id=>
      (!kind||kind===id[0])&&(!q||normalize(label(id)).includes(q)||q===normalize(id))));
    const filters=Boolean(section||kind||query);
    const limited=journal.coverage!=="complete";
    let blank=filters?"По выбранным условиям совпадений нет.":"В загруженной выборке совпадений нет.";
    if(limited) blank+=" Проверка неполная.";
    return '<div class="review-line"><b role="status">Результаты · '+num(matches.length)+' из '+num(items.length)+'</b>'+
      (filters?btn("review-clear","Сбросить фильтры","","clear"):"")+'</div>'+
      (matches.length?matches.slice(0,limit).map(row).join(""):empty(blank))+
      (matches.length>limit?btn("review-more","Показать ещё"):"");
  }
  function coverage(data){
    const warning=journal.coverage!=="complete"?
      '<p class="review-warning">Журнал прочитан частично. За пределами выборки могут быть другие связи и совпадения. Статус сироты не подтверждён.</p>':"";
    if(!data.compared) return warning+'<p>Читателю видны записи без соседей. Сопоставление скрытых полей доступно только владельцу.</p>';
    const total=id=>[...nodes.keys()].filter(k=>k[0]===id).length;
    const counts=[["Объекты",data.compared.E,total("E")],["Заметки",data.compared.M,total("M")],
      ["Связи графа",data.relations_checked,journal.sections.relations.count]];
    return warning+'<div class="review-scope"><b>Проверено на повторы</b>'+
      counts.map(([name,count,n])=>'<span>'+name+' · '+count+' из '+n+'</span>').join("")+'</div>'+
      (counts.some(([,count,n])=>count<n)?'<p class="review-warning">Часть записей не удалось сопоставить. Для сравнения нужны заполненные поля и доступные текущие версии.</p>':"");
  }
  function rules(){
    return '<details class="review-rules"><summary>Как устроена проверка</summary>'+
      '<p>Сирота в выборке — запись без связей с другими узлами. Учитываются оба направления и все разделы графа, независимо от фильтров OSI. Связь с собой не добавляет соседа.</p>'+
      '<p>У объектов сравниваются тип и имя, у заметок — тип, заголовок и точный текст принятой текущей версии. Имена и заголовки сравниваются без учёта регистра и лишних пробелов. Контекст должен совпадать.</p>'+
      '<p>Для повтора связи графа должны совпасть начало, конец, направление, вид связи и контекст. Номера записей открывают карточки. Решение о совпадении остаётся за владельцем.</p></details>';
  }
  function panel(){
    const data=journal.graph_review;
    if(!data||journal.coverage==="unavailable"||journal.coverage==="empty") return unavailable();
    const tiles=Object.keys(labels).filter(k=>data.compared||k==="solo").map(k=>{
      const rows=items.filter(item=>item.section===k);
      const info=k==="solo"?"Нет связей с другими записями":k==="copies"?"Записей в группах · "+num(rows.reduce((n,r)=>n+r.ids.length,0)):
        "Повторных строк · "+num(rows.reduce((n,r)=>n+r.count-1,0));
      return '<button class="review-tile '+k+'" data-do="review-section" data-id="'+k+'" aria-pressed="'+(section===k)+'">'+
        '<span>'+icon(icons[k],19)+labels[k]+'</span><strong>'+num(rows.length)+'</strong><small>'+info+'</small></button>';
    }).join("");
    return '<section class="panel pad review-intro"><div class="phead"><h2>Сироты и дубликаты</h2>'+
      '<button data-do="quality" class="coverage '+journal.coverage+'">Журнал · '+words[journal.coverage]+icon("right",15)+'</button></div>'+
      '<p>Проверено записей · '+num(nodes.size)+'. Выберите группу и откройте карточки для сверки. Граф остаётся без изменений.</p>'+
      '<div class="review-tiles">'+tiles+'</div>'+coverage(data)+rules()+'</section>'+
      '<section class="panel pad review-list"><div class="filters"><label>'+icon("search",16)+
      '<input id="review-query" type="search" autocomplete="off" maxlength="80" aria-label="Поиск по номеру или подписи" placeholder="Номер или подпись" value="'+esc(query)+'"></label>'+
      '<select aria-label="Тип записи" id="review-kind">'+opt("","Все типы",kind)+Object.entries(kinds).map(([k,v])=>opt(k,v,kind)).join("")+
      '</select></div><div id="review-results">'+results()+'</div></section>';
  }
  function action(act,id){
    if(act==="review-focus"){
      clear(); query=code(id); return go("inspect");
    }
    if(act==="review-section"){
      section=section===id?"":id; limit=pageSize;
      render();
      $('.review-tile[data-id="'+id+'"]').focus({preventScroll:true});
    }else if(act==="review-clear"){
      clear(); render(); $("#review-query").focus({preventScroll:true});
    }else if(act==="review-more"){
      limit+=pageSize; $("#review-results").innerHTML=results();
    }
  }
  document.addEventListener("input",e=>{
    if(e.target.id!=="review-query") return;
    query=e.target.value; limit=pageSize;
    $("#review-results").innerHTML=results();
  });
  document.addEventListener("change",e=>{
    if(e.target.id!=="review-kind") return;
    kind=e.target.value; limit=pageSize;
    $("#review-results").innerHTML=results();
  });
  return {bind,panel,action,badge};
})();
