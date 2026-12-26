"use strict";

// View the architecture recorded by the owner. Never derive protocols from adjacent nodes.
const osi = (()=>{
  const levels = {
    L7:["Прикладной","Взаимодействие приложений и смысл сообщений."],
    L6:["Представления","Формат и кодирование передаваемых данных."],
    L5:["Сеансовый","Организация диалога между компонентами."],
    L4:["Транспортный","Доставка данных между процессами."],
    L3:["Сетевой","Адресация и доставка пакетов между сетями."],
    L2:["Канальный","Передача кадров на отдельном участке пути."],
    L1:["Физический","Физическая среда передачи сигнала."]
  };
  const names = {
    http:"HTTP", http11:"HTTP/1.1", http2:"HTTP/2", http3:"HTTP/3",
    grpc:"gRPC", websocket:"WebSocket", sql:"SQL", json:"JSON", utf8:"UTF-8", xml:"XML",
    protobuf:"Protobuf", integrated:"Не выделен отдельно", session:"Отдельный сеанс",
    tcp:"TCP", udp:"UDP", quic:"QUIC", ip:"IP", ipv4:"IPv4", ipv6:"IPv6",
    ethernet:"Ethernet", wifi:"Wi-Fi", copper:"Медная линия", fiber:"Оптоволокно", radio:"Радиоканал"
  };
  const kinds = {network:"По сети",local:"Локальный вызов",unknown:"Нет данных"};
  const symbols = {
    browser:"M3 4h18v16H3zM3 9h18M6 6.5h1m2 0h1",
    service:"M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1",
  };
  let route=-1, layer="L7", selectionPending=true;
  let category="", level="", visible=null;
  const collapsed=new Set();
  const routes=()=>state.osi?.routes||[];
  function reset(){
    osiLayout.clear(); category=level=""; visible=null; collapsed.clear();
    route=-1; layer="L7"; selectionPending=true;
  }
  const isEndpoint=edge=>edge.src===selected || edge.dst===selected;
  // Follow explicit visits, including repeats. Keep a matching layer and
  // leave manual group or layer changes alone on subsequent redraws.
  function recordSelected(){
    const edge=routes()[route];
    selectionPending=!edge || !(isEndpoint(edge) || edge.notes[layer]?.includes(selected));
  }
  function select(index){
    route=index;
    const edge=routes()[route];
    layer=level || Object.keys(levels).find(key=>edge.notes[key]?.includes(selected)) ||
          Object.keys(levels).find(key=>edge.layers[key]) || "L7";
  }
  function pick(action,id){
    let target;
    if(action==="osi-type"||action==="osi-filter"||action==="osi-clear"){
      if(action==="osi-type") category=id;
      else if(action==="osi-filter") level=id;
      else category=level="";
      selectionPending=true;
      target=action==="osi-clear"?"#osi-type":"#"+action;
    }else if(action==="osi-collapse" && visible){
      const key=visible.ids.join(",");
      if(collapsed.has(key)) collapsed.delete(key);
      else collapsed.add(key);
      target='[data-do="osi-collapse"]';
    }else if(action==="osi-edge" || action==="osi-group"){
      const index=Number(id);
      if(!Number.isInteger(index)||!routes()[index]) return;
      select(index);
      if(action==="osi-edge"&&visible) collapsed.delete(visible.ids.join(","));
      target=action==="osi-group"?"#osi-group":"#osi-select";
    }else{
      if(!Object.hasOwn(levels,id)) return;
      layer=id;
      target='[data-do="osi-level"][data-id="'+id+'"]';
    }
    render();
    $(target)?.focus({preventScroll:true});
    if(action==="osi-level" && matchMedia("(max-width:760px)").matches)
      $("#osi-detail")?.scrollIntoView({block:"nearest"});
  }
  function component(id,active){
    const type=nodes.get(id).category;
    const glyph=type==="database"||type==="sqlite"?paths.database:symbols[type]||paths.E;
    return '<button class="osi-node '+type+(active?' on':'')+'" data-do="choose" data-id="'+id+
      '" title="Открыть в графе · '+esc(label(id))+'"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="'+glyph+'"/></svg>'+
      '<span><b>'+esc(caption(id))+'</b><small>'+code(id)+'</small></span></button>';
  }
  function diagram(group,all,edge){
    const node=id=>component(id,id===edge.src||id===edge.dst);
    const arrow=i=>{
      const e=all[i];
      const text=linkDescription({from:e.src,to:e.dst,verb:e.verb})+" · "+kinds[e.kind];
      return '<button class="osi-edge osi-'+e.kind+'" data-do="osi-edge" data-id="'+i+'" aria-pressed="'+(i===route)+
        '" aria-label="'+esc(text)+'" title="'+esc(text)+'"><span>'+kinds[e.kind]+'</span><small>'+predicates[e.verb]+'</small></button>';
    };
    return osiLayout.diagram(group,all,route,node,arrow);
  }
  function summary(all,groups){
    const {known,layers,possible,noted}=osiLayout.completeness(all);
    const metric=(title,count,total,hint)=>'<div class="osi-count">'+
      '<span>'+title+'</span><b>'+(total?count+' из '+total:'—')+'</b>'+
      (total?'<progress aria-label="'+title+'" max="'+total+'" value="'+count+'"></progress>':'<small>'+hint+'</small>')+'</div>';
    const coverage=journal.coverage;
    const complete=coverage==="complete";
    const status='<button class="osi-quality '+(complete?'':'limited')+'" data-do="quality">'+icon("quality",16)+
      'Журнал · '+words[coverage]+icon("right",14)+'</button>';
    const ids=state.osi.components, linked=new Set(groups.flatMap(g=>g.ids));
    const types=new Map();
    for(const id of ids){
      const type=nodes.get(id).category;
      if(!types.has(type)) types.set(type,[]);
      types.get(type).push(id);
    }
    const categoryList=[...types].map(([type,items])=>
      '<div><b>'+categoryNames[type]+' · '+items.length+'</b>'+
      items.map(id=>'<span>'+entryButton(id)+(linked.has(id)?'':'<small>Без связей на карте</small>')+'</span>').join("")+'</div>').join("");
    const directory=ids.length?'<details class="osi-directory"><summary>Компоненты по типам · '+ids.length+
      ' <small>Без связей на карте · '+(ids.length-linked.size)+'</small></summary>'+categoryList+'</details>':"";
    return '<div class="osi-summary"><div class="osi-total"><b>Вся выборка</b>'+status+'</div>'+
      metric("Указан тип связи",known,all.length,"Нет связей в выборке")+
      metric("Уровни сетевых связей",layers,possible,"Нет связей с типом «По сети»")+
      metric("Связи с заметками",noted,all.length,"Нет связей в выборке")+'</div>'+
      (complete?'':'<p class="osi-warning">Журнал прочитан не полностью. Карта и счётчики учитывают только доступные записи.</p>')+
      directory;
  }
  function toolbar(groups,all,group){
    const plural=new Intl.PluralRules("ru"), units={one:"узел",few:"узла",many:"узлов"};
    const groupOptions=groups.map((g,i)=>{
      const count=g.ids.length;
      return opt(g.indices[0],"Группа "+(i+1)+" · "+count+" "+units[plural.select(count)],group.indices[0]);
    }).join("");
    const options=group.indices.map(i=>{
      const e=all[i];
      return opt(i,label(e.src)+" → "+label(e.dst)+" · "+predicates[e.verb],route);
    }).join("");
    return '<div class="osi-toolbar">'+
      (groups.length>1?'<label for="osi-group">Группы · '+groups.length+'</label><select id="osi-group">'+groupOptions+'</select>':'')+
      '<label for="osi-select">Связи · '+group.indices.length+'</label><select id="osi-select">'+options+'</select></div>';
  }
  function layerRow(edge,key){
    const local=edge.kind==="local", choice=edge.layers[key];
    const value=local?"Не применимо":choice?names[choice]:"Нет данных";
    const notes=edge.notes[key]||[];
    return '<button data-do="osi-level" data-id="'+key+'" class="osi-row '+(local?"na":choice?"documented":"missing")+
      '" aria-pressed="'+(key===layer)+'"><b>'+key+'</b><strong>'+levels[key][0]+'</strong><span>'+value+'</span>'+
      '<small'+(notes.length?' class="linked"':'')+'>'+(notes.length?code(notes[0])+(notes.length>1?" +"+(notes.length-1):""):"—")+'</small></button>';
  }
  function details(edge){
    const local=edge.kind==="local";
    const ids=edge.notes[local?"local":layer]||[];
    let title=levels[layer][0], description=levels[layer][1];
    if(local){
      title="Вне сетевой модели";
      description="В описании этой связи нет передачи по сети. Все семь уровней OSI неприменимы. Заметки относятся к связи целиком.";
    }else if(edge.kind==="unknown"){
      description+=" Тип взаимодействия пока не указан в настройках владельца.";
    }else{
      const value=edge.layers[layer];
      description+=value?" В описании связи указано «"+names[value]+"».":" Данных об этом уровне пока нет.";
    }
    const others=Object.keys(levels).filter(k=>k!==layer && edge.notes[k]?.some(id=>ids.includes(id)));
    return '<aside id="osi-detail" aria-live="polite"><small>'+(local?'':layer+' · ')+kinds[edge.kind]+'</small><h3>'+title+'</h3>'+
      '<p>'+description+'</p><div class="osi-notes"><h4>'+(local?"Заметки о связи":"Заметки уровня "+layer)+'</h4>'+
      (ids.length?ids.map(id=>entryButton(id)).join(""):'<small>В выборке нет связанных заметок.</small>')+'</div>'+
      (others.length?'<div class="osi-others"><small>Общие заметки на других уровнях</small>'+
        others.map(k=>'<button data-do="osi-level" data-id="'+k+'">'+k+' →</button>').join("")+'</div>':"")+'</aside>';
  }
  function accepts(edge){
    return (!category || [edge.src,edge.dst].some(id=>nodes.get(id).category===category)) &&
      (!level || Boolean(edge.layers[level]));
  }
  function filters(count,total){
    const types=[...new Set(state.osi.components.map(id=>nodes.get(id).category))];
    return '<div class="map-filters"><select aria-label="Тип одного из компонентов" id="osi-type">'+
      opt("","Все компоненты",category)+types.map(t=>opt(t,categoryNames[t],category)).join("")+'</select>'+
      '<select aria-label="Документированный уровень" id="osi-filter">'+opt("","Все уровни OSI",level)+
      Object.entries(levels).map(([k,v])=>opt(k,k+" · "+v[0],level)).join("")+'</select>'+
      '<span>Связи · '+count+' из '+total+'</span>'+((category||level)?btn("osi-clear","Сбросить"):"")+'</div>';
  }
  function related(e){
    return isEndpoint(e)||Object.values(e.notes).some(ids=>ids.includes(selected));
  }
  function explain(all,group){
    if(group?.indices.some(i=>related(all[i]))) return "";
    let why;
    if(all.some(related)){
      why=all.some(e=>related(e)&&accepts(e))?"находится в другой группе.":"скрыта фильтрами.";
    }else if(state.osi.components.includes(selected)) why="без связей на карте. Нужна связь «использует» или «зависит от» с другим компонентом.";
    else if(selected.startsWith("M")) why="не привязана к уровню или локальной связи в описании карты.";
    else if(selected.startsWith("E")) why="не относится к поддерживаемым типам компонентов приложения.";
    else why="не входит в карту. Здесь видны компоненты приложения и привязанные заметки.";
    return '<p class="osi-warning">'+code(selected)+' '+why+(group?' Ниже показана выбранная группа.':'')+'</p>';
  }
  function shortcuts(edge){
    return '<div class="map-links">'+[edge.src,edge.dst].map(id=>
      '<span>'+jump(id,"choose")+'<button data-do="record-time" data-id="'+id+'">История</button>'+
      '<button data-do="record-snapshots" data-id="'+id+'">Снимки</button></span>').join("")+'</div>';
  }
  function panel(){
    visible=null;
    const all=routes(), groups=osiLayout.groups(all,accepts);
    const count=groups.reduce((n,g)=>n+g.indices.length,0);
    const skipped=state.osi?.skipped||0;
    const warning=skipped?'<p class="osi-warning">Пропущено привязок из настроек · '+skipped+
      '. Проверьте номера, направление связи и полноту выборки.</p>':"";
    const start='<section class="panel osi">'+graphHeader("Карта взаимодействий")+summary(all,osiLayout.groups(all))+warning+filters(count,all.length);
    if(!all.length) return start+explain(all)+empty("В выборке нет связей «использует» или «зависит от» между компонентами приложения. Для карты нужны такие связи графа. Уровни описываются в clueknot.toml.")+'</section>';
    if(!count) return start+explain(all)+empty("По этим фильтрам связей нет. Уровень учитывается, только когда он описан.")+'</section>';
    if(selectionPending || !all[route] || !accepts(all[route])){
      selectionPending=false;
      const match=all[route]&&accepts(all[route])&&related(all[route])?route:all.findIndex(e=>accepts(e)&&related(e));
      select(match>=0?match:all.findIndex(accepts));
    }
    const edge=all[route];
    const group=visible=groups.find(g=>g.indices.includes(route));
    const folded=collapsed.has(group.ids.join(","));
    return start+explain(all,group)+toolbar(groups,all,group)+
      '<div class="group-fold">'+btn("osi-collapse",folded?"Раскрыть группу":"Свернуть группу","layers","clear")+
      '<span>Компоненты · '+group.ids.length+' &nbsp; Связи · '+group.indices.length+'</span></div>'+
      (folded?"":diagram(group,all,edge))+shortcuts(edge)+
      '<div class="osi-grid"><div class="osi-list"><h3>Уровни OSI</h3>'+
      Object.keys(levels).map(k=>layerRow(edge,k)).join("")+'</div>'+details(edge)+'</div>'+
      '<div class="osi-info">Источник · '+(state.demo?"Деможурнал":'Граф журнала и раздел dashboard.osi в clueknot.toml')+
      '. Компоненты и заметки открываются в графе. Разделение по уровням условное.</div></section>';
  }
  return {reset,recordSelected,panel,pick,names,kinds,selection:()=>({visible,route})};
})();
