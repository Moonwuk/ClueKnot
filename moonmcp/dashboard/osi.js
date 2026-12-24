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
  let route=0, layer="L7", anchor="";
  const routes=()=>state.osi?.routes||[];
  function reset(){
    route=0; layer="L7"; anchor="";
  }
  function select(index){
    route=index;
    const edge=routes()[route];
    layer=Object.keys(levels).find(key=>edge.notes[key]?.includes(selected)) ||
          Object.keys(levels).find(key=>edge.layers[key]) || "L7";
  }
  function pick(action,id){
    let target;
    if(action==="osi-edge"){
      const index=Number(id);
      if(!Number.isInteger(index)||!routes()[index]) return;
      select(index);
      target="#osi-select";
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
    return '<button class="osi-node'+(active?' on':'')+'" data-do="choose" data-id="'+id+
      '" title="Открыть в графе · '+esc(label(id))+'"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="'+glyph+'"/></svg>'+
      '<span><b>'+esc(caption(id))+'</b><small>'+code(id)+'</small></span></button>';
  }
  function diagram(all,edge){
    // Show one connected excerpt. Other branches are always available via the selector.
    const before=all.findIndex(e=>e.dst===edge.src && e.src!==edge.dst);
    const after=all.findIndex(e=>e.src===edge.dst && e.dst!==edge.src);
    const indices=before>=0?[before,route]:after>=0?[route,after]:[route];
    const parts=indices.map(i=>{
      const e=all[i];
      return component(e.src,e.src===edge.src||e.src===edge.dst)+
        '<button class="osi-edge" data-do="osi-edge" data-id="'+i+'" aria-pressed="'+(i===route)+
        '" aria-label="'+esc(linkDescription({from:e.src,to:e.dst,verb:e.verb}))+'">'+
        '<span>'+kinds[e.kind]+'</span><small>'+predicates[e.verb]+'</small></button>';
    });
    const tail=all[indices.at(-1)].dst;
    return '<div class="osi-path">'+parts.join("")+component(tail,tail===edge.dst)+'</div>';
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
  function panel(){
    const all=routes();
    const skipped=state.osi?.skipped||0;
    const warning=skipped?'<p class="osi-warning">Пропущено привязок из настроек · '+skipped+
      '. Проверьте номера, направление связи и полноту выборки.</p>':"";
    const start='<section class="panel osi">'+graphHeader("Карта взаимодействий")+warning;
    if(!all.length) return start+empty("В выборке нет связей «использует» или «зависит от» между компонентами приложения. Для карты нужны такие связи графа. Уровни описываются в clueknot.toml.")+'</section>';
    if(anchor!==selected || !all[route]){
      anchor=selected;
      const related=e=>e.src===selected||e.dst===selected||Object.values(e.notes).some(ids=>ids.includes(selected));
      const match=all[route]&&related(all[route])?route:all.findIndex(related);
      select(match<0?0:match);
    }
    const edge=all[route];
    const options=all.map((e,i)=>opt(i,label(e.src)+" → "+label(e.dst)+" · "+predicates[e.verb],route)).join("");
    return start+'<div class="osi-toolbar"><label for="osi-select">Связи компонентов · '+all.length+'</label>'+
      '<select id="osi-select">'+options+'</select></div>'+diagram(all,edge)+
      '<div class="osi-grid"><div class="osi-list"><h3>Уровни OSI</h3>'+
      Object.keys(levels).map(k=>layerRow(edge,k)).join("")+'</div>'+details(edge)+'</div>'+
      '<div class="osi-info">Источник · '+(state.demo?"Деможурнал":'Граф журнала и раздел dashboard.osi в clueknot.toml')+
      '. Компоненты и заметки открываются в графе. Разделение по уровням условное.</div></section>';
  }
  return {reset,panel,pick};
})();
