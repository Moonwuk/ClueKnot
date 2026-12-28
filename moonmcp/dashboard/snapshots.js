"use strict";

// Tab-local copies of the displayed projection. Never copy free text, aliases,
// revision fields, notes themselves or the access code into a snapshot.
const snapshots=(()=>{
  const maxBytes=2*1024*1024, limit=12;
  const componentTypes=new Set(["application","browser","service","component","library","module","database","sqlite"]);
  const saved=[];
  let left="",right="",record="",epoch=0;
  let bound="",role="";
  function bind(location,access){
    // A transient read error omits the location. Keep existing copies available
    // for download, without allowing a new import from an unknown journal.
    if(role!==access || (location && bound!==location)) reset();
    if(location) bound=location;
    role=access;
  }
  function reset(){
    bound=role="";
    saved.length=0; left=right=record=""; epoch++;
  }
  function focus(id){
    record=id; go("snapshots");
    $("#snap-history")?.scrollIntoView({block:"nearest"});
  }
  function capture(){
    const routes=new Map(state.osi.routes.map(e=>[[e.src,e.dst,e.verb].join(":"),e]));
    const edges=journal.edges.map(([a,b,source],i)=>{
      const verb=journal.edge_labels?.[i]||source;
      const e=routes.get([a,b,verb].join(":"));
      if(!e) return [a,b,verb,"",[],[]];
      const layers=Object.entries(e.layers).sort();
      const notes=Object.entries(e.notes).map(([k,v])=>[k,[...v].sort()]).sort();
      return [a,b,verb,e.kind,layers,notes];
    });
    return {format:"clueknot.graph.1",location:journal.location,at:new Date().toISOString(),
      coverage:state.osi.skipped?"partial":journal.coverage,
      nodes:[...nodes.values()].map(n=>[n.id,n.category||"",n.state,n.current]),edges};
  }
  function requireValid(condition){if(!condition) throw Error();}
  function validate(s,location=journal.location){
    const tuple=(a,n)=>Array.isArray(a)&&a.length===n;
    const token=(k,set)=>typeof k==="string"&&Object.hasOwn(set,k);
    requireValid(s && Object.keys(s).sort().join()==="at,coverage,edges,format,location,nodes" &&
      s.format==="clueknot.graph.1" && s.location===location && typeof s.location==="string" &&
      typeof s.at==="string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(s.at) &&
      new Date(s.at).toISOString()===s.at && ["complete","empty","partial"].includes(s.coverage) &&
      Array.isArray(s.nodes)&&s.nodes.length<=2400 && Array.isArray(s.edges)&&s.edges.length<=2400 &&
      (s.coverage!=="empty"||!s.nodes.length));
    const ids=new Map();
    for(const row of s.nodes){
      requireValid(tuple(row,4));
      const [id,kind,status,version]=row;
      requireValid(typeof id==="string" && /^[EMRB][1-9]\d{0,18}$/.test(id) && !ids.has(id) &&
        (kind===""||id[0]==="E"&&token(kind,categoryNames)) && token(status,words) && Number.isSafeInteger(version));
      ids.set(id,kind);
    }
    for(const row of s.edges){
      requireValid(tuple(row,6));
      const [a,b,verb,kind,layers,notes]=row;
      requireValid(ids.has(a)&&ids.has(b)&&token(verb,predicates) &&
        (kind===""||token(kind,osi.kinds)&&componentTypes.has(ids.get(a))&&componentTypes.has(ids.get(b))&&
          ["uses","depends_on"].includes(verb)) &&
        Array.isArray(layers)&&layers.length<=7 && Array.isArray(notes)&&notes.length<=7);
      const levels=new Set(), referenced=new Set();
      for(const pair of layers){
        requireValid(tuple(pair,2)&&kind==="network"&&typeof pair[0]==="string"&&/^L[1-7]$/.test(pair[0])&&
          !levels.has(pair[0])&&token(pair[1],osi.names));
        levels.add(pair[0]);
      }
      for(const pair of notes){
        requireValid(tuple(pair,2)&&(kind==="local"?pair[0]==="local":levels.has(pair[0]))&&
          !referenced.has(pair[0])&&Array.isArray(pair[1])&&pair[1].length<=600&&
          pair[1].every(id=>ids.has(id)&&id[0]==="M"));
        referenced.add(pair[0]); pair[1].sort();
      }
      layers.sort(); notes.sort();
    }
    requireValid(JSON.stringify(s).length<=maxBytes);
  }
  function restore(frames){
    const unique=new Set();
    if(!Array.isArray(frames)||frames.length>limit) throw Error();
    const prepared=frames.map(item=>{
      const data={...item,location:journal.location};
      validate(data);
      requireValid(!unique.has(data.at));
      unique.add(data.at);
      return {data,imported:true};
    }).sort((a,b)=>a.data.at.localeCompare(b.data.at));
    saved.splice(0,saved.length,...prepared);
    left=saved.at(-2)?.data.at||"";right=saved.at(-1)?.data.at||"";
  }
  function add(data,imported){
    validate(data);
    if(saved.some(x=>x.data.at===data.at)) return notice("Снимок с таким временем уже открыт.");
    if(saved.length>=limit) return notice("Во вкладке уже 12 снимков. Сохраните нужные в файлы и уберите лишние.");
    saved.push({data,imported});
    saved.sort((a,b)=>a.data.at.localeCompare(b.data.at));
    left=saved.at(-2)?.data.at||""; right=saved.at(-1).data.at;
    notice(); render();
  }
  // Aggregate a directed pair as a sorted multiset. This preserves parallel
  // relations, while reordered SQLite rows do not register as changes.
  function index(s){
    const records=new Map(s.nodes.map(row=>[row[0],row])), pairs=new Map(), incident=new Map();
    for(const row of s.edges){
      const key=row[0]+":"+row[1];
      if(!pairs.has(key)) pairs.set(key,[]);
      pairs.get(key).push(row);
      const ids=new Set([row[0],row[1],...row[5].flatMap(pair=>pair[1])]);
      for(const id of ids){
        if(!incident.has(id)) incident.set(id,new Set());
        incident.get(id).add(key);
      }
    }
    for(const group of pairs.values()) group.sort();
    return {records,pairs,incident,partial:s.coverage==="partial"};
  }
  const union=(a,b)=>[...new Set([...a,...b])].sort();
  const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  function relation(rows){
    return rows?.map(([a,b,verb,kind,layers,notes])=>[
      predicates[verb],osi.kinds[kind],...layers.map(([k,v])=>k+" "+osi.names[v]),
      ...notes.map(([k,ids])=>(k==="local"?"Заметки":k)+" "+ids.map(code).join(", "))
    ].filter(Boolean).join(" · ")).join(" / ")||"—";
  }
  function identity(id){
    return '<button class="snap-id" data-do="snap-record" data-id="'+id+'">'+code(id)+'</button>';
  }
  function metadata(row){
    return row?[categoryNames[row[1]]||kinds[row[0][0]],words[row[2]],row[3]?"v"+row[3]:""].filter(Boolean).join(" · "):"—";
  }
  function delta(a,b){
    const items=[], limited=a.partial||b.partial;
    const push=(tone,title,ids,before,after)=>items.push({tone,html:
      '<tr><td><span class="delta '+tone+'">'+title+'</span></td><td>'+ids.map(identity).join(" → ")+
      '</td><td>'+before+'</td><td>'+after+'</td></tr>'});
    for(const id of union(a.records.keys(),b.records.keys())){
      const x=a.records.get(id), y=b.records.get(id);
      if(same(x,y)) continue;
      const what=componentTypes.has((x||y)[1])?"Компонент":"Запись";
      const tone=x&&y?"changed":limited?"uncertain":x?"removed":"added";
      const sign={changed:"~ ",uncertain:"? ",removed:"− ",added:"+ "}[tone];
      push(tone,sign+what,[id],metadata(x),metadata(y));
    }
    for(const pair of union(a.pairs.keys(),b.pairs.keys())){
      const x=a.pairs.get(pair),y=b.pairs.get(pair);
      if(same(x,y)) continue;
      const tone=limited?"uncertain":x&&y?"changed":x?"removed":"added";
      push(tone,({changed:"~ ",uncertain:"? ",removed:"− ",added:"+ "})[tone]+"Связь",pair.split(":"),relation(x),relation(y));
    }
    const counts=[["added","Добавлено"],["changed","Изменено"],["removed","Удалено"],["uncertain","Неясно"]];
    return (limited?'<p class="osi-warning">Неполная выборка. Пропуски и отличия связей отмечены вопросом. По ним нельзя судить о добавлении или удалении.</p>':'')+
      '<div class="snap-counts">'+counts.map(([t,label])=>'<span class="delta '+t+'">'+label+' · '+items.filter(x=>x.tone===t).length+'</span>').join("")+'</div>'+
      (items.length?'<div class="scroll"><table class="snap-delta"><thead><tr><th>Изменение</th><th>Запись</th><th>Было</th><th>Стало</th></tr></thead><tbody>'+
        items.map(x=>x.html).join("")+'</tbody></table></div>':empty("В доступных метаданных различий нет."));
  }
  function history(views){
    const ids=saved.reduce((set,x)=>{for(const [id] of x.data.nodes) set.add(id);return set;},new Set(nodes.keys()));
    if(!ids.size) return "";
    if(!ids.has(record)) record=selected||ids.values().next().value;
    const steps=saved.map(({data,imported})=>{
      const v=views.get(data.at), row=v.records.get(record);
      const edges=[...(v.incident.get(record)||[])].sort();
      const info=row?metadata(row):v.partial?"Нет данных в выборке":"Нет в снимке";
      return '<div class="snap-step"><small>'+stamp(data.at)+(imported?" · из файла":"")+'</small><b>'+info+'</b>'+
        (edges.length?'<details><summary>Связи · '+edges.length+'</summary>'+
        edges.map(k=>'<div>'+k.split(":").map(code).join(" → ")+' · '+relation(v.pairs.get(k))+'</div>').join("")+'</details>':"")+'</div>';
    }).join("");
    return '<section class="panel pad" id="snap-history"><h2>История записи</h2><div class="filters">'+
      '<select aria-label="История записи" id="snap-node">'+[...ids].sort().map(id=>opt(id,nodes.has(id)?label(id):code(id),record)).join("")+'</select>'+
      (nodes.has(record)?jump(record,"choose")+'<button data-do="record-time" data-id="'+record+'">Хронология</button>'+
      '<button data-do="record-osi" data-id="'+record+'">Карта OSI</button>':'<small>Нет в текущей выборке</small>')+'</div>'+
      '<div class="snap-steps">'+steps+'</div></section>';
  }
  function stamp(at){return date(at)+at.slice(19,23)+" UTC";}
  function panel(){
    const views=new Map(saved.map(x=>[x.data.at,index(x.data)]));
    const selector=(id,title,cur)=>'<select id="snap-'+id+'" aria-label="'+title+'">'+saved.map(({data,imported},i)=>
      opt(data.at,(i+1)+" · "+stamp(data.at)+(imported?" · файл":""),cur)).join("")+'</select>';
    const list=saved.map(({data,imported},i)=>'<div class="snap-row"><b>'+ (i+1)+' · '+stamp(data.at)+'</b>'+
      '<span>'+data.nodes.length+' зап. · '+data.edges.length+' связ.'+(imported?' · из файла':'')+'</span>'+tag(data.coverage)+
      '<button data-do="snap-save" data-id="'+i+'">JSON ↓</button><button data-do="snap-remove" data-id="'+i+'">Убрать</button></div>').join("");
    return '<section class="panel pad"><h2>Снимки графа · '+saved.length+' / '+limit+'</h2>'+
      '<p>Фиксируются метаданные всей загруженной выборки без текстов и личных подписей. Обновите журнал перед новым снимком. При выходе или перезагрузке вкладки снимки исчезнут. Сохраните нужные в JSON.</p>'+
      '<div class="filters">'+(journal.coverage==="unavailable"?"":btn("snap-add","Сделать снимок","snapshots","primary"))+
      (journal.location?btn("snap-open","Открыть JSON"):"Журнал недоступен. Можно скачать уже открытые снимки.")+'<input type="file" id="snap-file" hidden accept=".json,application/json"></div>'+list+'</section>'+
      (saved.length<2?empty("Для карты изменений нужны два снимка одного журнала."):
      '<section class="panel pad"><h2>Карта изменений</h2><div class="filters">'+selector("left","Было",left)+icon("right")+selector("right","Стало",right)+'</div>'+
      (left===right?empty("Выберите разные снимки."):delta(views.get(left),views.get(right)))+
      '<p>Сравнение по идентификаторам. После пересборки базы номера закладок могут измениться. Файлы не проверяются на подлинность.</p></section>')+
      (saved.length?history(views):"");
  }
  function action(a,id){
    if(view!=="snapshots") return;
    if(a==="snap-open") return $("#snap-file").click();
    if(a==="snap-record") return focus(id);
    if(a==="snap-add"){
      try{add(capture(),false);}catch{notice("Не удалось создать снимок из этой выборки.");}
      return;
    }
    const data=saved[Number(id)]?.data;
    if(!data) return;
    if(a==="snap-save") studio.download(new Blob([JSON.stringify(data)],{type:"application/json"}),"clueknot-"+data.at.replaceAll(":","-")+".json");
    if(a==="snap-remove"){
      saved.splice(Number(id),1);
      left=saved.at(-2)?.data.at||""; right=saved.at(-1)?.data.at||"";
      notice(); render();
    }
  }
  async function change(input){
    if(view!=="snapshots") return;
    if(input.id==="snap-file"){
      const file=input.files[0], session=epoch;
      input.value="";
      if(!file) return;
      try{
        requireValid(file.size<=maxBytes);
        const text=await file.text();
        if(epoch===session&&view==="snapshots") add(JSON.parse(text),true);
      }catch{if(epoch===session&&view==="snapshots") notice("Снимок не открыт. Проверьте формат, журнал и размер до 2 МБ.");}
      return;
    }
    if(input.id==="snap-node") record=input.value;
    if(input.id==="snap-left") left=input.value;
    if(input.id==="snap-right") right=input.value;
    render();
  }
  return {restore,validate,bind,reset,panel,focus,action,change,frames:()=>saved.map(x=>x.data)};
})();
