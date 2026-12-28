"use strict";

// No persistent browser storage. Role changes and logout discard all working copies.
const workspace=(()=>{
  let location="",role="",epoch=0,history=[];
  const owners=()=>role==="owner";
  const safeId=id=>typeof id==="string"&&/^[MEBR][1-9]\d{0,18}$/.test(id);
  const title=(k,v)=>'<div><strong>'+esc(v)+'</strong>'+esc(k)+'</div>';
  const stats=pairs=>'<div class="desk-stats">'+pairs.map(([k,v])=>title(k,v)).join("")+'</div>';
  const details=(title,body)=>'<details><summary>'+title+'</summary><div class="desk-list">'+body+'</div></details>';
  const rowsOf=list=>list.map(x=>'<article>'+x+'</article>').join("")||'<p>Нет в выборке</p>';
  const choose=(action,id,text)=>'<button data-do="'+action+'" data-id="'+esc(id)+'">'+esc(text)+'</button>';
  const file=(id,label)=>'<label>'+label+'<input type="file" id="'+id+'" accept=".json,application/json"></label>';
  const save=(value,name)=>studio.download(new Blob([JSON.stringify(value)],{type:"application/json"}),name+".json");
  const reads=new Map();
  function cancel(id){reads.delete(id);notice();}
  async function read(input,apply,bytes=2097152,parse=JSON.parse){
    const current=epoch, page=view, f=input.files[0];
    input.value="";
    if(!f) return;
    const token={}, active=()=>current===epoch&&view===page&&reads.get(input.id)===token;
    reads.set(input.id,token);notice();
    try{
      if(f.size>bytes) throw Error();
      const raw=await f.text();
      if(active()){ apply(parse(raw));render();notice("Файл прочитан во вкладке."); }
    }catch{if(active()) notice("Файл отклонён. Проверьте формат, размер, роль и журнал.");}
    finally{if(reads.get(input.id)===token) reads.delete(input.id);}
  }
  function reset(){
    evolution.reset();lab.reset();board.reset();
    notebook.reset();
    activity.reset();
    health.reset();
    reads.clear();epoch++; history=[]; role=location="";
  }
  function bind(key,access){
    epoch++;
    if(role!==access||(key&&key!==location)) reset();
    if(key) location=key;
    role=access;
  }
  // Fixed-height, windowed rows. SVG spacers keep the page free of inline styles.
  function windowed(container,list,row){
    if(!container) return;
    if(!list.length){container.innerHTML=empty("Нет строк в выборке");return;}
    const spacer=n=>'<svg width="1" height="'+n*54+'" aria-hidden="true"></svg>';
    function paint(){
      const start=Math.max(0,Math.floor(container.scrollTop/54)-4), end=Math.min(start+20,list.length);
      container.innerHTML=spacer(start)+list.slice(start,end).map((item,i)=>
        '<div class="window-row" role="listitem" aria-posinset="'+(start+i+1)+'" aria-setsize="'+list.length+'">'+row(item)+'</div>').join("")+spacer(list.length-end);
    }
    container.onscroll=paint;paint();
  }
  function groups(){
    const seen=new Set(),out=[];
    for(const start of nodes.keys()){
      if(seen.has(start)) continue;
      const ids=[start];
      seen.add(start);
      for(const id of ids) for(const {other} of links.get(id)){
        if(!seen.has(other)){seen.add(other);ids.push(other);}
      }
      if(ids.length>1) out.push(ids);
    }
    return out.sort((a,b)=>b.length-a.length);
  }
  function contradictions(){
    const issues=[];
    for(const n of nodes.values()){
      if(!"ME".includes(n.id[0])) continue;
      const accepted=n.versions.filter(v=>v.accepted), current=accepted.filter(v=>v.n===n.current);
      if(!current.length) issues.push([n.id,"В выборке нет принятой текущей версии"]);
      if(current.length>1) issues.push([n.id,"Несколько принятых копий текущей версии"]);
      if(current.some(v=>v.state!==n.state)) issues.push([n.id,"Метка доверия расходится с текущей версией"]);
      if(accepted.some(v=>v.n>n.current)) issues.push([n.id,"Есть принятая версия новее указанной"]);
    }
    return issues;
  }
  const stamp=id=>[id,nodes.get(id).current,nodes.get(id).at].join("/");
  const signature=ids=>ids.map(stamp).join(",");
  const candidates=()=>journal.graph_review?.matches||[];
  const actions={separate:"Разные записи",pending:"Вернуть на проверку",merge:"Объединены на холсте"};
  function decision(ids){
    const key=signature(ids);
    return history.slice().reverse().find(e=>e[1]===key);
  }
  function record(ids,kind,primary=""){
    const entry=[new Date().toISOString(),signature(ids),kind,primary];
    if(history.length>=1000||JSON.stringify([...history,entry]).length>500000){
      notice("История заполнена. Сохраните её перед выходом.");return false;
    }
    history.push(entry);return true;
  }
  function redirects(){
    const result=new Map();
    for(const ids of candidates()){
      const item=decision(ids);
      if(item?.[2]==="merge"&&ids.includes(item[3])) for(const id of ids) if(id!==item[3]) result.set(id,item[3]);
    }
    return result;
  }
  function restore(log){
    if(!Array.isArray(log)||log.length>1000||JSON.stringify(log).length>500000||history.length) throw Error();
    for(const row of log){
      if(!Array.isArray(row)||row.length!==4||!row.every(s=>typeof s==="string")) throw Error();
      const [at,key,action,primary]=row;
      if(new Date(at).toISOString()!==at||!Object.hasOwn(actions,action)||
        !key.split(",").every(s=>/^([ME][1-9]\d{0,18})\/-?\d{1,20}\/[\d:+T-]{0,25}$/.test(s))||
        (action==="merge"?(!safeId(primary)||!key.split(",").some(s=>s.startsWith(primary+"/"))):primary!=="")) throw Error();
    }
    history=log;
  }
  function decisions(){
    if(!owners()) return "";
    const current=new Set(candidates().map(signature));
    const list=candidates().map((ids,index)=>{
      const item=decision(ids);
      return '<div class="desk-line">'+ids.map(id=>jump(id,"choose")).join("")+'</div><div class="desk-line"><b>'+
        (item?actions[item[2]]:"Ожидает проверки")+'</b>'+
        (item&&item[2]!=="pending"?(item[3]?" → "+code(item[3]):"")+choose("desk-undo",index,"Отменить решение"):
          choose("desk-separate",index,"Это разные записи")+choose("desk-group",index,"Объединить на холсте"))+'</div>';
    });
    const log=history.slice().reverse().map(([at,key,action,primary])=>date(at)+" UTC · "+actions[action]+" · "+
      key.split(",").map(x=>code(x.split("/")[0])).join(" / ")+(primary?" → "+code(primary):"")+
      (current.has(key)?"":" · другой состав или версия"));
    return '<section class="panel pad desk" id="decisions"><h2>Разбор совпадений</h2><p>Решения действуют для этого состава и версий записей. До явного сохранения изменения остаются во вкладке.</p>'+
      '<div class="desk-list">'+rowsOf(list)+'</div>'+details("История решений · "+log.length,rowsOf(log))+
      (history.length?btn("desk-history","Скачать историю"):"")+'</section>';
  }
  function action(act,id){
    if(!owners()||!["inspect","notebook"].includes(view)) return;
    if(act==="desk-history") return save({format:"clueknot.history.1",location,history},"clueknot-history");
    const ids=candidates()[Number(id)];
    if(!ids) return;
    if(act==="desk-group"){
      box("Объединить на холсте?",'<p>Связи выбранной группы будут показаны у основной карточки. Оригиналы, снимки и журнал останутся без изменений.</p>'+
        '<label>Основная карточка<select id="primary-node">'+ids.map(k=>opt(k,code(k))).join("")+'</select></label>'+
        choose("desk-confirm",id,"Подтвердить объединение"));
      return;
    }
    if(act==="desk-confirm"){
      const primary=$("#primary-node")?.value;
      if(!dialog.open||!ids.includes(primary)) return;
      dialog.close();if(record(ids,"merge",primary)) render();
    }else if(record(ids,act==="desk-separate"?"separate":"pending")) render();
  }
  function change(input){}
  function integrity(){
    if(!journal.edges) return "";
    const parts=Object.values(journal.sections), good=parts.filter(s=>!s.limited&&!s.error&&!s.missing).length;
    const islands=groups(), problems=contradictions(), lost=journal.unresolved, total=journal.edges.length+lost.length;
    const rows=lost.map(([s,a,b])=>sources[s]+" · "+(a?jump(a,"choose"):"Источник не определён")+" → "+(b?jump(b,"choose"):"Назначение не определено"));
    const origins=journal.edges.map(([a,b,s],i)=>jump(a,"choose")+" "+predicates[journal.edge_labels[i]||s]+" → "+jump(b,"choose")+" · "+sources[s]);
    return '<section class="panel pad desk" id="integrity"><div class="phead"><h2>Связность и полнота</h2>'+tag(journal.coverage)+'</div>'+
      stats([["разделов без пропусков",good+" / "+parts.length],["связей восстановлено",journal.edges.length+" / "+total],["групп от двух записей",islands.length],["замечаний к версиям",problems.length]])+
      '<progress aria-label="Разделы без пропусков" max="'+parts.length+'" value="'+good+'"></progress>'+
      '<p>Пустые прочитанные разделы учтены. Лимит, ошибка чтения или пропуск снижают полноту. При частичных данных группы могут соединяться за пределами выборки.</p>'+
      btn("quality","Разбивка по источникам")+
      details("Отдельные группы · "+islands.length,rowsOf(islands.map(ids=>'<b>'+ids.length+' записей</b><div class="desk-line">'+ids.map(id=>jump(id,"choose")).join("")+'</div>')))+
      details("Версии и доверие · "+problems.length,rowsOf(problems.map(([id,text])=>jump(id,"choose")+" "+text)))+
      details("Не удалось сопоставить · "+lost.length,"<p>Возможна пропущенная, неоднозначная или повреждённая ссылка.</p>"+rowsOf(rows))+
      details("Происхождение связей · "+origins.length,rowsOf(origins))+'</section>'+decisions();
  }
  return {cancel,windowed,redirects,decisions,stamp,restore,history:()=>history,reset,bind,integrity,action,change,stats,details,rowsOf,choose,file,read,save,safeId};
})();
