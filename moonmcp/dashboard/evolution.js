"use strict";

// Compare closed-vocabulary, directed relation groups. No source text is read.
const evolution=(()=>{
  const batch=8,limit=1000;
  let observed="",log=[],focus="",before="",after="",frameCount=0,depth=1,direction="both",scope="all";
  let loaded=batch,chosen="",pending=null,model=null;

  function reset(){
    observed=focus=before=after=chosen="";
    depth=1;direction="both";scope="all";loaded=batch;frameCount=0;
    log=[];pending=model=null;
  }
  // A bookmark's rowid can change on restore. Once the journal has a durable
  // identity, carry its binding with the decision rather than reusing a rowid.
  function rebind(){
    const disk=state?.identity;
    if(!disk?.journal||!disk.bindings||!disk.records) return;
    const ids=new Map(Object.entries(disk.records).map(([id,t])=>[t,id]));
    for(const row of log) for(const i of [0,1]){
      if(row[i][0]!=="B") continue;
      const [created,prior]=row[6+i].split("@");
      const token=prior||disk.bindings[row[i]]||"missing";
      row[6+i]=created+"@"+token;
      const current=ids.get(token);
      if(current?.[0]==="B") row[i]=current;
    }
  }
  function observe(){
    observed=state?.role==="owner"&&journal.location?new Date().toISOString():"";
    if(observed) rebind();
    model=pending=null;
  }
  const pack=()=>log.map(row=>row.slice());
  function day(s){
    return typeof s==="string"&&/^[1-9]\d{3}-\d\d-\d\d$/.test(s)&&
      Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s;
  }
  function interval(start,end){
    return (start===""||day(start))&&(end===""||day(end))&&(!start||!end||start<=end);
  }
  function created(s){
    return s===""||typeof s==="string"&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$/.test(s)&&
      Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,19)===s.slice(0,19);
  }
  function creationStamp(id,value){
    if(typeof value!=="string") return false;
    const parts=value.split("@");
    return created(parts[0])&&(parts.length===1||parts.length===2&&id[0]==="B"&&/^(?:[0-9a-f]{32}|missing)$/.test(parts[1]));
  }
  function valid(row){
    if(!Array.isArray(row)||row.length!==12) return false;
    const [a,b,v,x,y,count,ca,cb,start,end,time,kind]=row;
    return workspace.safeId(a)&&workspace.safeId(b)&&typeof v==="string"&&Object.hasOwn(predicates,v)&&
      Number.isSafeInteger(x)&&Number.isSafeInteger(y)&&x>=0&&y>=0&&
      Number.isSafeInteger(count)&&count>=1&&count<=2400&&creationStamp(a,ca)&&creationStamp(b,cb)&&
      interval(start,end)&&typeof time==="string"&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(time)&&
      Number.isFinite(Date.parse(time))&&new Date(time).toISOString()===time&&
      (kind==="confirm"||kind==="revoke"&&!start&&!end);
  }
  function restore(data){
    if(!Array.isArray(data)||data.length>limit||!data.every(valid)) throw Error();
    log=data.map(row=>row.slice());rebind();
    pending=model=null;
  }

  const keyOf=(a,b,v)=>[a,b,v].join(":");
  const source=v=>["tags","copies","connections"].includes(v)?v:"relations";
  const revision=n=>n>0?"v"+n:"версия неизвестна";
  const displayTime=s=>date(s)+s.slice(19,23)+" UTC";
  const calendar=s=>s?s.slice(8,10)+"."+s.slice(5,7)+"."+s.slice(0,4):"неизвестно";
  const period=r=>r[8]&&r[9]?"с "+calendar(r[8])+" по "+calendar(r[9]):
    r[8]?"с "+calendar(r[8])+" · конец неизвестен":r[9]?"начало неизвестно · по "+calendar(r[9]):"Неизвестен";
  function effective(row,at){
    const day=at.slice(0,10),start=row[8],end=row[9];
    if(start&&day<start||end&&day>end) return "вне периода";
    if(start&&end||start===day||end===day) return "в периоде";
    return "неизвестно";
  }
  const title=e=>code(e.a)+" "+predicates[e.verb]+" → "+code(e.b);
  function frame(at,coverage,records,edges,live){
    const groups=new Map();
    for(const [a,b,verb] of edges){
      const key=keyOf(a,b,verb);
      if(!groups.has(key)) groups.set(key,{a,b,verb,key,count:0,versions:[records.get(a),records.get(b)]});
      groups.get(key).count++;
    }
    return {at,coverage,groups,live,id:live?"live":at};
  }
  function readFrames(){
    const frames=snapshots.frames().map(s=>frame(s.at,s.coverage,new Map(s.nodes.map(r=>[r[0],r[3]])),s.edges,false));
    const current=frame(observed,journal.coverage,new Map([...nodes].map(([id,n])=>[id,n.current])),
      journal.edges.map(([a,b,s],i)=>[a,b,journal.edge_labels[i]||s]),true);
    frames.push(current);
    frames.sort((a,b)=>a.at.localeCompare(b.at));
    if(frames.length>frameCount&&before===after){before=after="";}
    frameCount=frames.length;
    if(!frames.some(f=>f.id===before)) before=frames.at(-2)?.id||"live";
    if(!frames.some(f=>f.id===after)) after=frames.at(-1).id;
    let left=frames.find(f=>f.id===before),right=frames.find(f=>f.id===after);
    if(left.at>right.at){[left,right]=[right,left];[before,after]=[after,before];}
    return {frames,current,left,right};
  }
  function compare(a,b,x,y){
    if(!x&&!y) return "unknown";
    if(a.at===b.at) return "single";
    if(a.coverage==="partial"||b.coverage==="partial") return "unknown";
    if(!x) return "added";
    if(!y) return "gone";
    return x.count!==y.count||x.versions.some((v,i)=>y.versions[i]!==v)?"changed":"same";
  }
  const transitions={single:"Один срез",added:"Появилась",gone:"Исчезла из среза",unknown:"Недостаточно данных",
    changed:"Изменились версии или число связей",same:"Без видимых изменений"};
  function identity(edge){
    const stamp=id=>{
      const token=id[0]==="B"&&state.identity?.records?.[id];
      return nodes.get(id).at+(token?"@"+token:"");
    };
    return [edge.a,edge.b,edge.verb,...edge.versions,edge.count,stamp(edge.a),stamp(edge.b)];
  }
  const matches=(e,r)=>e&&identity(e).every((v,i)=>r[i]===v);
  function decisions(current){
    const approved=new Map();
    for(const r of log){
      const key=keyOf(r[0],r[1],r[2]);
      if(matches(current.groups.get(key),r)){
        if(r[11]==="confirm") approved.set(key,r);else approved.delete(key);
      }
    }
    return approved;
  }

  // Expand each observation independently. Combining snapshots before traversal
  // would invent paths between neighbours that never coexisted.
  function around(s){
    const near=new Map(),edges=new Map();
    for(const e of s.groups.values()){
      for(const [id,next] of [[e.a,e.b],[e.b,e.a]]){
        if(direction==="out"&&id!==e.a||direction==="in"&&id!==e.b) continue;
        if(!near.has(id)) near.set(id,[]);
        near.get(id).push([next,e]);
      }
    }
    const queue=[[focus,0]],seen=new Set([focus]);
    for(const [id,d] of queue){
      if(d>=depth) continue;
      for(const [next,e] of near.get(id)||[]){
        if(!edges.has(e.key)) edges.set(e.key,d+1);
        if(!seen.has(next)){seen.add(next);queue.push([next,d+1]);}
      }
    }
    return edges;
  }
  function build(){
    const {frames,current,left,right}=readFrames(),approved=decisions(current);
    const all=new Map();
    for(const f of [left,right]) for(const [k,e] of f.groups) all.set(k,e);
    const ids=new Set(nodes.keys());
    for(const e of all.values()){ids.add(e.a);ids.add(e.b);}
    if(!ids.has(focus)) focus=selected||ids.values().next().value||"";
    const distances=new Map();
    for(const f of new Set([left,right])) for(const [k,d] of around(f)){
      distances.set(k,Math.min(d,distances.get(k)||Infinity));
    }
    const order=[...distances.keys()].sort((a,b)=>distances.get(a)-distances.get(b)||a.localeCompare(b));
    const filtered=order.filter(k=>scope==="all"||approved.has(k)===(scope==="confirmed"));
    if(!filtered.includes(chosen)) chosen=filtered[0]||"";
    return {frames,current,left,right,approved,all,ids,distances,order,filtered};
  }
function selector(key,label,content){
    return '<label>'+label+'<select id="evolution-'+key+'">'+content+'</select></label>';
  }
  function controls(){
    const {frames,ids,left,right,filtered,approved,order}=model;
    const dates=value=>frames.map(f=>opt(f.id,(f.live?"Журнал · ":"Снимок · ")+displayTime(f.at),value)).join("");
    const list=[...ids].sort().map(id=>opt(id,nodes.has(id)?label(id):code(id)+" · архив",focus)).join("");
    const limited=left.coverage==="partial"||right.coverage==="partial";
    const note=left.at===right.at?"Для сравнения выберите два среза с разным временем. Сохраните снимок и обновите журнал.":
      "Сравнение идёт от раннего среза к позднему. Появление и исчезновение относятся только к этим срезам.";
    const accepted=order.filter(k=>approved.has(k)).length;
    return '<section class="panel pad desk evolution"><div class="phead"><h2>Наблюдения</h2>'+
      btn("evolution-snapshots","Снимки","snapshots")+'</div><div class="desk-line">'+
      selector("before","Первый срез",dates(before))+selector("after","Второй срез",dates(after))+
      '</div><p>'+note+'</p>'+(limited?'<p class="evolution-alert">Неполное чтение. Отсутствие связи в выборке не доказывает её удаления.</p>':"")+
      '<div class="desk-line">'+selector("node","Начальная запись",list)+
      selector("depth","Глубина",[1,2,3].map(d=>opt(d,d,depth)).join(""))+
      selector("direction","Направление",opt("both","Все",direction)+opt("in","Входящие",direction)+opt("out","Исходящие",direction))+
      selector("scope","Проверка владельцем",opt("all","Все связи",scope)+opt("confirmed","Подтверждённые",scope)+opt("pending","Без подтверждения",scope))+
      '</div>'+workspace.stats([["групп связей",order.length],["подтверждено сейчас",accepted],["без подтверждения",order.length-accepted],["по фильтру",filtered.length]])+
      '<small>Соседи раскрываются по загруженным записям. Проверка владельцем относится к текущим версиям в журнале. Исторические срезы остаются без изменений.</small></section>';
  }
  function list(){
    const {order,distances,filtered,approved,left,right,all}=model;
    const content=filtered.slice(0,loaded).map(k=>{
      const e=all.get(k),x=left.groups.get(k),y=right.groups.get(k);
      const status=compare(left,right,x,y);
      return '<button class="evolution-item" data-do="evolution-edge" data-id="'+esc(k)+'" aria-pressed="'+(k===chosen)+'">'+
        '<small>'+distances.get(k)+' ур. · '+(approved.has(k)?"Подтверждена сейчас":"Без подтверждения")+'</small>'+
        '<b>'+esc(title(e))+'</b><span>'+transitions[status]+'</span></button>';
    }).join("");
    const none=order.length?"Нет связей по этому фильтру.":"Нет видимых связей для выбранных срезов и направления.";
    return '<section class="panel pad desk evolution"><div class="phead"><h2>Соседние связи</h2><small>'+
      Math.min(loaded,filtered.length)+' из '+filtered.length+'</small></div><div id="evolution-neighbours">'+
      (content||empty(none))+'</div>'+(loaded<filtered.length?btn("evolution-more","Показать ещё","plus"):"")+'</section>';
  }
  function timeline(){
    let last=null;
    return model.frames.map(f=>{
      const edge=f.groups.get(chosen),partial=f.coverage==="partial";
      let text=edge?"Видна":"Нет в срезе";
      if(!edge&&partial) text="Нет данных";
      else if(last){
        const prev=last.groups.get(chosen),delta=compare(last,f,prev,edge);
        if(["added","gone","changed"].includes(delta)) text=transitions[delta];
      }else if(edge) text="Первое наблюдение";
      last=f;
      const versions=edge?'<small>'+esc(edge.versions.map(revision).join(" → "))+' · записей '+edge.count+'</small>':"";
      return '<article class="evolution-step '+(edge?"seen":"")+'"><small>'+displayTime(f.at)+(f.live?" · журнал":" · снимок")+'</small>'+
        '<b>'+text+'</b>'+(partial?" · частично":"")+versions+'</article>';
    }).join("");
  }
  function detail(){
    const {all,current,approved}=model,e=all.get(chosen);
    if(!e) return "";
    const now=current.groups.get(chosen),annotation=approved.get(chosen);
    const intervalCheck=annotation?[...new Set([model.left,model.right])].map(f=>
      '<small>'+calendar(f.at.slice(0,10))+' · '+effective(annotation,f.at)+'</small>').join(""):"";
    const prior=log.filter(r=>keyOf(r[0],r[1],r[2])===chosen).reverse().map(r=>
      displayTime(r[10])+" · "+(r[11]==="confirm"?"Подтверждено · "+period(r):"Подтверждение снято")+
      (matches(now,r)?"":" · другой состав или версия"));
    const jumpTo=id=>nodes.has(id)?workspace.choose("evolution-focus",id,code(id)):code(id);
    return '<section class="panel pad desk evolution" id="evolution-detail"><h2>'+esc(title(e))+'</h2>'+
      '<div class="desk-line">'+jumpTo(e.a)+' → '+jumpTo(e.b)+'<small>'+sources[source(e.verb)]+'</small></div>'+
      '<div class="evolution-period"><small>Период действия · вручную</small><b>'+
      (annotation?period(annotation):"Неизвестен")+'</b><small>'+
      (annotation?"Подтверждено "+displayTime(annotation[10]):now?"Подтверждение отсутствует":"Нет в текущей выборке")+'</small>'+
      (intervalCheck?'<div class="evolution-effective">Даты выбранных срезов по текущей пометке'+intervalCheck+'</div>':"")+'</div>'+
      (now?'<div class="desk-line">'+btn("evolution-confirm",annotation?"Изменить даты":"Подтвердить связь","check","primary")+
        (annotation?btn("evolution-revoke","Снять подтверждение"):"")+'</div>':"")+
      '<p>Дата наблюдения обозначает чтение журнала или сохранение снимка. Номера версий относятся к записям на концах связи. Период действия задаёт владелец.</p>'+
      '<h4>История наблюдений · UTC</h4>'+timeline()+workspace.details("Решения по связи · "+prior.length,workspace.rowsOf(prior))+'</section>';
  }
  function panel(){
    if(state?.role!=="owner"||!journal.location||!journal.edges) return unavailable();
    rebind();
    model=build();
    return controls()+'<div class="evolution-columns">'+list()+detail()+'</div>'+
      '<p>Параллельные связи с одинаковой видимой подписью и направлением показаны группой. После пересборки базы номера записей могут использоваться повторно. Время снимков и импортированные решения не проверяются на подлинность.</p>';
  }

  function edit(kind){
    const e=model.current.groups.get(chosen);
    if(!e) return;
    if(log.length>=limit) return notice("Достигнут предел в 1000 решений.");
    pending={kind,key:chosen,stamp:identity(e)};
    const row=model.approved.get(chosen);
    const revoke=kind==="revoke";
    const dates=revoke?"":'<div class="desk-line"><label>Действует с<input type="date" id="evolution-from" value="'+(row?.[8]||"")+'"></label>'+
      '<label>По включительно<input type="date" id="evolution-until" value="'+(row?.[9]||"")+'"></label></div>'+
      '<p>Оставьте неизвестные даты пустыми. Эти границы не выводятся из снимков.</p>';
    box(revoke?"Снять подтверждение?":"Подтвердить связь?",'<div class="desk evolution"><b>'+esc(title(e))+'</b>'+
      '<small>'+e.versions.map(revision).join(" → ")+' · записей '+e.count+'</small>'+dates+
      '<label class="tick"><input id="evolution-ack" type="checkbox">Подтверждаю решение по этой группе связей</label>'+
      '<p class="err" role="alert" id="evolution-error"></p>'+btn("evolution-apply","Сохранить решение","check","primary")+'</div>');
  }
  function apply(){
    if(!pending||!dialog.open||!$("#evolution-ack")) return;
    const error=$("#evolution-error");
    if(!$("#evolution-ack").checked){error.textContent="Подтвердите решение.";return;}
    const start=$("#evolution-from")?.value||"",end=$("#evolution-until")?.value||"";
    if(!interval(start,end)||dialog.querySelector("input:invalid")){
      error.textContent="Проверьте даты. Конец периода должен быть не раньше начала.";return;
    }
    const row=[...pending.stamp,start,end,new Date().toISOString(),pending.kind];
    if(!valid(row)||log.length>=limit||!matches(model.current.groups.get(pending.key),row)){
      error.textContent="Подтверждение недоступно для этой версии.";return;
    }
    log.push(row);pending=null;dialog.close();render();
  }
  function action(act,id){
    if(view!=="evolution"||!model||state?.role!=="owner") return;
    if(act==="evolution-snapshots") return go("snapshots");
    if(act==="evolution-confirm") return edit("confirm");
    if(act==="evolution-revoke") return edit("revoke");
    if(act==="evolution-apply") return apply();
    if(act==="evolution-more") loaded+=batch;
    else if(act==="evolution-edge"&&model.filtered.includes(id)) chosen=id;
    else if(act==="evolution-focus"&&model.ids.has(id)){focus=id;loaded=batch;}
    else return;
    render();
    if(act==="evolution-edge") $("#evolution-detail")?.scrollIntoView({block:"nearest"});
    if(act==="evolution-more"){
      const list=$("#evolution-neighbours"),first=list.children[loaded-batch];
      if(first){ list.scrollTop=first.offsetTop;first.focus({preventScroll:true}); }
    }
  }
  function change(input){
    if(view!=="evolution"||state?.role!=="owner") return;
    const v=input.value;
    if(input.id==="evolution-node") focus=v;
    else if(input.id==="evolution-before") before=v;
    else if(input.id==="evolution-after") after=v;
    else if(input.id==="evolution-depth") depth=Number(v);
    else if(input.id==="evolution-direction") direction=v;
    else if(input.id==="evolution-scope") scope=v;
    else return;
    chosen="";loaded=batch;render();
  }
  function mount(){
    if(view!=="evolution") return;
    const active=$("#evolution-neighbours [aria-pressed=true]");
    if(active) active.closest("#evolution-neighbours").scrollTop=active.offsetTop;
  }
  return {panel,reset,mount,observe,change,action,pack,restore};
})();
