"use strict";

// Only anonymous operational metadata. Native audit events often lack call IDs.
const activity=(()=>{
  let report=null,errorsOnly=false,display=[];
  let source="all",traceIndex=0,tree=null;
  const status={no_error:"Без ошибки",error:"Ошибка",copy:"Копия",unknown:"Неизвестно",conflict:"Расхождение",deny:"Отказ",event:"Событие",retry:"Повтор"};
  const expected={ci_skipped:"incomplete",ci_empty:"empty",ci_failed:"failed"};
  const valid=s=>typeof s==="string"&&/^[a-zA-Z0-9._-]{1,80}$/.test(s);
  function reset(){report=null;display=[];errorsOnly=false;source="all";traceIndex=0;tree=null;}
  function sample(){
    const rows=[];
    for(const model of ["A","B"]){
      for(const [scenario,answer] of Object.entries(expected)){
        const n=rows.length;
        rows.push({ts:new Date(Date.UTC(2026,0,10,12,n)).toISOString(),model,scenario,session_id:model,call_id:String(n),
          tool:"ci_summary",outcome:"no_error",answer:n===3?"empty":answer,duration_ms:[100,55,45,89,102,115][n],
          observation:n%3===0?"saved_before":"returned_after",record:n%3===2?"other":"note"});
      }
    }
    // Trace IDs are opaque aliases in this synthetic example.
    rows[0].trace_id=rows[1].trace_id=rows[2].trace_id="ci-A";
    rows[0].span_id="summary";
    for(const i of [1,2]){
      rows[i].span_id="stage"+i;rows[i].parent_id="summary";
      rows[i].ts=new Date(Date.parse(rows[0].ts)+i*8).toISOString();
    }
    rows.push({...rows[0],outcome:"copy"});
    rows.push({ts:"2026-01-10T12:06:00Z",session_id:"A",call_id:"6",outcome:"error",tool:"read_log"});
    rows.push({ts:"2026-01-10T12:07:00Z",session_id:"A",call_id:"7",outcome:"no_error",tool:"read_log",retry_of:"6"});
    return rows;
  }
  function analyze(input,demo=false){
    if(!Array.isArray(input)||input.length>100000) throw Error();
    const pairs=new Map(),events=[],models=new Map(),before=new Map(),after=new Map(),usage=new Map(),ms=[];
    let copies=0,repeated=0,raw=0,conflicts=0,errors=0,retries=0,calls=0;
    for(const row of input){
      if(!row||typeof row.ts!=="string"||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,3})?Z$/.test(row.ts)||!Number.isFinite(Date.parse(row.ts))) throw Error();
      const at=new Date(row.ts).toISOString();
      if(at.slice(0,19)!==row.ts.slice(0,19)) throw Error();
      const {trace_id,span_id,parent_id,duration_ms}=row;
      if([trace_id,span_id].some(v=>v!==undefined&&!valid(v))||
        (parent_id!==undefined&&parent_id!==""&&!valid(parent_id))||
        (duration_ms!==undefined&&(!Number.isFinite(duration_ms)||duration_ms<0||duration_ms>86400000))) throw Error();
      if(row.outcome===undefined&&valid(row.event)){
        events.push({at,trace_id,span_id,parent_id,duration_ms,audit:true,tool:valid(row.tool)?row.tool:row.event,result:row.decision==="deny"?"deny":"event"});
        raw++;continue;
      }
      const {tool,session_id,call_id,outcome,model,scenario,answer,observation,record,retry_of}=row;
      if(![tool,session_id,call_id].every(valid)||!["no_error","error","unknown","copy"].includes(outcome)||
        [model,scenario,answer,record,retry_of].some(x=>x!==undefined&&!valid(x))||
        ((observation!==undefined||record!==undefined)&&(!["saved_before","returned_after"].includes(observation)||!record))) throw Error();
      if(outcome==="copy"){copies++;continue;}
      const id=session_id+":"+call_id;
      const data={at,trace_id,span_id,parent_id,tool,result:outcome,duration_ms,model,scenario,answer,observation,record,retry_of,session_id,call_id};
      const prev=pairs.get(id);
      if(!prev) pairs.set(id,data);
      else{
        repeated++;
        if(JSON.stringify({...prev,at})!==JSON.stringify(data)) prev.result="conflict";
        if(at<prev.at) prev.at=at;
      }
    }
    for(const row of pairs.values()){
      const {result,tool,at,duration_ms,model,scenario,answer,retry_of,session_id,observation,record}=row;
      if(result==="conflict"){conflicts++; events.push({at,result,tool:"—"});continue;}
      calls++;
      errors+=Number(result==="error");
      const prev=pairs.get(session_id+":"+retry_of);
      const retry=!!retry_of&&prev&&prev.tool===tool&&prev.result!=="conflict"&&prev.at<at;
      if(retry) retries++;
      if(duration_ms!==undefined) ms.push(duration_ms);
      events.push({at,result,tool,duration_ms,retry,brokenRetry:!!retry_of&&!retry,
        trace_id:row.trace_id,span_id:row.span_id,parent_id:row.parent_id});
      const agg=usage.get(tool)||{n:0,errors:0};
      agg.n++;if(result==="error") agg.errors++;
      usage.set(tool,agg);
      if(result==="no_error"&&observation){
        const id=session_id+":"+record;
        if(observation==="saved_before"&&(!before.has(id)||before.get(id)>at)) before.set(id,at);
        if(observation==="returned_after"&&(!after.has(id)||after.get(id)<at)) after.set(id,at);
      }
      if(model&&Object.hasOwn(expected,scenario)){
        if(!models.has(model)) models.set(model,new Map());
        const entry=models.get(model), score=entry.get(scenario)||[0,0];
        score[1]++; if(result==="no_error"&&expected[scenario]===answer) score[0]++;
        entry.set(scenario,score);
      }
    }
    const restored=[...before].filter(([id,at])=>after.has(id)&&after.get(id)>at).length;
    events.sort((a,b)=>a.at.localeCompare(b.at));ms.sort((a,b)=>a-b);
    const traces=new Map();
    let incomplete=0,unlinked=0,brokenRetries=0;
    for(const e of events){
      if(e.brokenRetry) brokenRetries++;
      if(!e.trace_id||!e.span_id){
        if(e.trace_id||e.span_id||e.parent_id) incomplete++;else unlinked++;
        continue;
      }
      if(!traces.has(e.trace_id)) traces.set(e.trace_id,{index:traces.size,id:e.trace_id,events:[]});
      const trace=traces.get(e.trace_id);
      e.trace=trace.index;
      trace.events.push(e);
    }
    report={traces:[...traces.values()],incomplete,unlinked,brokenRetries,demo,events,usage,ms,models,copies,raw,conflicts,retries,errors,calls,repeated,restored,saved:before.size};
    traceIndex=0;tree=null;errorsOnly=false;
    source=calls?"all":"import";
  }

  // A trace is identified explicitly. Session order and journal timestamps never add edges.
  function traceTree(trace){
    const byId=new Map(),items=trace.events.map(e=>({e,start:Date.parse(e.at),children:[],issues:[]}));
    let covered=0,end=-Infinity,timed=0,broken=0;
    for(const n of items){
      const {span_id,duration_ms}=n.e;
      byId.set(span_id,byId.has(span_id)?null:n);
      if(duration_ms===undefined) continue;
      timed++;
      // Intervals are sorted. Compute their union even for incomplete or nested traces.
      n.end=n.start+duration_ms;
      covered+=Math.max(0,n.end-Math.max(n.start,end));
      end=Math.max(n.end,end);
    }
    for(const n of items){
      const {parent_id,span_id,brokenRetry}=n.e;
      if(brokenRetry) n.issues.push("повтор без исходного вызова");
      if(!byId.get(span_id)){n.issues.push("повтор ID этапа");continue;}
      if(!parent_id) continue;
      const p=byId.get(parent_id);
      if(p) n.parent=p;
      else n.issues.push(p===null?"неоднозначный родитель":"нет родителя");
    }
    // Cut cyclic edges only. Avoid recursion for long, untrusted chains.
    for(const n of items){
      if(n.done) continue;
      let p=n;
      const chain=[];
      while(p&&!p.done&&p.offset===undefined){
        p.offset=chain.length;
        chain.push(p);p=p.parent;
      }
      if(p&&!p.done) for(const member of chain.slice(p.offset)){
        member.issues.push("цикл");member.parent=null;
      }
      for(const member of chain) member.done=true;
    }
    const roots=[];
    for(const n of items){
      if(n.parent){
        n.parent.children.push(n);
        if(n.start<n.parent.start) n.issues.push("начало раньше родителя");
      }else roots.push(n);
      if(n.issues.length) broken++;
    }
    // Only overlap between siblings counts. Nested calls alone do not prove concurrency.
    for(const parent of items){
      let last=null;
      for(const child of parent.children){
        if(!child.e.duration_ms) continue;
        if(last&&child.start<last.end) last.parallel=child.parallel=true;
        if(!last||last.end<child.end) last=child;
      }
    }
    const rows=[],stack=roots.reverse();
    while(stack.length){
      const n=stack.pop();
      n.depth=n.parent?n.parent.depth+1:0;
      n.index=rows.length;
      rows.push(n);
      for(let i=n.children.length-1;i>=0;i--) stack.push(n.children[i]);
    }
    return {rows,broken,covered:timed?num(covered):"—",timed,parallel:rows.filter(n=>n.parallel).length};
  }
  function tracePanel(r){
    const trace=r.traces[traceIndex];
    const blurb='<p>Без разметки · '+num(r.unlinked)+' / неполные идентификаторы · '+num(r.incomplete)+
      ' / повторы без исходного вызова · '+num(r.brokenRetries)+'. По близости времени связи не создаются.</p>';
    if(!trace) return '<section id="activity-traces" class="panel pad desk"><h2>Дерево операций</h2>'+blurb+
      '<small>Для дерева нужны trace_id и span_id. У вложенного этапа укажите parent_id.</small></section>';
    tree=traceTree(trace);
    return '<section id="activity-traces" class="panel pad desk"><div class="desk-line"><h2>Дерево операций</h2>'+
      '<span class="spacer"></span>'+(traceIndex?btn("activity-prev","Назад"):"")+
      '<label>Трасса из '+num(r.traces.length)+'<input type="number" id="activity-index" value="'+(traceIndex+1)+'" min="1" max="'+r.traces.length+'"></label>'+
      (traceIndex+1<r.traces.length?btn("activity-next","Далее"):"")+'</div>'+
      '<div class="desk-line"><b>'+esc(trace.id)+'</b><small>Измерено · '+tree.timed+' из '+tree.rows.length+'</small></div>'+
      workspace.stats([["занято, мс",tree.covered],["этапов",tree.rows.length],["с пересечением",tree.parallel],["с замечаниями",tree.broken]])+
      '<small>Время занятости учитывает пересечение измеренных интервалов один раз. Параллельность отмечена между этапами с общим родителем. Нажмите номер этапа для подробностей.</small>'+
      '<div id="activity-tree" role="list" aria-label="Этапы трассы" class="window-list" tabindex="0"></div>'+blurb+'</section>';
  }
  function treeRow({e,depth,issues,parallel,index}){
    const label=e.span_id+(e.parent_id?" ← "+e.parent_id:"");
    const flags=issues.concat(parallel?["параллельно"]:[],e.retry?["повтор"]:[],[status[e.result]]).join(" · ");
    const indent=depth?"  ".repeat(Math.min(depth,6))+"↳ ":"";
    return '<b title="'+esc(label)+'">'+indent+workspace.choose("activity-detail",index,e.span_id)+'</b><span title="'+esc(e.tool)+'">'+esc(e.tool)+'</span>'+
      '<span class="'+(issues.length?"activity-issue":"")+'" title="'+esc(flags)+'">'+esc(flags)+'</span>'+
      '<small>'+elapsed(e.duration_ms)+'</small>';
  }
  const elapsed=t=>Number.isFinite(t)?num(t)+" мс":"—";
  function counters(){
    const data=state.usage;
    let summary;
    if(data?.status==="empty") summary="<p>Источник доступен. В нём пока нет данных.</p>";
    else if(data?.status==="available"&&data.rows?.length){
      const top=data.rows.slice().sort((a,b)=>b.calls-a.calls);
      const rows=top.map(row=>'<article class="desk-line"><b>'+esc(row.tool)+'</b><span class="spacer"></span>'+
        '<span>'+num(row.calls)+' вызовов</span><span>'+num(row.errors)+' ошибок</span><small>'+elapsed(row.elapsed_ms)+'</small></article>');
      summary='<p>Сортировка по частоте. Время накоплено по вызовам, включая одновременные. Импортированные события в эти счётчики не входят.</p>'+
        '<div class="desk-list">'+rows.join("")+'</div>';
    }else summary="<p>Счётчики недоступны. О частоте использования судить пока нельзя.</p>";
    return '<section id="activity-usage" class="panel pad desk"><h2>Счётчики ClueKnot</h2>'+summary+'</section>';
  }
  const clock=e=>e.at?date(e.at)+(e.at[19]==="."?e.at.slice(19,23):"")+" UTC":"Без даты";
  function timeline(r){
    const local=journal.events||[];
    const imported=r?.events||[];
    display=[];
    if(source!=="journal") display=imported.filter(e=>source!=="audit"||e.audit);
    if(source==="all"||source==="journal"){
      const records=local.map(e=>({at:e.at?new Date(e.at).toISOString():"",node:e.node,kind:e.kind,n:e.n,state:e.state}));
      display=display.concat(records).sort((a,b)=>a.at===b.at?0:(a.at||"~")<(b.at||"~")?-1:1);
    }
    if(errorsOnly) display=display.filter(e=>["error","deny","conflict"].includes(e.result)||e.brokenRetry);
    const filter=r?'<select id="activity-source" aria-label="События хронологии">'+
      opt("all","Журнал и импорт",source)+opt("journal","Только журнал",source)+opt("import","Только импорт",source)+opt("audit","Аудит из импорта",source)+'</select>'+
      btn("activity-filter",errorsOnly?"Все строки":"Ошибки и отказы"):"";
    return '<section class="panel pad desk"><div class="desk-line"><h2>Хронология · '+num(display.length)+'</h2>'+filter+'</div>'+
      '<p>Журнал · '+num(local.length)+' ('+(words[journal.coverage]||"нет данных")+'). '+(r?(r.demo?"Пример":"Файл")+' · '+num(imported.length)+'. ':"")+
      'Одинаковое время не доказывает связь.</p>'+
      '<div role="list" aria-label="События по времени UTC" id="'+(r?"activity-list":"activity-journal-list")+'" class="window-list activity-timeline" tabindex="0"></div></section>';
  }
  function eventRow(e){
    const origin=e.node?"Журнал":e.audit?"Аудит":report.demo?"Пример":"Файл";
    const name=e.node?words[e.kind]+(e.n?" · v"+e.n:""):e.tool;
    const label=e.node?(words[e.state]||"—"):status[e.result]+(e.retry?" · повтор":e.brokenRetry?" · повтор без пары":"");
    const action=e.node?jump(e.node,"choose"):e.trace!==undefined?workspace.choose("activity-trace",e.trace,"Трасса "+(e.trace+1)):elapsed(e.duration_ms);
    return '<small title="'+clock(e)+'">'+clock(e)+'</small><b title="'+esc(name)+'">'+esc(name)+'</b>'+
      '<span title="'+esc(label)+'"><i class="activity-origin">'+origin+'</i> '+esc(label)+'</span><span>'+action+'</span>';
  }

  function panel(){
    const start='<section class="panel pad desk"><h2>Локальная статистика</h2><p>Загрузите обезличенный JSON или JSONL. Файл до 32 МБ обрабатывается в этой вкладке. События аудита без пары идентификаторов показаны отдельно от вызовов.</p>'+
      '<div class="desk-line"><input id="activity-file" type="file" aria-label="Журнал операций" accept=".json,.jsonl">'+btn("activity-demo","Пример CI")+btn("activity-template","Шаблон JSON")+(options.includes("lab")?btn("lab","Лаборатория CI"):"")+(report?btn("activity-clear","Очистить"):"")+'</div></section>';
    if(!report) return start+timeline(null)+counters();
    const r=report;
    const top=[...r.usage].sort((a,b)=>b[1].n-a[1].n).slice(0,200).map(([name,v])=>'<b>'+esc(name)+'</b> · '+num(v.n)+' вызовов · '+num(v.errors)+' ошибок');
    const comparisons=[...r.models].slice(0,200).map(([model,results])=>'<b>'+esc(model)+'</b> · '+Object.keys(expected).map(k=>{
      const score=results.get(k);
      return k+" "+(score?score.join("/"):"нет данных");
    }).join(" · "));
    return start+'<section class="panel pad desk" id="operations"><h2>'+(r.demo?"Синтетический пример CI":"Данные из файла")+'</h2>'+
      workspace.stats([["уникальных вызовов",num(r.calls)],["ошибок",r.errors],["повторных попыток",r.retries],["копий",r.copies],
        ["p95, мс",r.ms.length?num(r.ms[Math.ceil(r.ms.length*.95)-1]):"—"]])+
      '<p>Повторных строк · '+r.repeated+' / конфликтов · '+r.conflicts+' / событий аудита · '+r.raw+'. Время известно для '+r.ms.length+' вызовов. Повторная попытка требует явной ссылки на более ранний вызов. Конфликты исключены из сводки.</p>'+
      workspace.details("Инструменты в сводке · "+top.length+" из "+r.usage.size,workspace.rowsOf(top))+
      '<h2>Возврат контекста</h2><p>'+(r.saved?"Повторно отмечены "+r.restored+" из "+r.saved+". Без отметки о возврате · "+(r.saved-r.restored)+". Пропуск отметки сам по себе не доказывает потерю данных.":"Нет отметок о сохранении до смены контекста.")+'</p>'+
      '<h2>Модели на задачах CI</h2><p>Правильные ответы из всех попыток по каждому сценарию. Сравнивайте совпадающие сценарии. Внешние модели не вызываются. Показано до 200 моделей.</p><div class="desk-list">'+workspace.rowsOf(comparisons)+'</div></section>'+
      timeline(r)+tracePanel(r)+counters();
  }
  function mount(){
    if(view!=="activity") return;
    workspace.windowed($(report?"#activity-list":"#activity-journal-list"),display,eventRow);
    if(tree) workspace.windowed($("#activity-tree"),tree.rows,treeRow);
  }
  function detail(index){
    const row=tree?.rows[index];
    if(!row) return;
    const {e,parent,issues,depth,parallel}=row;
    const lines=[
      ["Трасса",e.trace_id],["Этап",e.span_id],["Родитель в файле",e.parent_id||"не указан"],
      ["Инструмент или событие",e.tool],["Источник",e.audit?"Аудит":report.demo?"Пример":"Файл"],
      ["Начало",clock(e)],["Длительность",elapsed(e.duration_ms)],["Уровень",depth+1],
      ["Итог",status[e.result]+(e.retry?" · повтор":"")],["Замечания",issues.join(" · ")||"нет"]
    ];
    if(parallel) lines.push(["Пересечение","с дочерним этапом того же родителя"]);
    box("Этап трассы",'<dl class="activity-card">'+lines.map(([k,v])=>'<dt>'+k+'</dt><dd>'+esc(v)+'</dd>').join("")+'</dl>'+
      (parent?workspace.choose("activity-detail",parent.index,"К родителю"):""));
  }
  function select(index){
    if(!Number.isInteger(index)||!report?.traces[index]) return;
    traceIndex=index;render();
    $("#activity-traces")?.scrollIntoView({block:"start"});
  }
  function action(act,id){
    if(view!=="activity") return;
    if(act==="activity-detail") return detail(Number(id));
    if(act==="activity-trace") return select(Number(id));
    if(act==="activity-prev") return select(traceIndex-1);
    if(act==="activity-next") return select(traceIndex+1);
    if(act==="activity-template") return workspace.save(sample(),"clueknot-ci-synthetic");
    if(act==="activity-clear"||act==="activity-demo") workspace.cancel("activity-file");
    if(act==="activity-demo") analyze(sample(),true);
    if(act==="activity-clear") reset();
    if(act==="activity-filter") errorsOnly=!errorsOnly;
    render();
  }
  function change(input){
    if(view!=="activity") return;
    if(input.id==="activity-index") return select(Number(input.value)-1);
    if(input.id==="activity-source"){
      source=input.value;errorsOnly=false;render();return;
    }
    if(input.id==="activity-file") return workspace.read(input,analyze,33554432,raw=>
      raw.trimStart().startsWith("[")?JSON.parse(raw):raw.trim().split(/\r?\n/).map(line=>JSON.parse(line)));
  }
  return {panel,reset,mount,change,action};
})();
