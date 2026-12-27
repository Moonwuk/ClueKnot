"use strict";

// Only anonymous operational metadata. Native audit events often lack call IDs.
const activity=(()=>{
  let report=null,errorsOnly=false,display=[];
  const status={no_error:"Без ошибки",error:"Ошибка",copy:"Копия",unknown:"Неизвестно",conflict:"Расхождение",deny:"Отказ",event:"Событие",retry:"Повтор"};
  const expected={ci_skipped:"incomplete",ci_empty:"empty",ci_failed:"failed"};
  const valid=s=>typeof s==="string"&&/^[a-zA-Z0-9._-]{1,80}$/.test(s);
  function reset(){report=null;display=[];errorsOnly=false;}
  function sample(){
    const rows=[];
    for(const model of ["A","B"]){
      for(const [scenario,answer] of Object.entries(expected)){
        const n=rows.length;
        rows.push({ts:new Date(Date.UTC(2026,0,10,12,n)).toISOString(),model,scenario,session_id:model,call_id:String(n),
          tool:"ci_summary",outcome:"no_error",answer:n===3?"empty":answer,duration_ms:50+n*13,
          observation:n%3===0?"saved_before":"returned_after",record:n%3===2?"other":"note"});
      }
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
      if(row.outcome===undefined&&valid(row.event)){
        events.push({at,tool:valid(row.tool)?row.tool:row.event,result:row.decision==="deny"?"deny":"event"});
        raw++;continue;
      }
      const {tool,session_id,call_id,outcome,duration_ms,model,scenario,answer,observation,record,retry_of}=row;
      if(![tool,session_id,call_id].every(valid)||!["no_error","error","unknown","copy"].includes(outcome)||
        [model,scenario,answer,record,retry_of].some(x=>x!==undefined&&!valid(x))||
        (duration_ms!==undefined&&(!Number.isFinite(duration_ms)||duration_ms<0||duration_ms>86400000))||
        ((observation!==undefined||record!==undefined)&&(!["saved_before","returned_after"].includes(observation)||!record))) throw Error();
      if(outcome==="copy"){copies++;continue;}
      const id=session_id+":"+call_id;
      const data={at,tool,result:outcome,duration_ms,model,scenario,answer,observation,record,retry_of,session_id,call_id};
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
      events.push({at,result,tool,duration_ms,retry});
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
    report={demo,events,usage,ms,models,copies,raw,conflicts,retries,errors,calls,repeated,restored,saved:before.size};
    errorsOnly=false;
  }
  function panel(){
    const start='<section class="panel pad desk"><h2>Локальная статистика</h2><p>Загрузите обезличенный JSON или JSONL. Файл до 32 МБ обрабатывается в этой вкладке. События аудита без пары идентификаторов показаны отдельно от вызовов.</p>'+
      '<div class="desk-line"><input id="activity-file" type="file" aria-label="Журнал операций" accept=".json,.jsonl">'+btn("activity-demo","Пример CI")+btn("activity-template","Шаблон JSON")+(report?btn("activity-clear","Очистить"):"")+'</div></section>';
    if(!report) return start;
    const r=report;
    display=r.events.filter(e=>!errorsOnly||["error","deny","conflict"].includes(e.result));
    const top=[...r.usage].sort((a,b)=>b[1].n-a[1].n).map(([name,v])=>'<b>'+esc(name)+'</b> · '+num(v.n)+' вызовов · '+num(v.errors)+' ошибок');
    const comparisons=[...r.models].map(([model,results])=>'<b>'+esc(model)+'</b> · '+Object.keys(expected).map(k=>{
      const score=results.get(k);
      return k+" "+(score?score.join("/"):"нет данных");
    }).join(" · "));
    return start+'<section class="panel pad desk" id="operations"><h2>'+(r.demo?"Синтетический пример CI":"Данные из файла")+'</h2>'+
      workspace.stats([["уникальных вызовов",num(r.calls)],["ошибок",r.errors],["повторных попыток",r.retries],["копий",r.copies],
        ["p95, мс",r.ms.length?num(r.ms[Math.ceil(r.ms.length*.95)-1]):"—"]])+
      '<p>Повторных строк · '+r.repeated+' / конфликтов · '+r.conflicts+' / событий аудита · '+r.raw+'. Время известно для '+r.ms.length+' вызовов. Повторная попытка требует явной ссылки на более ранний вызов. Конфликты исключены из сводки.</p>'+
      workspace.details("Использование инструментов · "+top.length,workspace.rowsOf(top))+
      '<h2>Возврат контекста</h2><p>'+(r.saved?"Повторно отмечены "+r.restored+" из "+r.saved+". Без отметки о возврате · "+(r.saved-r.restored)+". Пропуск отметки сам по себе не доказывает потерю данных.":"Нет отметок о сохранении до смены контекста.")+'</p>'+
      '<h2>Модели на задачах CI</h2><p>Правильные ответы из всех попыток по каждому сценарию. Сравнивайте совпадающие сценарии. Внешние модели не вызываются.</p><div class="desk-list">'+workspace.rowsOf(comparisons)+'</div></section>'+
      '<section class="panel pad desk"><div class="desk-line"><h2>Хронология · '+num(display.length)+'</h2>'+btn("activity-filter",errorsOnly?"Все строки":"Ошибки и отказы")+'</div>'+
      '<div role="list" aria-label="Операции по времени UTC" id="activity-list" class="window-list" tabindex="0"></div></section>';
  }
  function mount(){
    workspace.windowed($("#activity-list"),display,e=>'<small>'+date(e.at)+' UTC</small><b title="'+esc(e.tool)+'">'+esc(e.tool)+'</b>'+
      '<span>'+status[e.result]+(e.retry?" · повтор":"")+'</span><span>'+(e.duration_ms===undefined?"—":num(e.duration_ms)+" мс")+'</span>');
  }
  function action(act){
    if(view!=="activity") return;
    if(act==="activity-template") return workspace.save(sample(),"clueknot-ci-synthetic");
    if(act==="activity-clear"||act==="activity-demo") workspace.cancel("activity-file");
    if(act==="activity-demo") analyze(sample(),true);
    if(act==="activity-clear") reset();
    if(act==="activity-filter") errorsOnly=!errorsOnly;
    render();
  }
  function change(input){
    if(view==="activity"&&input.id==="activity-file") return workspace.read(input,analyze,33554432,raw=>
      raw.trimStart().startsWith("[")?JSON.parse(raw):raw.trim().split(/\r?\n/).map(line=>JSON.parse(line)));
  }
  return {panel,reset,mount,change,action};
})();
