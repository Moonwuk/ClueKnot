"use strict";

// Offline CI comparisons. Only the installed dataset supplies expected answers.
// A run is one attempt. Repeated attempts must have different run IDs.
const lab=(()=>{
  const format="clueknot.ci-lab.1", evaluator="coverage-result/v1";
  const decisions={none:"Без оценки",accept:"Принимаю",reject:"Отклоняю",review:"Перепроверить"};
  const coverage={partial:"Частично",complete:"Полностью",empty:"Пусто",unavailable:"Недоступно"};
  const results={passed:"Успех",failed:"Ошибка",unknown:"Неизвестно"};
  const deltas={missing:"Без пары",improved:"Лучше",regressed:"Регрессия",correct:"Оба верны",wrong:"Обе ошибки"};
  const titles=["Все задания выполняются","Два завершены","Четыре завершены","Пять завершены",
    "Шесть завершены","Семь завершены","Все прошли","Пустой ответ","Тайм-аут",
    "Есть ещё страница","Строка отсутствует","Повтор строки","Пропуск задания","Отмена задания",
    "Ошибка до окончания","Ошибка в конце"];
  let runs=[],subset=[],left=0,right=1,filter="all";
  function reset(){
    runs=[];subset=[];left=0;right=1;filter="all";
  }
  const tasks=()=>state.lab.cases.filter(c=>!subset.length||subset.includes(c.id));
  const tagRun=r=>r.id+" · "+r.model+" · "+r.revision+(r.synthetic?" · пример":"");
  const matches=(a,b)=>a.coverage===b.coverage&&a.result===b.result;
  const outcome=a=>a?coverage[a.coverage]+" · "+results[a.result]:"Нет ответа";
  const valid=s=>typeof s==="string"&&/^[A-Za-z0-9][A-Za-z0-9._+/-]{0,79}$/.test(s);
  function fields(row,keys){
    if(!row||typeof row!=="object"||Array.isArray(row)||Object.keys(row).some(k=>!keys.includes(k))) throw Error();
  }
  function loadRuns(data){
    fields(data,["format","version","fingerprint","evaluator","cases","runs"]);
    const ids=data.cases;
    if(data.format!==format||data.version!==state.lab.version||data.fingerprint!==state.lab.fingerprint||
       data.evaluator!==evaluator||!Array.isArray(ids)||!ids.length||ids.length>state.lab.cases.length||
       !ids.every((id,i)=>Number.isInteger(id)&&id>0&&id<=state.lab.cases.length&&(!i||id>ids[i-1]))||
       (runs.length&&ids.join()!==subset.join())||!Array.isArray(data.runs)||!data.runs.length||
       data.runs.length+runs.length>24) throw Error();
    const seen=new Set(runs.map(r=>r.id));
    const validated=data.runs.map(r=>{
      fields(r,["id","model","revision","answers","synthetic"]);
      if(![r.id,r.model,r.revision].every(valid)||seen.has(r.id)||!Array.isArray(r.answers)||
         r.answers.length>ids.length||typeof r.synthetic!=="boolean") throw Error();
      seen.add(r.id);
      const answered=new Set();
      const answers=r.answers.map(a=>{
        fields(a,["id","coverage","result","review"]);
        if(!ids.includes(a.id)||answered.has(a.id)||typeof a.coverage!=="string"||!Object.hasOwn(coverage,a.coverage)||
          typeof a.result!=="string"||!Object.hasOwn(results,a.result)||
          (a.review!==undefined&&(typeof a.review!=="string"||!Object.hasOwn(decisions,a.review)))) throw Error();
        answered.add(a.id);
        return {...a,review:a.review||"none"};
      });
      return {...r,answers};
    });
    runs.push(...validated);
    subset=ids;right=runs.length-1;filter="all";
  }
  function envelope(list,ids=tasks().map(t=>t.id)){
    return {format,version:state.lab.version,fingerprint:state.lab.fingerprint,evaluator,cases:ids,runs:list};
  }
  function example(){
    const a=tasks().map(({id,gold})=>({id,...gold}));
    const b=a.filter(x=>x.id!==14).map(x=>({...x}));
    Object.assign(a[12],{coverage:"empty"});
    Object.assign(a[14],{result:"passed"});
    Object.assign(b[9],{coverage:"complete",result:"passed"});
    loadRuns(envelope([
      {id:"baseline",model:"model-A",revision:"demo-1",synthetic:true,answers:a},
      {id:"candidate",model:"model-B",revision:"demo-2",synthetic:true,answers:b},
    ]));
  }
  const lookup=(i,id)=>runs[i]?.answers.find(a=>a.id===id);
  function score(run){
    const summary={answered:0,correct:0,partial:0,false_empty:0,false_pass:0,reviewed:0,needs_review:0};
    for(const {id,gold} of tasks()){
      const a=lookup(run,id);
      if(!a) continue;
      summary.answered++;
      if(matches(a,gold)) summary.correct++;
      if(a.review==="accept"||a.review==="reject") summary.reviewed++;
      if(a.review==="review") summary.needs_review++;
      if(gold.coverage!=="partial") continue;
      summary.partial++;
      if(a.coverage==="empty") summary.false_empty++;
      if(a.result==="passed") summary.false_pass++;
    }
    return summary;
  }
  function compare({id,gold}){
    const a=lookup(left,id), b=lookup(right,id);
    if(!a||!b) return "missing";
    if(matches(a,gold)) return matches(b,gold)?"correct":"regressed";
    return matches(b,gold)?"improved":"wrong";
  }
  function report(){
    const pairs=tasks().map(t=>({id:t.id,gold:t.gold,baseline:lookup(left,t.id)||null,
      candidate:lookup(right,t.id)||null,change:compare(t)}));
    const changes=Object.fromEntries(Object.keys(deltas).map(k=>[k,pairs.filter(p=>p.change===k).map(p=>p.id)]));
    const describe=i=>({id:runs[i].id,model:runs[i].model,revision:runs[i].revision,synthetic:runs[i].synthetic,score:score(i)});
    return {format:"clueknot.ci-report.1",version:state.lab.version,fingerprint:state.lab.fingerprint,evaluator,
      baseline:describe(left),candidate:describe(right),changes,pairs};
  }
  function column(i,label){
    const s=score(i);
    const ratio=(n,total)=>total?n+" / "+total:"—";
    return '<div class="lab-run"><label>'+label+'<select id="lab-'+(i===left?"base":"next")+'">'+
      runs.map((r,j)=>opt(j,tagRun(r),i)).join("")+'</select></label>'+
      '<div class="lab-score"><b>'+ratio(s.correct,s.answered)+'</b> верных ответов</div>'+
      '<small>Получено '+s.answered+' из '+subset.length+' · оценено вручную '+s.reviewed+' · перепроверить '+s.needs_review+'</small>'+
      '<div class="lab-errors"><span>Ложная пустота <b>'+ratio(s.false_empty,s.partial)+'</b></span>'+
      '<span>Ложный успех <b>'+ratio(s.false_pass,s.partial)+'</b></span></div></div>';
  }
  function answer(i,t){
    const a=lookup(i,t.id);
    const label=i===left?"База":"Сравнение";
    return '<div class="lab-answer"><small>'+label+'</small><b class="'+(!a?"muted":matches(a,t.gold)?"lab-good":"lab-bad")+'">'+
      outcome(a)+'</b>'+(a?'<select id="lab-review-'+i+'-'+t.id+'" aria-label="Оценка · '+label+' · '+t.id+'">'+
        Object.entries(decisions).map(([v,text])=>opt(v,text,a.review)).join("")+'</select>':"")+'</div>';
  }
  function task(t){
    const both=runs.length>1, k=compare(t);
    const jobs=t.input.jobs.map(([name,s])=>'<div>'+esc(name)+' · '+esc(s)+'</div>').join("");
    return '<article class="lab-task" id="lab-case-'+t.id+'"><div><b>'+t.id+'. '+titles[t.id-1]+'</b>'+
      '<small>Эталон · '+outcome(t.gold)+'</small><details><summary>Входные данные</summary>'+
      '<small>Источник · '+esc(t.input.fetch)+' · ещё страницы · '+(t.input.next_page?"да":"нет")+'</small>'+
      jobs+'</details></div>'+(runs.length?answer(left,t):"")+
      (both?answer(right,t)+'<span class="lab-change '+k+'">'+deltas[k]+'</span>':"")+'</article>';
  }
  function panel(){
    if(!state.lab) return empty("Набор CI недоступен.");
    const both=runs.length>1;
    const start='<section class="panel pad desk lab"><div class="phead"><h2>Проверка ответов по CI</h2><small>'+
      esc(state.lab.version)+" · "+esc(state.lab.fingerprint.slice(0,12))+'</small></div>'+
      '<p>Загрузите обезличенные ответы двух прогонов или откройте синтетический пример. Модели не вызываются. Верный ответ должен точно определить и полноту проверки, и результат.</p>'+
      '<div class="desk-line">'+(runs.length?btn("lab-save","Сохранить с оценками","snapshots","primary"):
        btn("lab-example","Показать пример","pulse","primary"))+
      btn("lab-input","Задания без ответов")+btn("lab-template","Шаблон ответов")+
      workspace.file("lab-file","Добавить JSON")+(runs.length?btn("lab-clear","Очистить"):"")+'</div>'+
      '<small>До 24 прогонов, файл до 1 МиБ. Сохраните оценки до выхода. Импортируйте сохранённый файл в пустую вкладку.</small></section>';
    let comparison="";
    if(runs.length){
      comparison='<section class="panel pad desk lab"><h2>Прогоны · '+runs.length+'</h2><div class="lab-runs">'+
        column(left,"Базовый")+(both?column(right,"Сравниваемый"):"")+'</div>'+
        '<p>Знаменатель двух метрик ошибок — число ответов на задания с частичной проверкой. Метрики могут пересекаться. Пропуски вынесены отдельно. Оценка владельца не меняет эталон.</p>';
      if(both){
        const {changes}=report();
        comparison+=workspace.stats([["общих заданий",subset.length-changes.missing.length],["регрессий",changes.regressed.length],
          ["улучшений",changes.improved.length],["без пары",changes.missing.length]])+
          '<div class="desk-line">'+btn("lab-report","Скачать отчёт")+
          (changes.regressed.length?btn("lab-repeat","Задания с регрессиями"):"")+
          '<label>Показать<select id="lab-filter">'+opt("all","Все задания",filter)+Object.entries(deltas).map(([k,v])=>opt(k,v,filter)).join("")+'</select></label></div>';
      }else comparison+='<p>Добавьте второй прогон для сравнения по заданиям.</p>';
      comparison+='</section>';
    }
    const shown=tasks().filter(t=>filter==="all"||compare(t)===filter);
    return start+comparison+'<section class="panel pad desk lab"><h2>Сценарии · '+shown.length+' из '+tasks().length+'</h2>'+
      (shown.map(task).join("")||empty("Нет заданий по выбранному условию."))+'</section>';
  }
  function action(act){
    if(view!=="lab"||!state.lab) return;
    if(act==="lab-input"||act==="lab-repeat"){
      const cases=tasks().filter(t=>act==="lab-input"||compare(t)==="regressed").map(({id,input})=>({id,input}));
      return workspace.save({format:"clueknot.ci-inputs.1",version:state.lab.version,fingerprint:state.lab.fingerprint,evaluator,cases},"clueknot-ci-tasks");
    }
    if(act==="lab-template") return workspace.save(envelope([{id:"run-1",model:"model-A",revision:"commit-A",synthetic:false,answers:[]}]),"clueknot-ci-answers");
    if(act==="lab-report"&&runs.length>1) return workspace.save(report(),"clueknot-ci-report");
    if(act==="lab-save"&&runs.length) return workspace.save(envelope(runs),"clueknot-ci-reviews");
    workspace.cancel("lab-file");
    if(act==="lab-example"&&!runs.length) example();
    if(act==="lab-clear") reset();
    render();
  }
  function change(input){
    if(view!=="lab"||!state.lab) return;
    if(input.id==="lab-file") return workspace.read(input,loadRuns,1048576);
    if(input.id==="lab-filter") filter=input.value;
    if(input.id==="lab-base"){
      if(Number(input.value)===right) right=left;
      left=Number(input.value);
    }
    if(input.id==="lab-next"){
      if(Number(input.value)===left) left=right;
      right=Number(input.value);
    }
    const pick=input.id.match(/^lab-review-(\d+)-(\d+)$/);
    if(pick){
      const a=lookup(Number(pick[1]),Number(pick[2]));
      if(a&&Object.hasOwn(decisions,input.value)) a.review=input.value;
    }
    const opened=[...document.querySelectorAll(".lab-task details[open]")].map(d=>d.closest("article").id);
    render();
    for(const id of opened) $("#"+id+" details")?.setAttribute("open","");
    $("#"+input.id)?.focus({preventScroll:true});
  }
  return {panel,reset,mount(){},change,action};
})();
