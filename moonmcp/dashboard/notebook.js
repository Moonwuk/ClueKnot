"use strict";

const notebook=(()=>{
  let labels=new Map(),peers=new Map(),days=90,filter="",onlyOld=false;
  const types={"":"Без пометки",fact:"Факт",assumption:"Предположение",decision:"Решение"};
  const clients=["Hermes","OpenCode","Obsidian"];
  function reset(){labels.clear();peers.clear();days=90;filter="";onlyOld=false;}
  function noteRows(){
    const out=[];
    for(const n of nodes.values()){
      if(n.id[0]!=="M") continue;
      const current=n.versions.filter(v=>v.accepted&&v.n===n.current);
      const at=current.length===1?current[0].at:"";
      const old=!!at&&Date.parse(at)<Date.now()-days*86400000;
      out.push({n,at,old,kind:labels.get(workspace.stamp(n.id))||""});
    }
    return out;
  }
  function manifest(){
    return {format:"clueknot.memory.1",location:journal.location,journalId:state.identity?.journal||"",at:new Date().toISOString(),coverage:journal.coverage,
      notes:noteRows().map(({n})=>[n.id,n.current,n.state])};
  }
  function attach(client,s){
    if(!clients.includes(client)||typeof s.location!=="string"||!/^[a-f0-9]{24}$/.test(s.location)||
       typeof s.at!=="string"||new Date(s.at).toISOString()!==s.at||!["complete","partial","empty"].includes(s.coverage)) throw Error();
    let notes;
    if(s.format==="clueknot.graph.1"){
      snapshots.validate(s,s.location);
      notes=s.nodes.filter(r=>r[0][0]==="M").map(([id,,trust,rev])=>[id,rev,trust]);
    }else{
      if(s.format!=="clueknot.memory.1"||!Array.isArray(s.notes)||s.notes.length>600||
         !s.notes.every(r=>Array.isArray(r)&&r.length===3&&workspace.safeId(r[0])&&r[0][0]==="M"&&
          Number.isSafeInteger(r[1])&&typeof r[2]==="string"&&Object.hasOwn(words,r[2]))) throw Error();
      notes=s.notes;
    }
    const index=new Map(notes.map(([id,n,t])=>[id,[n,t]]));
    if(index.size!==notes.length||(s.coverage==="empty"&&index.size)) throw Error();
    if(s.journalId!==undefined&&s.journalId!==""&&(typeof s.journalId!=="string"||!/^[a-f0-9]{32}$/.test(s.journalId))) throw Error();
    peers.set(client,{at:s.at,location:s.location,journalId:s.journalId,index,coverage:s.coverage});
  }
  function reconciliation(){
    const local=manifest();
    const here=new Map(local.notes.map(([id,n,t])=>[id,[n,t]]));
    const format=v=>v?"v"+v[0]+" · "+words[v[1]]:"Нет в срезе";
    const files=clients.map(client=>'<label>'+client+'<input type="file" id="notebook-'+client+'" accept=".json,.md"></label>').join("");
    const list=[...peers.entries()].map(([client,peer])=>{
      const title='<div class="desk-line"><b>'+client+'</b>'+date(peer.at)+' UTC · '+peer.index.size+' заметок '+tag(peer.coverage)+workspace.choose("notebook-forget",client,"Убрать")+'</div>';
      if(peer.journalId&&state.identity?.journal?peer.journalId!==state.identity.journal:peer.location!==journal.location) return title+'<p>Другой журнал. Сравнение по номерам отключено.</p>';
      const mismatches=[];
      let same=0;
      for(const id of new Set([...here.keys(),...peer.index.keys()])){
        const a=here.get(id), b=peer.index.get(id);
        if(a&&b&&a[0]===b[0]&&a[1]===b[1]){same++;continue;}
        mismatches.push((a?jump(id,"choose"):code(id))+" · здесь "+format(a)+" · "+client+" — "+format(b));
      }
      return title+workspace.details("Совпало · "+same+" / расхождений · "+mismatches.length,workspace.rowsOf(mismatches));
    });
    return '<section class="panel pad desk" id="reconcile"><h2>Сверка с клиентами</h2><p>Откройте сохранённые снимки или ведомости заметок. Для Obsidian можно сохранить ведомость в Markdown. Сравниваются номера, версии и доверие в одном журнале. Содержание и синхронизация клиентов здесь не проверяются.</p>'+
      '<div class="desk-line">'+btn("notebook-json","Ведомость JSON")+btn("notebook-md","Ведомость для Obsidian")+'</div>'+
      '<div class="desk-line">'+files+'</div>'+list.join("")+'</section>';
  }
  function panel(){
    if(!journal.location) return unavailable();
    const all=noteRows(), visible=all.filter(n=>(!onlyOld||n.old)&&(!filter||n.kind===filter));
    const lines=visible.map(({n,at,old,kind})=>'<div class="desk-line">'+jump(n.id,"choose")+'<b>'+sources[n.origin]+' · v'+n.current+'</b>'+tag(n.state)+
      '<span>'+(at?date(at)+" UTC":"Версия без однозначной даты")+'</span><span class="spacer"></span>'+(old?'<b>Пора пересмотреть</b>':"")+
      '<select aria-label="Роль '+code(n.id)+'" id="notebook-label-'+n.id+'">'+Object.entries(types).map(([v,t])=>opt(v,t,kind)).join("")+'</select></div>');
    return '<section class="panel pad desk"><h2>Заметки и происхождение</h2>'+
      workspace.stats([["заметок",all.length],["старше порога",all.filter(n=>n.old).length],["без даты версии",all.filter(n=>!n.at).length],["показано",visible.length]])+
      '<p>Возраст считается от принятой текущей версии. Порог служит напоминанием. Владелец назначает смысл записи вручную, уровень доверия остаётся прежним.</p>'+
      '<div class="desk-line"><label>Возраст в днях<select id="notebook-days">'+[7,30,90,180,365].map(n=>opt(n,n,days)).join("")+'</select></label>'+
      '<label>Показать<select id="notebook-kind">'+Object.entries(types).map(([v,t])=>opt(v,v?t:"Все пометки",filter)).join("")+'</select></label>'+
      btn("notebook-old",onlyOld?"Любой возраст":"Только устаревшие")+'</div>'+
      '<div id="note-rows" class="desk-list">'+workspace.rowsOf(lines)+'</div></section>'+
      workspace.decisions()+'<section class="panel pad desk"><h2>Рабочая копия владельца</h2><p>Можно скачать отдельно пометки и историю до выхода. Импорт возможен в пустую вкладку того же журнала. Загружайте только свои файлы. Активные решения восстанавливаются для совпадающих групп и версий.</p>'+
      '<div class="desk-line">'+btn("notebook-save","Сохранить решения")+workspace.file("notebook-open","Открыть решения")+btn("board","На холст","board")+'</div></section>'+reconciliation();
  }
  function action(act,id){
    if(view!=="notebook") return;
    if(act==="notebook-save") return workspace.save({format:"clueknot.decisions.1",location:journal.location,
      labels:[...labels],history:workspace.history()},"clueknot-decisions");
    if(act==="notebook-json") return workspace.save(manifest(),"clueknot-memory");
    if(act==="notebook-md") return studio.download(new Blob(["# ClueKnot\n\n~~~clueknot\n",JSON.stringify(manifest()),"\n~~~\n"],{type:"text/markdown"}),"clueknot-memory.md");
    if(act==="notebook-old") onlyOld=!onlyOld;
    if(act==="notebook-forget"){workspace.cancel("notebook-"+id);peers.delete(id);}
    render();
  }
  function restore(data){
    if(data.format!=="clueknot.decisions.1"||data.location!==journal.location||labels.size||
      !Array.isArray(data.labels)||data.labels.length>2400||!data.labels.every(row=>Array.isArray(row)&&row.length===2&&
        typeof row[0]==="string"&&/^M[1-9]\d{0,18}\/-?\d{1,20}\/[\d:+T-]{0,25}$/.test(row[0])&&
        typeof row[1]==="string"&&Object.hasOwn(types,row[1]))) throw Error();
    workspace.restore(data.history); labels=new Map(data.labels);
  }
  function change(input){
    if(view!=="notebook") return;
    const target=input.id.slice("notebook-".length);
    if(target==="open") return workspace.read(input,restore);
    if(clients.includes(target)) return workspace.read(input,data=>attach(target,data),2097152,raw=>{
      const block=raw.match(/^~~~clueknot\r?\n([^\r\n]+)\r?\n~~~\r?$/m);
      return JSON.parse(block?block[1]:raw);
    });
    if(target==="days") days=Number(input.value);
    if(target==="kind") filter=input.value;
    if(target.startsWith("label-")){
      const key=workspace.stamp(target.slice(6));
      if(input.value) labels.set(key,input.value);else labels.delete(key);
    }
    const scroll=$("#note-rows").scrollTop;
    render();$("#note-rows").scrollTop=scroll;
  }
  return {restore,pack:()=>[...labels],panel,reset,change,action};
})();
