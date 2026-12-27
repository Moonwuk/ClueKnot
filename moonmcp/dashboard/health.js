"use strict";

const health=(()=>{
  let outcome=null,result=null,trail=[""],section="notes",version=0,waiting=false;
  function reset(){
    outcome=result=null;trail=[""];section="notes";version++;waiting=false;
  }
  function diagnostics(){
    if(!outcome) return "";
    if(!outcome.files) return empty("Проверка не завершена. Возможны блокировка базы, изменение файлов или превышение лимита времени.");
    const files=Object.entries(outcome.files).map(([name,v])=>[name+".db · "+(v.ok?"в порядке":"ошибка"),num(v.bytes)+" Б"]);
    return workspace.stats(files)+workspace.stats(Object.entries(outcome.counts).map(([k,n])=>[sources[k],num(n)]));
  }
  function panel(){
    const pages=result?'<div class="desk-line">'+(trail.length>1?btn("health-back","Назад"):"")+'<b>Страница '+trail.length+' · '+result.rows.length+' строк</b>'+
      (result.next?btn("health-next","Далее"):"")+'</div><div id="health-list" role="list" aria-label="Страница журнала" tabindex="0" class="window-list"></div>':"";
    return '<section class="panel pad desk"><h2>Проверка SQLite</h2><p>Быстрая проверка двух баз журнала в режиме чтения. Размер рассчитан по страницам SQLite. Проверка не изменяет файлы данных и не заменяет восстановление из копии.</p>'+
      '<div class="desk-line">'+btn("health-check","Запустить quick_check","database","primary")+btn("archives","Резервные копии","archives")+'</div>'+diagnostics()+'</section>'+
      '<section class="panel pad desk"><h2>Указатель журнала</h2><p>До 200 строк за запрос, начиная с последних номеров. Точные значения в таблицах могут меняться между страницами. Переход на граф доступен для записей текущей выборки. У закладок показан сохранённый статус.</p>'+
      '<div class="desk-line"><select id="health-section" aria-label="Раздел журнала">'+["notes","entities","records","marks"].map(s=>opt(s,sources[s],section)).join("")+
      '</select>'+btn("health-first","С начала")+(waiting?"Чтение…":"")+'</div>'+pages+'</section>';
  }
  function mount(){
    if(result) workspace.windowed($("#health-list"),result.rows,([id,at,s])=>
      '<b>'+(id?code(id):"—")+'</b><small>'+date(at)+'</small><span>'+words[s]+'</span>'+
      (nodes.has(id)?workspace.choose("choose",id,"Граф"):"<small>Вне графа</small>"));
  }
  async function action(act){
    if(waiting||view!=="health") return;
    const seq=++version;
    waiting=true;notice();render();
    try{
      if(act==="health-check") {
        const response=await request("diagnose");
        if(version===seq) outcome=response;
      }else{
        const cursors=act==="health-next"&&result?.next?[...trail,result.next]:act==="health-back"&&trail.length>1?trail.slice(0,-1):[""];
        const data=await request("page",{section,before:cursors.at(-1)});
        if(version===seq){trail=cursors;result=data;}
      }
    }catch{if(version===seq&&view==="health") notice("Данные не получены. Проверьте доступность журнала.");}
    finally{if(version===seq){waiting=false;if(view==="health") render();}}
  }
  function change(input){
    if(view!=="health") return;
    version++;waiting=false;section=input.value;trail=[""];result=null;action("health-first");
  }
  return {panel,mount,reset,change,action};
})();
