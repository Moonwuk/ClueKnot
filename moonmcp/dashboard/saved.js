"use strict";

// Only the owner can explicitly persist display metadata. No client events,
// input files, access codes, report bodies or agent permissions enter this file.
const savedViews=(()=>{
  let baseline=null,blocked=false,missing=0;
  function reset(){baseline=null;blocked=false;missing=0;}
  function bind(){
    const identity=state.identity;
    if(!identity||identity.unavailable) return;
    const previous=baseline;
    const ids=new Map(Object.entries(identity.records).map(([id,value])=>[value,id]));
    const bindings=previous?.records||identity.bindings;
    function resolve(id){
      const current=ids.get(bindings[id]);
      if(!current) missing++;
      return current;
    }
    if(previous&&(previous.id!==identity.journal||previous.revision!==identity.revision)){
      blocked=true;
      return;
    }
    baseline={id:identity.journal,revision:identity.revision,records:identity.records,projection:identity.projection};
    if(previous){
      if(previous.projection!==identity.projection){
        if(previous.id) board.rebind(resolve);
        else if(board.pack().length||evolution.pack().length) blocked=true;
      }
      return;
    }
    const data=identity.payload;
    if(!data) return;
    try{
      snapshots.restore(data.frames);
      board.restore(data.views,resolve);
      evolution.restore(data.reviews);
      notebook.restore({format:"clueknot.decisions.1",location:journal.location,labels:data.labels,history:data.history});
    }catch{
      snapshots.restore([]);
      workspace.reset();workspace.bind(journal.location,state.role);
      blocked=true;
    }
  }
  function panel(){
    if(state.role!=="owner"||!state.identity||!["board","notebook","inspect","evolution","snapshots","health"].includes(view)) return "";
    const locked=blocked||state.identity.unavailable||!baseline;
    const help=locked?"Рабочая копия изменилась или недоступна. Экспортируйте нужные данные и войдите заново.":
      "Сохраняются именованные виды, снимки, пометки и решения. "+(state.demo?"Демокопия исчезнет при остановке сервера.":"Файл dashboard.json входит в копию журнала.");
    return '<aside class="saved-views"><div><b>'+(baseline?.id?"Журнал "+baseline.id.slice(0,8)+" · версия "+baseline.revision:"Локальная рабочая копия")+
      '</b><small>'+help+(missing?" Привязок вне выборки · "+missing+".":"")+'</small></div>'+
      (locked?"":btn("saveviews","Сохранить на диске","database"))+'</aside>';
  }
  async function save(){
    if(!baseline||blocked||state.role!=="owner"||!state.identity||state.identity.unavailable) return;
    const payload={views:board.pack(),frames:snapshots.frames(),labels:notebook.pack(),history:workspace.history(),reviews:evolution.pack()};
    if(missing&&!window.confirm("Часть привязок вне выборки. Сохранить виды без этих привязок?")) return;
    const session=generation;
    busy=true;
    try{
      const data=await request("saveviews",{journal:baseline.id,revision:baseline.revision,projection:state.identity.projection,payload});
      if(data.conflict){blocked=true;render();notice("В другой вкладке уже есть изменения. Файл не перезаписан.");return;}
      baseline={id:data.journal,revision:data.revision,records:data.records,projection:state.identity.projection};
      state.identity={...state.identity,...data,payload,bindings:data.records};
      missing=0;
      render();notice("Рабочая копия сохранена на диске. Версия "+data.revision+".");
    }catch{if(generation===session) notice("Не удалось сохранить. Обновите журнал и проверьте доступ и размер до 16 МиБ.");}
    finally{busy=false;}
  }
  return {reset,bind,panel,save};
})();
