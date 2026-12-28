"use strict";

// Only journal edges participate. A route is undirected and says nothing about causality.
const board=(()=>{
  const size=20,width=930,height=458;
  let frame="",picked,pins,library,page,route,visible,points,drag,items,edges;
  function reset(){
    frame="";page=0;route=null;drag=null;library=new Map();picked=new Set();pins=new Map();
    visible=[];points=new Map();items=new Map();edges=[];
  }
  reset();
  function project(sample){
    const redirects=sample?new Map():workspace.redirects();
    const canon=id=>redirects.get(id)||id;
    const source=sample?sample.nodes.map(([id,category,state,current])=>({id,category,state,current})):[...nodes.values()];
    items=new Map(source.filter(n=>!redirects.has(n.id)).map(n=>[n.id,n]));
    edges=(sample?sample.edges:journal.edges||[]).map(([a,b,verb],i)=>
      [canon(a),canon(b),sample?verb:journal.edge_labels[i]||verb]);
    const neighbors=new Map([...items.keys()].map(id=>[id,new Set()]));
    for(const [a,b] of edges){neighbors.get(a).add(b); neighbors.get(b).add(a);}
    return neighbors;
  }
  function path(map,[start,end]){
    if(!map.has(start)||!map.has(end)) return [];
    const queue=[start], parent=new Map([[start,""]]);
    for(const id of queue){
      if(id===end){
        const result=[];
        for(let v=end;v;v=parent.get(v)) result.push(v);
        return result.reverse();
      }
      for(const next of map.get(id)){
        if(!parent.has(next)){parent.set(next,id);queue.push(next);}
      }
    }
    return [];
  }
  const inRange=([x,y])=>Number.isFinite(x)&&Number.isFinite(y)&&x>=76&&x<=width-76&&y>=33&&y<=height-33;
  const bound=(x,y)=>[Math.round(Math.max(76,Math.min(width-76,x))),Math.round(Math.max(33,Math.min(height-33,y)))];
  const text=id=>categoryNames[items.get(id).category]||kinds[id[0]];
  function position(){
    points=new Map();
    const slots=Array.from({length:size},(_,i)=>[93+186*(i%5),58+114*Math.floor(i/5)]);
    for(const id of visible) if(pins.has(id)) points.set(id,pins.get(id));
    for(const id of visible){
      if(points.has(id)) continue;
      const free=slots.findIndex(([x,y])=>![...points.values()].some(([a,b])=>Math.abs(a-x)<150&&Math.abs(b-y)<62));
      const [slot]=slots.splice(Math.max(free,0),1);
      points.set(id,slot);
    }
  }
  function drawing(){
    const visibleEdges=edges.filter(([a,b])=>a!==b&&points.has(a)&&points.has(b));
    const wires=visibleEdges.map(([a,b,verb])=>{
      const [x,y]=points.get(a),[u,v]=points.get(b);
      return '<path data-pair="'+a+' '+b+'" d="M'+x+' '+y+'L'+u+' '+v+'"><title>'+code(a)+" "+predicates[verb]+" → "+code(b)+'</title></path>';
    }).join("");
    const cards=visible.map(id=>{
      const [x,y]=points.get(id);
      return '<g data-card="'+id+'" transform="translate('+x+' '+y+')" role="button" tabindex="0" aria-label="'+code(id)+
        '" aria-pressed="'+picked.has(id)+'"><rect x="-73" y="-30" width="146" height="60" rx="13"/>'+
        '<circle cx="-56" cy="-10" r="4" class="'+id[0]+'"/><text x="-44" y="-5">'+code(id)+'</text>'+
        '<text class="desc" x="-59" y="16">'+esc(text(id))+'</text><text x="49" y="-5" class="pin">'+(pins.has(id)?"◆":"")+'</text></g>';
    }).join("");
    return '<div class="paper"><svg id="board" viewBox="0 0 930 458" aria-label="Расположение записей">'+wires+cards+'</svg></div>';
  }
  function panel(){
    drag=null;
    const frames=snapshots.frames(), sample=frames.find(s=>s.at===frame);
    if(!sample) frame="";
    const map=project(sample);
    picked=new Set([...picked].filter(id=>items.has(id)));
    const ids=route?path(map,route):[...items.keys()].sort((a,b)=>map.get(b).size-map.get(a).size);
    page=Math.min(page,Math.max(0,Math.ceil(ids.length/size)-1));
    visible=ids.slice(page*size,(page+1)*size);
    position();
    const picker=(id,label,cur)=>'<label>'+label+'<select id="board-'+id+'">'+[...items.keys()].map(k=>opt(k,code(k)+" · "+text(k),cur)).join("")+'</select></label>';
    const [from,to]=route||[...picked];
    const range=frames.length?'<input type="range" min="0" max="'+frames.length+'" value="'+(sample?frames.indexOf(sample):frames.length)+'" id="board-frame" aria-label="Номер снимка">':'';
    const timeline='<div class="desk-line">'+icon("time")+'<b>'+(sample?date(sample.at)+" UTC · снимок":"Текущая выборка")+'</b>'+range+
      '<small>'+items.size+' узлов · '+edges.length+' связей</small>'+tag(sample?sample.coverage:journal.coverage)+
      '<span class="spacer"></span>'+btn("snapshots",frames.length?"Снимки":"Создать снимок","snapshots")+'</div>';
    const pathLine=route?(ids.length?'<div class="desk-line" id="route"><b>Связей · '+(ids.length-1)+'</b>'+ids.map(id=>code(id)).join(" ↔ ")+'</div>':
      '<p id="route">В этой выборке путь не найден. Проверьте полноту данных и состав снимка.</p>'):"";
    const tools='<div class="desk-line">'+picker("from","Начало",from||visible[0])+picker("to","Конец",to||visible[1])+
      btn("board-route","Показать путь","link","primary")+btn("board-all","Все записи")+'</div>'+pathLine;
    const pager='<div class="desk-line">'+(page?btn("board-prev","Назад"):"")+'<b>'+(visible.length?page*size+1+"–"+(page*size+visible.length):0)+' из '+ids.length+'</b>'+
      (ids.length>(page+1)*size?btn("board-next","Далее"):"")+'<span class="spacer"></span>Выбрано · '+picked.size+
      btn("board-pin","Закрепить")+btn("board-free","Открепить")+btn("board-clear","Снять выделение")+'</div>';
    const selected=[...picked].map(id=>frame?code(id):jump(id,"choose")).join(" ");
    const saved='<section class="panel pad desk"><h2>Мои представления</h2><p>«Запомнить» оставляет вид во вкладке. Для следующего сеанса скачайте JSON или сохраните рабочую копию владельца. Файл привязан к журналу и роли. Снимки сохраняются отдельно.</p>'+
      '<div class="desk-line"><input id="board-name" placeholder="Название" aria-label="Название вида" maxlength="40">'+
      btn("board-save","Запомнить")+workspace.file("board-import","Открыть представление")+'</div>'+
      [...library.keys()].map((name,i)=>'<div class="desk-line"><b>'+esc(name)+'</b>'+workspace.choose("board-open",i,"Открыть")+workspace.choose("board-export",i,"JSON ↓")+workspace.choose("board-delete",i,"Убрать")+'</div>').join("")+'</section>';
    return '<section class="panel pad desk">'+timeline+'<p>Перетаскивайте карточки или двигайте стрелками. Щелчок добавляет запись к выделению. ◆ означает закрепление. Путь ищется в обе стороны по связям выборки.</p>'+
      (!frame&&workspace.redirects().size?'<div class="desk-line">Объединено на холсте · '+[...workspace.redirects()].map(([a,b])=>code(a)+" → "+code(b)).join(", ")+btn("notebook","К решениям")+'</div>':"")+
      (items.size?tools+(visible.length?drawing():"")+pager+'<div class="desk-line">'+selected+'</div>':empty("В этом срезе нет записей."))+'</section>'+(journal.location?saved:"");
  }
  function move(el,x,y){
    const id=el.dataset.card, pos=bound(x,y);
    points.set(id,pos); pins.set(id,pos);
    el.setAttribute("transform","translate("+pos.join(" ")+")");
    el.querySelector(".pin").textContent="◆";
    for(const wire of $("#board").querySelectorAll('[data-pair~="'+id+'"]')){
      const [a,b]=wire.dataset.pair.split(" ");
      wire.setAttribute("d","M"+points.get(a).join(" ")+"L"+points.get(b).join(" "));
    }
  }
  function pick(id){
    if(picked.has(id)) picked.delete(id);else picked.add(id);
    render();$("#board [data-card="+id+"]")?.focus({preventScroll:true});
  }
  function mount(){
    const svg=$("#board");
    if(!svg) return;
    const point=e=>new DOMPoint(e.clientX,e.clientY).matrixTransform(svg.getScreenCTM().inverse());
    svg.onpointerdown=e=>{
      const node=e.target.closest("[data-card]");
      if(!node||e.button!==0||drag) return;
      const [x,y]=points.get(node.dataset.card);
      drag={node,x,y,id:e.pointerId,start:point(e),moved:false};
      node.setPointerCapture(e.pointerId);
    };
    svg.onpointermove=e=>{
      if(!drag||e.pointerId!==drag.id) return;
      const p=point(e), dx=p.x-drag.start.x, dy=p.y-drag.start.y;
      if(Math.hypot(dx,dy)>3) drag.moved=true;
      if(drag.moved) move(drag.node,drag.x+dx,drag.y+dy);
    };
    svg.onpointerup=e=>{
      if(!drag||e.pointerId!==drag.id) return;
      const click=!drag.moved, id=drag.node.dataset.card;
      drag=null;if(click) pick(id);
    };
    svg.onlostpointercapture=svg.onpointercancel=()=>{drag=null;};
    svg.onkeydown=e=>{
      const node=e.target.closest("[data-card]");
      if(!node) return;
      const id=node.dataset.card,[x,y]=points.get(id);
      if([" ","Enter"].includes(e.key)){e.preventDefault();pick(id);}
      if(/^Arrow(Left|Right|Up|Down)$/.test(e.key)){
        e.preventDefault();
        move(node,x+10*((e.key==="ArrowRight")-(e.key==="ArrowLeft")),y+10*((e.key==="ArrowDown")-(e.key==="ArrowUp")));
      }
    };
  }
  function validate(v,requireFrame=true){
    const valid=workspace.safeId;
    if(v.format!=="clueknot.board.1"||v.location!==journal.location||v.role!==state.role||
      typeof v.name!=="string"||!v.name.trim()||v.name.length>40||
      (v.frame!==""&&(typeof v.frame!=="string"||new Date(v.frame).toISOString()!==v.frame||(requireFrame&&!snapshots.frames().some(s=>s.at===v.frame))))||
      !Number.isInteger(v.page)||v.page<0||v.page>120||
      !Array.isArray(v.picked)||v.picked.length>2400||!v.picked.every(valid)||
      !(v.route===null||Array.isArray(v.route)&&v.route.length===2&&v.route.every(valid))||
      !Array.isArray(v.pins)||v.pins.length>2400||!v.pins.every(p=>Array.isArray(p)&&p.length===2&&valid(p[0])&&Array.isArray(p[1])&&p[1].length===2&&inRange(p[1]))) throw Error();
  }
  function remap(v,resolve){
    if(v.frame) return;
    v.picked=v.picked.map(resolve).filter(Boolean);
    v.pins=v.pins.map(([id,pos])=>[resolve(id),pos]).filter(([id])=>id);
    if(v.route){
      v.route=v.route.map(resolve);
      if(!v.route.every(Boolean)) v.route=null;
    }
  }
  function rebind(resolve){
    for(const v of library.values()) remap(v,resolve);
    if(!frame){
      const live={frame,picked:[...picked],pins:[...pins],route};
      remap(live,resolve);
      picked=new Set(live.picked);pins=new Map(live.pins);route=live.route;
    }
  }
  function restore(views,resolve){
    const list=new Map();
    if(!Array.isArray(views)||views.length>12) throw Error();
    for(const source of views){
      const v={...source,location:journal.location};
      validate(v,false);
      if(list.has(v.name)) throw Error();
      remap(v,resolve);
      list.set(v.name,v);
    }
    library=list;
  }
  function open(v){
    validate(v);
    picked=new Set(v.picked);pins=new Map(v.pins);page=v.page;route=v.route;frame=v.frame;
  }
  function action(act,id){
    if(view!=="board") return;
    const name=[...library.keys()][Number(id)];
    if(act==="board-save"){
      const name=$("#board-name").value.trim();
      if(!name||library.size>=12||library.has(name)) return notice("Укажите новое имя. Во вкладке помещается 12 представлений.");
      library.set(name,{format:"clueknot.board.1",name,location:journal.location,role:state.role,frame,page,route,picked:[...picked],pins:[...pins]});
    }
    if(act==="board-delete") library.delete(name);
    if(act==="board-export") return workspace.save(library.get(name),"clueknot-board");
    if(act==="board-open"){
      try{open(library.get(name));}catch{return notice("Откройте связанный снимок и повторите.");}
    }
    if(act==="board-prev") page=Math.max(0,page-1);
    if(act==="board-next") page++;
    if(act==="board-route"){route=[$("#board-from").value,$("#board-to").value];page=0;}
    if(act==="board-all"){route=null;page=0;}
    if(act==="board-clear") picked.clear();
    if(act==="board-pin") for(const id of visible) if(picked.has(id)) pins.set(id,points.get(id));
    if(act==="board-free") for(const id of picked) pins.delete(id);
    notice();render();
  }
  function change(input){
    if(view!=="board") return;
    if(input.id==="board-import") return workspace.read(input,open);
    if(input.id==="board-frame"){frame=snapshots.frames()[Number(input.value)]?.at||"";page=0;render();$("#board-frame")?.focus();}
  }
  return {restore,rebind,pack:()=>[...library.values()],panel,reset,mount,action,change};
})();
