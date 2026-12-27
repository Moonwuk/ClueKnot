"use strict";
// Per-view labels and navigation. Never persist these or send them to the journal.
const categoryNames = {
  browser:"Браузер", sqlite:"SQLite",
  project:"Проект", module:"Модуль", service:"Сервис", document:"Документ",
  technology:"Технология", team:"Команда", component:"Компонент", library:"Библиотека",
  database:"База данных", dataset:"Набор данных", application:"Приложение"
};
const predicates = {
  tags:"отмечает", copies:"отражена в", connections:"связь", relations:"связь",
  uses:"использует", references:"ссылка на", describes:"описывает", part_of:"часть",
  depends_on:"зависит от", contains:"содержит", related_to:"связь"
};
const aliases = new Map();
let visits=[], cursor=-1, graphMode="direct", offset=0;
const pageSize=6;

function resetGraph(){
  osi.reset(); scale=1; dx=dy=0;
  aliases.clear(); visits=[]; cursor=-1; graphMode="direct"; offset=0; drag=null;
}
function visit(id){
  if(!nodes.has(id)) return;
  selected=id;
  osi.recordSelected();
  if(visits[cursor]===id) return;
  visits=visits.slice(0,cursor+1);
  visits.push(id);
  if(visits.length>50) visits.shift();
  cursor=visits.length-1;
  offset=0;
}
function travel(index){
  if(!Number.isInteger(index)||!visits[index]) return;
  selected=visits[index]; cursor=index; offset=0;
  osi.recordSelected();
  render();
  $(".vertex.root")?.focus({preventScroll:true});
}
function caption(id){
  const n=nodes.get(id);
  if(aliases.has(id)) return aliases.get(id);
  if(id[0]==="M") return ({manual:"Заметка",inferred:"Вывод",extracted:"Извлечение"}[n.origin]||"Заметка")+(n.current?" · v"+n.current:"");
  if(id[0]==="E") return categoryNames[n.category]||"Объект графа";
  if(id[0]==="B") return ({new:"Новая метка",reviewed:"Рассмотрена",refuted:"Опровергнута",stale:"Устарела"})[n.state]||"Закладка";
  return n.state==="unknown"?"Запись журнала":words[n.state];
}
function editLabel(){
  const id=selected;
  box("Подпись "+code(id),'<form id="rename"><label>Короткое имя<input name="alias" maxlength="40" autocomplete="off"></label>'+
    '<p>Только в этой вкладке до обновления данных или выхода. Оставьте поле пустым, чтобы вернуть исходную подпись.</p>'+
    '<button class="primary">Применить</button></form>');
  const input=$("#rename input");
  input.value=aliases.get(id)||"";
  input.select();
  $("#rename").onsubmit=e=>{
    e.preventDefault();
    const text=input.value.trim();
    if(text) aliases.set(id,text);
    else aliases.delete(id);
    dialog.close(); render();
    $('[data-do="rename"]').focus();
  };
}
function entryButton(id,act="choose"){
  return '<button class="entry '+id[0]+'" data-do="'+act+'" data-id="'+id+'">'+icon(id[0],16)+
    '<span>'+esc(caption(id))+'</span><small>'+code(id)+'</small></button>';
}
function linkDescription(edge){
  const verb=predicates[edge.verb];
  return label(edge.from)+" — "+verb+" → "+label(edge.to)+(edge.source?" · "+sources[edge.source]:"");
}
function relative(edge){
  return (edge.from===edge.to?"↺ ":edge.from===selected?"→ ":"← ")+predicates[edge.verb];
}
function relatedList(edges){
  if(!edges.length) return '<span class="sub">Нет связей в выборке</span>';
  return edges.map(e=>'<button class="neighbor '+e.other[0]+'" data-do="node" data-id="'+e.other+
    '" title="'+esc(linkDescription(e))+'" aria-label="'+esc(linkDescription(e))+'">'+
    '<span class="relation">'+relative(e)+'</span><span class="neighbor-name">'+esc(caption(e.other))+
    '</span><small>'+code(e.other)+'</small></button>').join("");
}
function graphArea(large=false){
  if(graphMode==="osi") return osi.panel();
  return '<div class="pair'+(large?' large':'')+'">'+graphPanel()+detail()+'</div>';
}
function graphHeader(title="Граф знаний"){
  const modes=[["direct","Связи"],["context","Окружение"],["osi","Карта OSI"]];
  return '<div class="phead"><h2>'+title+'</h2><div class="mode" role="group" aria-label="Вид графа">'+
    modes.map(([key,title])=>'<button aria-pressed="'+(graphMode===key)+'" data-do="'+key+'">'+title+'</button>').join("")+'</div>'+
    (view==="home"?mini("graph","Открыть граф знаний","open"):"")+'</div>'+studio.toolbar();
}
function graphPanel(){
  const contextMode=graphMode==="context";
  const step=(a,name,disabled)=>'<button data-do="'+a+'" class="mini" aria-label="'+name+'" title="'+name+'"'+(disabled?' disabled':'')+'>'+icon("right",16)+'</button>';
  const total=links.get(selected).length;
  return '<section class="panel graph">'+graphHeader()+
    '<div class="trail">'+step("back","Назад",cursor<=0)+step("forward","Вперёд",cursor>=visits.length-1)+
    '<select aria-label="История переходов" id="trail">'+visits.map((id,i)=>opt(i,(i+1)+". "+label(id),cursor)).join("")+'</select>'+
    '<div class="zoom">'+mini("minus","Отдалить","minus")+mini("center","К центру","center")+mini("plus","Приблизить","plus")+'</div></div>'+
    '<div class="canvas"><svg id="network" role="group" aria-label="Связи выбранной записи"></svg></div>'+
    '<div class="graph-status"><span id="shown"></span>'+
    (contextMode||total<=pageSize?"":step("prev-set","Предыдущие связи",!offset)+step("next-set","Следующие связи",offset+pageSize>=total))+
    (contextMode?'<span>До двух переходов</span>':'<span>Стрелка от источника к записи</span>')+'</div>'+
    '<div class="legend">'+Object.entries(kinds).map(([k,v])=>'<span class="'+k+'"><i></i>'+v+'</span>').join("")+'</div></section>';
}

let width=672, height=346, compact=false;
const graphSize=new ResizeObserver(([entry])=>{
  if(entry.target===$("#network") && graphMode==="direct" && compact!==(entry.contentRect.width<555)) draw();
});
function draw(){
  const svg=$("#network");
  if(!svg||!selected) return;
  compact=graphMode==="direct" && svg.clientWidth<555;
  width=compact?360:672; height=compact?432:346;
  $("#mini-map")?.remove();
  graphSize.disconnect();graphSize.observe(svg);
  if(graphMode==="context") return drawContext();
  const edges=links.get(selected), visible=edges.slice(offset,offset+pageSize);
  const cx=width/2,cy=compact?47:height/2;
  let pathsSVG='<defs><marker id="arrow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0 0 L7 3.5 L0 7Z" fill="#41877c"/></marker></defs>';
  let cards=cardSVG(selected,cx,cy);
  visible.forEach((e,i)=>{
    const side=i%2?1:-1;
    const rows=Math.ceil((visible.length-i%2)/2);
    const x=cx+side*(compact?91:242);
    const y=compact?151+Math.floor(i/2)*115:cy+(Math.floor(i/2)-(rows-1)/2)*121;
    const sx=compact?cx:cx+side*80, sy=compact?cy+34:cy+(y-cy)*.16;
    const tx=x-side*(compact?79:80), mid=(sx+tx)/2;
    const path=compact?'M'+sx+' '+sy+' V'+y+' H'+tx:
      'M'+sx+' '+sy+' C'+mid+' '+sy+' '+mid+' '+y+' '+tx+' '+y;
    const outgoing=e.from===selected;
    const reverse='M'+tx+' '+y+' C'+mid+' '+y+' '+mid+' '+sy+' '+sx+' '+sy;
    pathsSVG+='<path class="wire active" d="'+(outgoing||compact?path:reverse)+'"'+
      (compact?'':' marker-end="url(#arrow)"')+'><title>'+esc(linkDescription(e))+'</title></path>';
    if(!compact){
      pathsSVG+='<text class="edge-name" text-anchor="middle" x="'+mid+'" y="'+((sy+y)/2-9)+'">'+predicates[e.verb]+'</text>';
    }
    cards+=cardSVG(e.other,x,y,e);
  });
  svg.innerHTML=pathsSVG+cards;
  // Measure actual glyphs. A long label remains available in the tooltip and card.
  for(const field of svg.querySelectorAll(".node-name,.node-id")){
    const chars=Array.from(field.textContent);
    while(chars.length && field.getComputedTextLength()>101){
      chars.pop();
      field.textContent=chars.join("")+"…";
    }
  }
  $("#shown").textContent=edges.length?(edges.length>pageSize?"Связи "+(offset+1)+"–"+(offset+visible.length)+" из "+edges.length:"Прямые связи · "+edges.length):"Нет связей в выборке";
  canvasBox();
}
function cardSVG(id,x,y,edge){
  const title=caption(id), root=!edge;
  const desc=root?label(id):linkDescription(edge);
  const top=compact&&!root?-41:-32;
  return '<g data-do="node" data-id="'+id+'" class="vertex card-node '+id[0]+(root?" root":"")+
    '" tabindex="0" role="button" aria-label="'+esc(desc)+'" transform="translate('+x+' '+y+')">'+
    '<title>'+esc(desc)+'</title><rect class="plate" x="-78" y="'+top+'" width="156" height="'+(-2*top)+'" rx="13"/>'+
    '<circle class="dot" cx="-53" cy="'+(top+32)+'" r="15"/><svg x="-62" y="'+(top+23)+'" width="18" height="18" viewBox="0 0 24 24"><path class="symbol" d="'+paths[id[0]]+'"/></svg>'+
    '<text x="-31" y="'+(top+28)+'" class="node-name">'+esc(title)+'</text>'+
    '<text x="-31" y="'+(top+46)+'" class="node-id">'+code(id)+'</text>'+
    (compact&&edge?'<text x="0" y="28" text-anchor="middle" class="mobile-edge">'+relative(edge)+'</text>':"")+'</g>';
}

// A bounded two-hop view. Keep the centre selected and expose every neighbour via the card.
function drawContext(){
  const svg=$("#network"); if(!svg || !selected) return;
  const direct=[...new Set(links.get(selected).map(e=>e.other))].filter(id=>id!==selected).slice(0,8);
  const pts=new Map([[selected,[333,166]]]);
  const polar=(angle,rx,ry)=>[331+rx*Math.cos(angle),165+ry*Math.sin(angle)];
  direct.forEach((id,i)=>pts.set(id,polar((i+.32)*Math.PI*2/direct.length,153,87)));
  const others=new Map();
  direct.forEach((id,i)=>links.get(id).forEach(({other})=>{
    if(!pts.has(other)&&!others.has(other)) others.set(other,i);
  }));
  const places=[...Array(15)].map((_,i)=>polar((i+.25)*2*Math.PI/15,272,139));
  for(const [id,index] of others){
    if(!places.length) break;
    const [x,y]=pts.get(direct[index]);
    const dist=([a,b])=>Math.hypot(a-x,b-y);
    places.sort((a,b)=>dist(a)-dist(b));
    pts.set(id,places.shift());
  }
  let g="";
  for(const [index,[a,b,t]] of journal.edges.entries()){
    if(!pts.has(a)||!pts.has(b)) continue;
    const [x,y]=pts.get(a),[u,v]=pts.get(b);
    g+='<path d="M'+x+' '+y+' Q'+((x+u)/2+(y-v)*.09)+' '+((y+v)/2-(x-u)*.09)+' '+u+' '+v+
      '" class="wire '+(a===selected||b===selected?"active":"")+'"><title>'+esc(linkDescription({from:a,to:b,source:t,verb:journal.edge_labels?.[index]||t}))+'</title></path>';
  }
  for(const [id,[x,y]] of pts){
    const c=id===selected, r=c?26:direct.includes(id)?18:14;
    g+='<g data-do="node" data-id="'+id+'" class="vertex '+id[0]+(c?" root":"")+'" tabindex="0" role="button" aria-label="'+esc(label(id))+'" transform="translate('+x+' '+y+')">'+
      '<title>'+esc(label(id))+'</title>'+(c?'<circle class="halo" r="34"/>':'')+
      '<circle class="dot" r="'+r+'"/><svg x="-10" y="-10" width="20" height="20" viewBox="0 0 24 24"><path class="symbol" d="'+paths[id[0]]+'"/></svg>'+
      '<text y="'+(r+15)+'" text-anchor="middle">'+code(id)+'</text></g>';
  }
  svg.innerHTML=g;
  if($("#shown")) $("#shown").textContent="Показано "+pts.size+" из "+nodes.size;
  canvasBox();
}
let dx=0,dy=0,drag=null;
function zoom(step){
  if(!step) {scale=1; dx=dy=0;}
  scale=Math.max(.65,Math.min(3,scale+step));
  canvasBox();
}
function canvasBox(){
  const w=width/scale,h=height/scale;
  const box=[width/2-w/2+dx,height/2-h/2+dy,w,h];
  $("#network").setAttribute("viewBox",box.join(" "));
  studio.minimap(box);
}
document.addEventListener("pointerdown",e=>{
  if(e.target.closest("#network") && !e.target.closest(".vertex")){
    drag=[e.clientX,e.clientY,dx,dy]; $("#network").setPointerCapture(e.pointerId);
  }
});
document.addEventListener("pointermove",e=>{
  if(!drag||!$("#network")) return;
  const s=$("#network").getScreenCTM()?.a;
  if(!s) return;
  dx=drag[2]+(drag[0]-e.clientX)/s; dy=drag[3]+(drag[1]-e.clientY)/s; canvasBox();
});
for(const event of ["pointerup","pointercancel"]) document.addEventListener(event,()=>drag=null);
