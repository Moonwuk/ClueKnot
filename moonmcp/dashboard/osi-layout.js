"use strict";

// Only use relationships already projected for the reader. Positions are presentation, not OSI levels.
const osiLayout=(()=>{
  // IDs may exceed Number.MAX_SAFE_INTEGER. Compare the canonical decimal strings.
  const byId=(a,b)=>a.length-b.length || (a<b?-1:a>b?1:0);
  function groups(edges,accept=()=>true){
    const incident=new Map();
    edges.forEach(({src,dst},i)=>{
      if(!accept(edges[i])) return;
      for(const id of [src,dst]){
        if(!incident.has(id)) incident.set(id,[]);
        incident.get(id).push(i);
      }
    });
    const result=[];
    for(const start of [...incident.keys()].sort(byId)){
      if(!incident.has(start)) continue;
      const ids=new Set([start]), indices=new Set();
      // Set iteration includes newly discovered neighbours. No recursion on long chains.
      for(const id of ids){
        for(const i of incident.get(id)){
          indices.add(i); ids.add(edges[i].src); ids.add(edges[i].dst);
        }
        incident.delete(id);
      }
      result.push({ids:[...ids].sort(byId), indices:[...indices].sort((a,b)=>a-b)});
    }
    return result.sort((a,b)=>b.ids.length-a.ids.length || byId(a.ids[0],b.ids[0]));
  }

  // A layered diagram fits at most four columns. Cycles, long cross-links and
  // crowded groups use one row per directed relationship, preserving every edge.
  function columns(group,edges){
    if(group.ids.length>20 || group.indices.length>18) return null;
    const remaining=new Set(group.ids), ranks=new Map(), cols=[];
    while(remaining.size){
      const incoming=new Set(group.indices.filter(i=>remaining.has(edges[i].src)).map(i=>edges[i].dst));
      const next=[...remaining].filter(id=>!incoming.has(id));
      if(!next.length || next.length>5 || cols.length===4) return null;
      for(const id of next){ ranks.set(id,cols.length); remaining.delete(id); }
      cols.push({ids:next,arrows:[]});
    }
    for(const i of group.indices){
      const {src,dst}=edges[i], rank=ranks.get(src);
      if(ranks.get(dst)!==rank+1 || cols[rank].arrows.length>=6) return null;
      cols[rank].arrows.push(i);
    }
    // Keep siblings close to their predecessors; a stable tie break avoids jitter.
    for(let r=1;r<cols.length;r++){
      const left=cols[r-1], right=cols[r];
      const position=id=>left.ids.indexOf(id);
      const parent=id=>Math.min(...left.arrows.filter(i=>edges[i].dst===id).map(i=>position(edges[i].src)));
      right.ids.sort((a,b)=>parent(a)-parent(b)||byId(a,b));
      left.arrows.sort((i,j)=>position(edges[i].src)-position(edges[j].src) ||
        right.ids.indexOf(edges[i].dst)-right.ids.indexOf(edges[j].dst));
    }
    return cols;
  }

  function completeness(edges){
    let known=0, layers=0, possible=0, noted=0;
    for(const edge of edges){
      if(edge.kind!=="unknown") known++;
      if(edge.kind==="network"){
        possible+=7;
        layers+=Object.keys(edge.layers).length;
      }
      if(Object.values(edge.notes).some(ids=>ids.length)) noted++;
    }
    return {known,layers,possible,noted};
  }

  // Each node/edge slot takes an equal share of its column. Connect slot centres
  // using normalized coordinates so the lines resize with the layout.
  function wires(ids,arrows,edges,active,side){
    const middle=(a,i)=>100*(i+.5)/a.length;
    return '<svg class="osi-wires" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">'+
      arrows.map((index,j)=>{
        const node=middle(ids,ids.indexOf(edges[index][side])), edge=middle(arrows,j);
        const [a,b]=side==="src"?[node,edge]:[edge,node];
        return '<path class="'+(active===index?'on':'')+'" vector-effect="non-scaling-stroke" d="M0 '+a+' C45 '+a+' 55 '+b+' 100 '+b+'"/>';
      }).join("")+'</svg>';
  }

  function flow(cols,edges,active,node,arrow){
    const stack=(items,render,type)=>'<div class="osi-col '+type+'">'+items.map(id=>
      '<div class="osi-slot">'+render(id)+'</div>').join("")+'</div>';
    return '<div class="osi-flow">'+cols.map(({ids,arrows},r)=>{
      let html=stack(ids,node,"components");
      if(arrows.length) html+=wires(ids,arrows,edges,active,"src")+stack(arrows,arrow,"arrows")+
        wires(cols[r+1].ids,arrows,edges,active,"dst");
      return html;
    }).join("")+'</div>';
  }

  function rows(group,cols,edges,node,arrow){
    const ids=cols?cols.flatMap(col=>col.ids):group.ids;
    const outgoing=new Map(ids.map(id=>[id,[]]));
    for(const i of group.indices) outgoing.get(edges[i].src).push(i);
    let html="";
    for(const [src,indices] of outgoing){
      if(!indices.length) continue;
      html+='<div class="osi-fan">'+node(src)+'<div>'+indices.map(i=>
        '<div class="osi-branch">'+arrow(i)+node(edges[i].dst)+'</div>').join("")+'</div></div>';
    }
    return '<div class="osi-rows">'+html+'</div>';
  }

  // Mount only one representation at a time to keep keyboard order and focus unambiguous.
  const resize=new ResizeObserver(([entry])=>{
    if(entry.target.isConnected) paint(entry.target);
  });
  let current=null;
  function paint(area){
    const {cols,group,edges,active,node,arrow}=current;
    const wide=cols && area.clientWidth>=cols.length*175+(cols.length-1)*224;
    const mode=wide?"flow":"rows";
    if(area.dataset.mode===mode) return;
    area.dataset.mode=mode;
    area.innerHTML=wide?flow(cols,edges,active,node,arrow):rows(group,cols,edges,node,arrow);
    const chosen=area.querySelector('[aria-pressed=true]');
    if(chosen && area.scrollHeight>area.clientHeight)
      area.scrollTop+=chosen.getBoundingClientRect().top-area.getBoundingClientRect().top-area.clientHeight/2;
  }
  function clear(){ resize.disconnect(); current=null; }
  function mount(){
    resize.disconnect();
    const area=document.querySelector(".osi-path");
    if(area && current){ paint(area); resize.observe(area); }
    else current=null;
  }
  function diagram(group,edges,active,node,arrow){
    current={cols:columns(group,edges),group,edges,active,node,arrow};
    return '<div class="osi-path" role="group" aria-label="Связи выбранной группы"></div>';
  }
  return {groups,completeness,diagram,mount,clear};
})();
