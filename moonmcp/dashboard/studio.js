"use strict";

const studio=(()=>{
  const root=document.documentElement;
  const dark=()=>root.dataset.theme==="dark";
  const expanded=()=>root.classList.contains("expanded");
  function themeButton(){
    return dark()?mini("theme","Светлая тема","sun"):mini("theme","Тёмная тема","moon");
  }
  function theme(){
    root.dataset.theme=dark()?"light":"dark";
    $("[data-do=theme]").outerHTML=themeButton();
  }
  function toolbar(){
    return '<div class="studio"><span>Схема</span>'+btn("svg","SVG ↓","", "save")+btn("png","PNG ↓","", "save")+
      '<span class="spacer"></span>'+btn("expand",expanded()?"Свернуть":"Во весь экран",expanded()?"shrink":"expand","clear")+'</div>';
  }
  function exit(){
    if(!expanded()) return;
    root.classList.remove("expanded");
    if(document.fullscreenElement===root) document.exitFullscreen().catch(()=>{});
    if($(".studio")) $(".studio").outerHTML=toolbar();
  }
  function expand(){
    if(expanded()) return exit();
    root.classList.add("expanded");
    $(".studio").outerHTML=toolbar();
    window.scrollTo(0,0);
    // Viewport mode still works in browsers that do not grant fullscreen.
    if(document.fullscreenEnabled) root.requestFullscreen().catch(()=>{});
  }
  document.addEventListener("fullscreenchange",()=>{
    if(!document.fullscreenElement) exit();
    else if(document.fullscreenElement===root&&!expanded()) document.exitFullscreen().catch(()=>{});
  });
  function mount(){
    if(!$(".studio")) return exit();
    const disabled=graphMode==="osi"&&!osi.selection().visible;
    for(const button of document.querySelectorAll(".save")){
      button.disabled=disabled;
      button.title=disabled?"Нет видимых связей":graphMode==="osi"?"Вся выбранная группа с подписями":"Текущая схема с подписями, без обрезки";
    }
  }

  // A simplified overview of the rendered neighbourhood. Move the viewport by
  // clicking or pressing the arrow keys. The diagram itself remains navigable.
  function minimap([x,y,w,h]){
    let map=$("#mini-map");
    if(!map){
      const dots=[...document.querySelectorAll("#network .vertex")].map(v=>{
        const {e,f}=v.transform.baseVal.getItem(0).matrix;
        return '<circle cx="'+e+'" cy="'+f+'" r="'+(v.classList.contains("root")?21:13)+'" fill="'+getComputedStyle(v).color+'"/>';
      });
      $("#shown").insertAdjacentHTML("afterend",'<svg id="mini-map" aria-label="Мини-карта. Перемещение стрелками" role="group" tabindex="0" viewBox="0 0 '+width+' '+height+'">'+
        dots.join("")+'<rect/></svg>');
      map=$("#mini-map");
      map.addEventListener("click",event=>{
        const p=new DOMPoint(event.clientX,event.clientY).matrixTransform(map.getScreenCTM().inverse());
        dx=p.x-width/2; dy=p.y-height/2;
        canvasBox();
      });
      map.addEventListener("keydown",event=>{
        const dir={ArrowUp:[0,-1],ArrowDown:[0,1],ArrowLeft:[-1,0],ArrowRight:[1,0]}[event.key];
        if(dir&&!event.altKey){
          event.preventDefault();
          dx+=dir[0]*32; dy+=dir[1]*32; canvasBox();
        }
      });
    }
    const rect=map.querySelector("rect");
    for(const [key,value] of Object.entries({x,y,width:w,height:h})) rect.setAttribute(key,value);
    map.classList.toggle("visible",scale>1||dx!==0||dy!==0||graphMode==="context");
  }

  function download(blob,name){
    const link=document.createElement("a");
    link.href=URL.createObjectURL(blob);
    link.download=name;
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  }
  function networkDrawing(){
    const original=$("#network"), copy=original.cloneNode(true);
    const originals=original.querySelectorAll("*");
    // Inline presentation attributes only. No stylesheets, links or event handlers.
    copy.querySelectorAll("*").forEach((el,i)=>{
      const css=getComputedStyle(originals[i]);
      for(const key of ["fill","stroke","stroke-width","stroke-linejoin","stroke-linecap","stroke-opacity",
        "font-size","font-family","font-weight","paint-order","stroke-dasharray"]){
        el.setAttribute(key,css.getPropertyValue(key));
      }
      for(const key of ["role","tabindex","class","data-do","data-id","aria-label"]) el.removeAttribute(key);
    });
    copy.setAttribute("viewBox","-12 -12 "+(width+24)+" "+(height+24));
    copy.setAttribute("width",width+24);
    copy.setAttribute("height",height+24);
    const bg=document.createElementNS(original.namespaceURI,"rect");
    bg.setAttribute("x","-12"); bg.setAttribute("y","-12");
    bg.setAttribute("width","100%"); bg.setAttribute("height","100%");
    bg.setAttribute("fill",dark()?"#11232c":"#fafcfc");
    copy.prepend(bg);
    return new XMLSerializer().serializeToString(copy);
  }
  function osiDrawing(){
    const {visible,route}=osi.selection();
    const [bg,ink,panel,accent,muted]=dark()?["#11232c","#eef9ff","#1a3540","#6ce0c7","#bad0da"]:
      ["#f3f8f8","#18343c","#fff","#087968","#556b73"];
    const label=(x,y,text,size,color=ink,weight=500,anchor="middle")=>
      '<text x="'+x+'" y="'+y+'" font-size="'+size+'" fill="'+color+'" text-anchor="'+anchor+'" font-weight="'+weight+'">'+esc(text)+'</text>';
    const columns=Math.ceil(Math.sqrt(visible.indices.length/6)), rows=Math.ceil(visible.indices.length/columns);
    const w=columns*816, h=rows*120+88;
    let svg='<svg xmlns="http://www.w3.org/2000/svg" width="'+w+'" height="'+h+'" viewBox="0 0 '+w+' '+h+'" font-family="Arial,sans-serif">'+
      '<rect width="100%" height="100%" fill="'+bg+'"/>'+
      label(24,38,"ClueKnot  /  Карта OSI",23,ink,700,"start")+
      label(24,62,"Связи группы · "+visible.indices.length+"     Журнал · "+words[journal.coverage]+(state.osi.skipped?"     Пропущено привязок · "+state.osi.skipped:""),14,muted,500,"start");
    for(const [n,i] of visible.indices.entries()){
      const edge=state.osi.routes[i];
      const name=id=>Array.from(caption(id)).length>18?Array.from(caption(id)).slice(0,17).join("")+"…":caption(id);
      const color=i===route?accent:muted;
      const levels=Object.entries(edge.layers).map(([k,v])=>k+" "+osi.names[v]).join("    ·    ");
      svg+='<g transform="translate('+((n%columns)*816+16)+' '+(Math.floor(n/columns)*120+80)+')">'+
        '<rect width="784" height="108" rx="14" fill="'+panel+'" stroke="'+color+'" stroke-width="'+(i===route?2:0.6)+'"/>'+
        label(130,34,name(edge.src),16,ink,600)+label(130,58,code(edge.src),13,muted)+
        label(654,34,name(edge.dst),16,ink,600)+label(654,58,code(edge.dst),13,muted)+
        '<path d="M253 42h278l-8 -5m8 5-8 5" fill="none" stroke="'+color+'" stroke-width="2"/>'+
        label(392,30,predicates[edge.verb],14,accent,600)+label(392,63,osi.kinds[edge.kind],14,muted)+
        label(392,90,levels,12,muted)+'</g>';
    }
    return svg+'</svg>';
  }
  async function exportMap(format){
    const session=generation, name="clueknot-"+graphMode+"."+format;
    try{
      const svg=graphMode==="osi"?osiDrawing():networkDrawing();
      if(format==="svg") return download(new Blob([svg],{type:"image/svg+xml"}),name);
      const image=new Image();
      image.src="data:image/svg+xml;charset=utf-8,"+encodeURIComponent(svg);
      await image.decode();
      if(session!==generation) return;
      const canvas=document.createElement("canvas");
      const factor=Math.min(2,8192/Math.max(image.width,image.height),Math.sqrt(15000000/(image.width*image.height)));
      canvas.width=Math.round(image.width*factor); canvas.height=Math.round(image.height*factor);
      canvas.getContext("2d").drawImage(image,0,0,canvas.width,canvas.height);
      const blob=await new Promise(resolve=>canvas.toBlob(resolve,"image/png"));
      if(!blob) throw Error();
      if(session===generation) download(blob,name);
    }catch{if(session===generation) notice("Не удалось сохранить схему. Проверьте доступность загрузок в браузере.");}
  }
  return {themeButton,theme,toolbar,expand,exit,mount,minimap,download,exportMap};
})();
