/* A bounded view of observed relations. No inference from shared membership. */
(() => {
  'use strict';
  const ui=window.ODYSAFE_I18N;
  document.querySelectorAll('[data-relations]').forEach(panel => {
    let data;try{data=JSON.parse(panel.dataset.payload)}catch(_){return}
    const $=selector=>panel.querySelector(selector),NS='http://www.w3.org/2000/svg';
    const svg=$('[data-relation-svg]'),mapScroll=svg.parentElement,inspector=$('[data-relation-details]'),search=$('[data-relation-search]');
    const nodes=Array.isArray(data.nodes)?data.nodes:[],counts=new Map((data.summary||[]).map(item=>[item.host,item.count]));
    const hosts=nodes.filter(item=>item.kind==='host').map(item=>({...item,count:counts.get(item.host)||0}));
    hosts.sort((a,b)=>Number(Boolean(b.primary))-Number(Boolean(a.primary))||b.count-a.count||String(a.host).localeCompare(String(b.host)));
    const byId=new Map(hosts.map(item=>[item.id,item])),edges=(data.host_edges||[]).filter(edge=>byId.has(edge.source)&&byId.has(edge.target)&&edge.source!==edge.target);
    const initial=hosts.find(item=>item.primary)||hosts[0];
    const kinds={initiated:{label:'Requête liée',color:'#76c99d'},navigation:{label:'Navigation observée',color:'#78a8ed'},popup:{label:'Ouvre un onglet',color:'#e7bb68'},http_redirect:{label:'Redirection HTTP',color:'#b69ae9'}};
    const priorities={http_redirect:0,navigation:1,popup:2,initiated:3};
    const resourceLabels={document:'Document',script:'Script',stylesheet:'Feuille de style',css:'Feuille de style',
      image:'Image',font:'Police',media:'Média',xhr:'XHR',fetch:'Fetch',ping:'Ping',
      websocket:'WebSocket',eventsource:'EventSource',manifest:'Manifeste',resource:'Ressource'};
    let root=initial?.id,selected=root,selectedLink=null,localView=false,inspectorOpen=false,
      view='hosts',page=0,scale=1,pan={x:0,y:0},drag=null,scene=null,width=1000,height=620;
    const PAGE_SIZE=6;
    const text=(tag,value,className)=>{const el=document.createElement(tag);el.textContent=(tag==='code'||tag==='h3'||tag==='strong'&&value.includes('.'))?value:ui.t(value);if(className)el.className=className;return el};
    const element=(tag,attributes={})=>{const el=document.createElementNS(NS,tag);Object.entries(attributes).forEach(([key,value])=>el.setAttribute(key,String(value)));return el};
    const name=item=>item.host==='unknown'?ui.t('Hôte non identifié'):String(item.host||item.label||ui.t('Hôte non identifié'));
    const matches=item=>{
      let query=search.value.trim();
      if(/^https?:\/\//i.test(query)){
        try{query=new URL(query).hostname;}catch(_){}
      }
      return name(item).toLocaleLowerCase().includes(query.toLocaleLowerCase());
    };
    const relationInfo=edge=>kinds[edge.type||edge.mechanism]||{label:'Lien observé',color:'#a1aab7'};
    const resetCamera=()=>{scale=1;pan={x:0,y:0}};
    const transform=()=>{if(scene)scene.setAttribute('transform',`translate(${pan.x+width/2} ${pan.y+height/2}) scale(${scale}) translate(${-width/2} ${-height/2})`)};
    const pairKey=(source,target)=>JSON.stringify([source,target]);
    const labelForType=type=>resourceLabels[type]?ui.t(resourceLabels[type]):type;
    const countsText=(counts,label=String)=>Object.entries(counts||{}).map(([key,count])=>`${label(key)} × ${count}`).join(' · ');
    const positionKey=()=>svg.contains(document.activeElement)?[document.activeElement.dataset.node,document.activeElement.dataset.edge]:[];
    function restoreMapFocus([node,edge]){
      if(node)svg.querySelector(`[data-node="${CSS.escape(node)}"]`)?.focus({preventScroll:true});
      if(edge)svg.querySelector(`[data-edge="${CSS.escape(edge)}"]`)?.focus({preventScroll:true});
    }
    function updateSelection(){
      for(const node of svg.querySelectorAll('[data-node],[data-edge]')){
        const active=selectedLink?node.dataset.edge===selectedLink.key:node.dataset.node===selected;
        node.classList.toggle('selected',active);
        node.setAttribute('aria-pressed',String(active));
      }
    }
    function selectHost(id){
      selected=id;selectedLink=null;inspectorOpen=true;inspector.hidden=false;
      $('[data-relation-inspector-link]').hidden=false;
      showHost(id);updateSelection();
    }
    function explore(id){
      if(!byId.has(id))return;
      localView=true;root=id;selected=id;selectedLink=null;inspectorOpen=true;
      search.value='';page=0;resetCamera();mapScroll.scrollTo(0,0);render();
    }
    function showOverview(){
      localView=false;root=initial?.id;selected=root;selectedLink=null;inspectorOpen=false;
      search.value='';page=0;resetCamera();mapScroll.scrollTo(0,0);render();
    }
    function showRelation(group){
      selectedLink=group;inspectorOpen=true;inspector.hidden=false;inspector.dataset.host='';
      $('[data-relation-inspector-link]').hidden=false;
      const {source,target,items}=group;
      inspector.replaceChildren(text('p','RELATION OBSERVÉE','eyebrow'),
        text('h3',`${name(byId.get(source))} → ${name(byId.get(target))}`));
      items.forEach(item=>appendEvidence(inspector,item));
      const link=text('a','Voir les requêtes vers la destination','button');
      link.href=`?section=network&q=${encodeURIComponent(byId.get(target).host)}`;
      inspector.append(link);updateSelection();
    }
    function appendEvidence(container,edge){
      const info=relationInfo(edge),line=text('div','','relation-proof');line.dataset.kind=edge.type;
      line.append(text('strong',info.label),
        text('p',`${name(byId.get(edge.source))} → ${name(byId.get(edge.target))}`),
        text('small',`${edge.count||1} observation(s)`));
      const types=countsText(edge.resource_types,labelForType),methods=countsText(edge.methods);
      if(types)line.append(text('p',types));
      if(methods)line.append(text('p',methods));
      const evidence=countsText(edge.evidence,basis=>basis==='referer'?ui.t('En-tête Referer'):ui.t('Initiateur fourni par le navigateur'));
      if(evidence)line.append(text('small',evidence));
      container.append(line);
    }
    function showHost(id){
      const resourcesOpen = inspector.dataset.host === id && inspector.querySelector('details')?.open;
      inspector.dataset.host = id || '';
      const item=byId.get(id);inspector.replaceChildren();if(!item){inspector.append(text('p','Aucun domaine disponible.'));return}
      inspector.append(text('p',item.primary?'DOMAINE PRINCIPAL':'DOMAINE OBSERVÉ','eyebrow'),text('h3',name(item)),text('p',`${item.count} requête${item.count===1?'':'s'} enregistrée${item.count===1?'':'s'}`,'relations-request-count'));
      const relevant=edges.filter(edge=>edge.source===id||edge.target===id);
      inspector.append(text('h4','Ses connexions directes'));
      relevant.forEach(edge=>appendEvidence(inspector,edge));
      if(!relevant.length)inspector.append(text('p','Aucun lien direct prouvé dans les données collectées. Sa présence dans la capture ne permet pas de déduire qui l’a appelé.','muted'));
      for(const [key,label] of [['connection_ips','Adresses IP de connexion'],['resolved_ips','Adresses IP issues du DNS']]){if(item[key]?.length){inspector.append(text('h4',label),text('p',item[key].join(', '),'mono'))}}
      const actions=text('div','','relations-detail-actions');
      if(!localView||id!==root){const button=text('button','Explorer ses connexions');button.type='button';button.addEventListener('click',()=>explore(id));actions.append(button)}
      const link=text('a','Voir les requêtes dans Réseau','button');link.href=`?section=network&q=${encodeURIComponent(item.host)}`;actions.append(link);inspector.append(actions);
      const resources=nodes.filter(node=>node.kind==='resource'&&node.host===item.host&&node.id.startsWith('request-'));
      if(resources.length){
        const types={};
        for(const resource of resources){const type=resource.resource_type||'resource';types[type]=(types[type]||0)+1;}
        inspector.append(text('p',countsText(types,labelForType),'muted'));
        const details=document.createElement('details');details.open=Boolean(resourcesOpen);
        details.append(text('summary',`${resources.length} ressource(s) collectée(s)`));
        const list=document.createElement('ul');
        resources.slice(0,30).forEach(resource=>{
          const li=document.createElement('li');
          li.append(text('small',[resource.method,labelForType(resource.resource_type||'resource'),resource.status||''].filter(Boolean).join(' · ')),
            text('code',resource.url||resource.label));list.append(li);
        });
        details.append(list);
        if(resources.length>30)details.append(text('p','Les 30 premières ressources sont affichées. Consultez Réseau pour la liste complète.','muted'));
        inspector.append(details);
      }
    }
    function addNode(item,x,y,isRoot,compact=false){
      const g=element('g',{class:`relation-domain${isRoot?' root':''}${compact?' compact':''}`,transform:`translate(${x} ${y})`,tabindex:0,role:'button','aria-label':ui.t('{host}, {count} requêtes. Afficher les détails.',{host:name(item),count:item.count})});g.dataset.node=item.id;
      const title=element('title');title.textContent=name(item);
      g.append(title,element('rect',compact?{x:-98,y:-23,width:196,height:46,rx:7}:{x:-120,y:-38,width:240,height:76,rx:9}));
      if(compact){
        const full=name(item);
        const label=element('text',{'text-anchor':'middle',class:'relation-domain-name',y:full.length>27?-8:-2});
        if(full.length<=27)label.textContent=full;
        else{
          const dot=full.lastIndexOf('.',25),split=dot>=10?dot+1:25;
          const first=element('tspan',{x:0}),second=element('tspan',{x:0,dy:11});
          first.textContent=full.slice(0,split);
          const tail=full.slice(split);
          second.textContent=tail.length>27?'…'+tail.slice(-26):tail;
          label.append(first,second);
        }
        const caption=element('text',{'text-anchor':'middle',class:'relation-domain-count',y:16});
        ui.setText(caption,'{count} requête(s)',{count:item.count});
        g.append(label,caption);
        g.addEventListener('click',()=>selectHost(item.id));
        g.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();selectHost(item.id)}});
        scene.append(g);
        return;
      }
      const words=name(item),lines=[];let remaining=words;
      while(remaining.length>29&&lines.length<2){let at=remaining.lastIndexOf('.',29);if(at<12)at=29;else at++;lines.push(remaining.slice(0,at));remaining=remaining.slice(at)}
      lines.push(remaining.length>29?remaining.slice(0,26)+"…":remaining);const label=element('text',{'text-anchor':'middle',class:'relation-domain-name',y:lines.length===1?-5:-15});lines.forEach((line,index)=>{const span=element('tspan',{x:0,dy:index?16:0});span.textContent=line;label.append(span)});g.append(label);
      const caption=element('text',{'text-anchor':'middle',class:'relation-domain-count',y:lines.length===3?32:lines.length===2?25:19});ui.setText(caption,`${item.count} requête${item.count===1?'':'s'}`);g.append(caption);
      g.addEventListener('click',()=>selectHost(item.id));g.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();selectHost(item.id)}});scene.append(g);
    }
    function drawLink(source,target,group,offset=0,compact=false){
      const edge=group.items[0],info=relationInfo(edge),side=compact?98:120;
      const sign=target.x>=source.x?1:-1,sameColumn=source.x===target.x;
      const start=source.x+sign*side,end=target.x+(sameColumn?side:-sign*side);
      const bend=sameColumn?28+Math.abs(offset):Math.max(14,Math.abs(end-start)*.48);
      const y1=source.y+offset,y2=target.y+offset;
      const d=`M ${start} ${y1} C ${start+sign*bend} ${y1}, ${end+(sameColumn?bend:-sign*bend)} ${y2}, ${end} ${y2}`;
      const label=`${name(byId.get(group.source))} → ${name(byId.get(group.target))} · ${group.items.map(item=>ui.t(relationInfo(item).label)).join(' / ')}`;
      const link=element('g',{class:'relation-edge',tabindex:0,role:'button','aria-label':label});
      link.dataset.edge=group.key;
      const title=element('title');title.textContent=label;
      const line=element('path',{d,stroke:info.color,class:'relation-connection',
        'marker-end':`url(#relation-arrow-${kinds[edge.type]?edge.type:'other'})`});
      if(edge.type==='popup')line.setAttribute('stroke-dasharray','6 5');
      link.append(title,element('path',{d,class:'relation-edge-hit'}),line);
      link.addEventListener('click',()=>showRelation(group));
      link.addEventListener('keydown',event=>{if(event.key==='Enter'||event.key===' '){event.preventDefault();showRelation(group)}});
      scene.append(link);
    }
    function setupCanvas(canvasWidth,canvasHeight,minWidth){
      width=canvasWidth;height=canvasHeight;
      svg.style.minWidth=`${minWidth}px`;svg.style.height=`${height}px`;
      svg.setAttribute('viewBox',`0 0 ${width} ${height}`);
      svg.replaceChildren();
      const defs=element('defs');
      for(const [kind,info] of Object.entries({...kinds,other:{color:'#a1aab7'}})){const marker=element('marker',{id:`relation-arrow-${kind}`,viewBox:'0 0 10 10',refX:9,refY:5,markerWidth:7,markerHeight:7,orient:'auto'});marker.append(element('path',{d:'M 0 0 L 10 5 L 0 10 z',fill:info.color}));defs.append(marker)}svg.append(defs);scene=element('g');svg.append(scene);transform();
    }
    function hostMap(layoutOnly = false){
      const focused = positionKey();
      const item=byId.get(root),connected=edges.filter(edge=>edge.source===root||edge.target===root),ids=[...new Set(connected.map(edge=>edge.source===root?edge.target:edge.source))];
      const neighbors=ids.map(id=>byId.get(id)).filter(matches).sort((a,b)=>b.count-a.count||name(a).localeCompare(name(b)));
      const pages=Math.max(1,Math.ceil(neighbors.length/PAGE_SIZE));page=Math.min(page,pages-1);const shown=neighbors.slice(page*PAGE_SIZE,(page+1)*PAGE_SIZE);
      setupCanvas(Math.max(760,mapScroll.clientWidth),620,760);
      if(!item){ui.setText($('[data-relation-heading]'),'Aucune donnée réseau disponible');ui.setText($('[data-relation-explanation]'),'Cette investigation ne contient pas de domaines collectés.');showHost(null);$('[data-relation-previous]').disabled=true;$('[data-relation-next]').disabled=true;const empty=element('text',{x:32,y:70,class:'relation-svg-empty'});ui.setText(empty,'Aucun domaine collecté pour cette investigation.');scene.append(empty);return}
      const positions=new Map([[root,{x:155,y:310}]]);shown.forEach((neighbor,index)=>positions.set(neighbor.id,{x:width-155,y:shown.length===1?310:65+index*(490/Math.max(1,shown.length-1))}));
      const visible=connected.filter(edge=>positions.has(edge.source)&&positions.has(edge.target));const pairs=new Map();visible.forEach(edge=>{const key=[edge.source,edge.target].sort().join('|');if(!pairs.has(key))pairs.set(key,[]);pairs.get(key).push(edge)});
      pairs.forEach(group=>group.forEach((edge,index)=>drawLink(positions.get(edge.source),positions.get(edge.target),
        {source:edge.source,target:edge.target,items:[edge],key:JSON.stringify([edge.source,edge.target,edge.type])},(index-(group.length-1)/2)*9)));
      addNode(item,155,310,true);shown.forEach(neighbor=>{const p=positions.get(neighbor.id);addNode(neighbor,p.x,p.y,false)});
      restoreMapFocus(focused);updateSelection();
      if(!shown.length){const empty=element('text',{x:width/2,y:300,class:'relation-svg-empty'});ui.setText(empty,search.value?'Aucune connexion ne correspond à la recherche.':'Aucune connexion directe prouvée.');scene.append(empty)}
      if (layoutOnly) return;
      $('[data-relation-heading]').textContent=name(item);
      ui.setText($('[data-relation-explanation]'),' {count} requête(s) vers ce domaine · {linked} autre(s) domaine(s) directement relié(s) par les preuves.'.trim(),{count:item.count,linked:ids.length});
      ui.setText($('[data-relation-page]'),neighbors.length?`${page*PAGE_SIZE+1}–${Math.min((page+1)*PAGE_SIZE,neighbors.length)} sur ${neighbors.length} domaines liés`:'Aucun lien à afficher');
      $('[data-relation-previous]').disabled=page===0;$('[data-relation-next]').disabled=page>=pages-1;
      showDirectory();
      if(selectedLink)showRelation(selectedLink);else showHost(selected);
    }
    // Layout groups are based on observed links. They never change arrow direction.
    const topology = (() => {
      const adjacency = new Map(hosts.map(host => [host.id, {out: [], in: []}]));
      for (const edge of edges) {
        adjacency.get(edge.source).out.push(edge);
        adjacency.get(edge.target).in.push(edge);
      }
      const groups = [], isolated = [], visited = new Map();
      const rank = (a,b) => (priorities[a.type]??4)-(priorities[b.type]??4) || (b.count||0)-(a.count||0);
      for (const candidate of [initial,...hosts]) {
        if (!candidate || visited.has(candidate.id)) continue;
        const links = adjacency.get(candidate.id);
        if (candidate!==initial && !links.out.length && !links.in.length) {
          isolated.push(candidate); visited.set(candidate.id,null); continue;
        }
        const group = [{id:candidate.id,depth:0,parent:null}];
        groups.push(group);
        visited.set(candidate.id, group[0]);
        for (let i=0;i<group.length;i++) {
          const current=group[i], links=adjacency.get(current.id);
          const neighbors=[...links.out.sort(rank).map(e=>e.target), ...links.in.sort(rank).map(e=>e.source)];
          for(const id of neighbors) {
            if(visited.has(id))continue;
            const node={id,depth:current.depth+1,parent:current.id};
            visited.set(id,node);group.push(node);
          }
        }
      }
      return {groups,isolated,nodes:visited};
    })();

    function listHosts(container,items,choose) {
      container.replaceChildren();
      for(const host of items.slice(0,120)) {
        const button=text('button','','relations-directory-item');
        button.type='button';
        button.append(text('strong',name(host)),text('small',ui.t('{count} requête(s)',{count:host.count})));
        button.addEventListener('click',()=>choose(host.id));
        container.append(button);
      }
      if(items.length>120)container.append(text('p','Affinez la recherche pour afficher d’autres domaines.','muted'));
    }

    function showDirectory() {
      const matching=hosts.filter(matches);
      ui.setText($('[data-relation-directory-title]'),'Tous les domaines observés ({count})',{count:matching.length});
      listHosts($('[data-relation-directory]'),matching,explore);
    }

    function overviewMap(layoutOnly=false) {
      const focused=positionKey();
      const matching=[...topology.nodes.values()].filter(node=>node&&node.id!==initial?.id&&matches(byId.get(node.id)));
      const perPage=18,pages=Math.max(1,Math.ceil(matching.length/perPage));
      page=Math.min(page,pages-1);
      const visible=new Set(initial?[initial.id]:[]);
      for(const node of matching.slice(page*perPage,(page+1)*perPage)) {
        let current=node;
        // Deep and wide investigations get pages with nearby context.
        for(let i=0;current&&i<3;i++) {
          visible.add(current.id); current=topology.nodes.get(current.parent);
        }
      }
      const bands=[];
      let widest=1,top=24;
      for(const group of topology.groups) {
        const columns=new Map();
        for(const node of group) {
          if(!visible.has(node.id))continue;
          if(!columns.has(node.depth))columns.set(node.depth,[]);
          columns.get(node.depth).push(node.id);
        }
        if(!columns.size)continue;
        const rows=Math.max(...[...columns.values()].map(column=>column.length));
        const bandHeight=Math.max(98,rows*62);
        const separate=group[0].id!==initial?.id;
        if(separate)top+=26;
        bands.push({columns,top,bandHeight,separate});
        widest=Math.max(widest,columns.size);top+=bandHeight+24;
      }
      const minWidth=290+(widest-1)*238;
      setupCanvas(Math.max(mapScroll.clientWidth,minWidth),Math.max(300,top),minWidth);
      const positions=new Map();
      for(const band of bands) {
        if(band.separate) {
          const label=element('text',{x:18,y:band.top-9,class:'relation-svg-empty'});
          ui.setText(label,'Groupe sans lien observé avec le point de départ');
          scene.append(label);
        }
        const step=band.columns.size===1?0:Math.min(310,(width-268)/(band.columns.size-1));
        let index=0;
        for(const column of band.columns.values()) {
          const x=band.columns.size===1?width/2:116+index*step;
          column.forEach((id,row)=>positions.set(id,{
            x,y:band.top+band.bandHeight/2+(row-(column.length-1)/2)*62
          }));
          index++;
        }
      }
      const pairs=new Map();
      for(const edge of edges) {
        if(!positions.has(edge.source)||!positions.has(edge.target))continue;
        const key=pairKey(edge.source,edge.target);
        if(!pairs.has(key))pairs.set(key,{key,source:edge.source,target:edge.target,items:[]});
        pairs.get(key).items.push(edge);
      }
      for(const group of pairs.values()) {
        group.items.sort((a,b)=>(priorities[a.type]??4)-(priorities[b.type]??4));
        const source=positions.get(group.source),target=positions.get(group.target);
        const reciprocal=pairs.has(pairKey(group.target,group.source));
        const first=source.x<target.x||source.x===target.x&&source.y<target.y;
        drawLink(source,target,group,reciprocal?(first?-7:7):0,true);
      }
      for(const [id,position] of positions)addNode(byId.get(id),position.x,position.y,id===initial?.id,true);
      if(!positions.size) {
        const empty=element('text',{x:20,y:55,class:'relation-svg-empty'});
        ui.setText(empty,'Aucune relation réseau à afficher.');
        scene.append(empty);
      }
      restoreMapFocus(focused);updateSelection();
      if(layoutOnly)return;
      ui.setText($('[data-relation-heading]'),'Vue d’ensemble des relations');
      ui.setText($('[data-relation-explanation]'),'Suivez les flèches depuis le domaine soumis. Sélectionnez un domaine ou un lien pour examiner ses preuves.');
      ui.setText($('[data-relation-page]'),matching.length?'Groupes de domaines · page {page} sur {total}':'Aucun autre domaine lié dans cette vue',
        {page:page+1,total:pages});
      $('[data-relation-previous]').disabled=page===0;
      $('[data-relation-next]').disabled=page>=pages-1;
      const isolated=topology.isolated.filter(matches);
      $('[data-relation-isolated]').hidden=!isolated.length;
      ui.setText($('[data-relation-isolated-title]'),'Domaines sans lien attribuable ({count})',{count:isolated.length});
      listHosts($('[data-relation-isolated-list]'),isolated,selectHost);
      showDirectory();
      inspector.hidden=!inspectorOpen;
      if(inspectorOpen){if(selectedLink)showRelation(selectedLink);else showHost(selected);}
    }
    function paths(){
      const browser=view==='browser',query=search.value.trim().toLocaleLowerCase();const all=(browser?data.browser_paths:data.redirects)||[];
      const filtered=all.filter(edge=>`${edge.source} ${edge.target}`.toLocaleLowerCase().includes(query)),pages=Math.max(1,Math.ceil(filtered.length/20));page=Math.min(page,pages-1);
      ui.setText($('[data-relation-heading]'),browser?'Les déplacements observés dans le navigateur':'Les redirections HTTP enregistrées');
      ui.setText($('[data-relation-explanation]'),browser?'Chaque ligne montre un déplacement réellement observé ou l’ouverture d’un onglet. Les appels de scripts et d’images ne figurent pas dans cette vue.':'Chaque ligne relie l’URL d’une requête à sa destination de redirection. Une ressource redirigée ne signifie pas que la page principale a changé.');
      const list=$('[data-relation-paths]');list.replaceChildren();
      filtered.slice(page*20,(page+1)*20).forEach((edge,index)=>{const card=text('article','','relations-path');const info=relationInfo({type:edge.mechanism||'http_redirect'});card.append(text('span',`${page*20+index+1}`,'relations-path-number'));const values=text('div','','relations-path-values');values.append(text('code',edge.source));const transition=text('p',`→ ${ui.t(info.label)}${edge.status?' · HTTP '+edge.status:''}`,'relations-path-transition');transition.style.color=info.color;values.append(transition,text('code',edge.target));card.append(values);list.append(card)});
      if(!filtered.length)list.append(text('div',query?'Aucun passage ne correspond à votre recherche.':browser?'Aucun déplacement de navigation collecté. Consultez les domaines pour voir les connexions réseau.':'Aucune redirection HTTP collectée.','empty'));
      if(filtered.length>20){const controls=text('div','','relations-pagination');for(const [label,delta,disabled] of [['← Précédents',-1,page===0],['Suivants →',1,page===pages-1]]){const button=text('button',label);button.type='button';button.disabled=disabled;button.addEventListener('click',()=>{page+=delta;paths()});controls.append(button)}controls.append(text('span',`Page ${page+1} sur ${pages}`));list.append(controls)}
    }
    function renderMap(layoutOnly=false){
      panel.classList.toggle('relations-overview',!localView);
      if(localView){
        $('[data-relation-isolated]').hidden=true;
        inspector.hidden=false;hostMap(layoutOnly);
      }else overviewMap(layoutOnly);
    }
    function render(){
      const map=view==='hosts';
      $('[data-relation-hosts]').hidden=!map;
      $('[data-relation-paths]').hidden=map;
      $('[data-relation-home]').hidden=!map||!localView;
      if(map){
        $('[data-relation-inspector-link]').hidden=!inspectorOpen&&!localView;
        ui.setText($('[data-relation-map-title]'),localView?'Liens directs du domaine sélectionné':'Relations entre domaines');
        renderMap();
      }else paths();
    }
    panel.querySelectorAll('[data-relation-view]').forEach(button=>{button.addEventListener('click',()=>{view=button.dataset.relationView;page=0;panel.querySelectorAll('[data-relation-view]').forEach(tab=>{tab.setAttribute('aria-selected',String(tab===button));tab.tabIndex=tab===button?0:-1});$('#relations-content').setAttribute('aria-labelledby',button.id);resetCamera();render()});button.addEventListener('keydown',event=>{const tabs=[...panel.querySelectorAll('[data-relation-view]')];let index=tabs.indexOf(button);if(event.key==='ArrowRight')index=(index+1)%tabs.length;else if(event.key==='ArrowLeft')index=(index+tabs.length-1)%tabs.length;else if(event.key==='Home')index=0;else if(event.key==='End')index=tabs.length-1;else return;event.preventDefault();tabs[index].focus();tabs[index].click()})});
    search.addEventListener('input',()=>{page=0;render()});$('[data-relation-home]').addEventListener('click',showOverview);
    $('[data-relation-previous]').addEventListener('click',()=>{page=Math.max(0,page-1);mapScroll.scrollTo(0,0);renderMap()});$('[data-relation-next]').addEventListener('click',()=>{page++;mapScroll.scrollTo(0,0);renderMap()});
    $('[data-relation-fit]').addEventListener('click',()=>{resetCamera();mapScroll.scrollTo(0,0);transform()});panel.querySelectorAll('[data-relation-zoom]').forEach(button=>button.addEventListener('click',()=>{scale=Math.max(.65,Math.min(2,scale+(button.dataset.relationZoom==='in'?.15:-.15)));transform()}));
    svg.addEventListener('wheel',event=>{if(!event.ctrlKey&&!event.metaKey)return;event.preventDefault();scale=Math.max(.65,Math.min(2,scale+(event.deltaY<0?.1:-.1)));transform()},{passive:false});
    svg.addEventListener('pointerdown',event=>{if(event.target.closest('[data-node],[data-edge]'))return;drag={x:event.clientX,y:event.clientY,pan:{...pan}};svg.setPointerCapture(event.pointerId)});svg.addEventListener('pointermove',event=>{if(!drag)return;const ratio=width/svg.getBoundingClientRect().width;pan={x:drag.pan.x+(event.clientX-drag.x)*ratio,y:drag.pan.y+(event.clientY-drag.y)*ratio};transform()});svg.addEventListener('pointerup',()=>{drag=null});svg.addEventListener('pointercancel',()=>{drag=null});
    let lastWidth=0;new ResizeObserver(entries=>{const current=Math.round(entries[0].contentRect.width);if(current&&current!==lastWidth){lastWidth=current;if(view==='hosts')renderMap(true)}}).observe(mapScroll);
    const refreshLanguage=()=>{ui.setText($('[data-relation-total]'),`${hosts.length} domaine(s) observé(s)`);render()};document.addEventListener('odysafe:languagechange',refreshLanguage);refreshLanguage();
  });
})();
