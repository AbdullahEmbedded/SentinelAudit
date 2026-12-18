// Development transport variant. Only called with the authenticated gateway projection.
// No browser imports of the analyzers. Server-side exact schema and fixed labels are required.
function verified(report){
 if(!report||report.version!=='external-review-1'||!Array.isArray(report.sections)||report.sections.length>11||
    !Array.isArray(report.missing)||report.missing.length>11)throw Error('Review unavailable');
 return report;
}
export function json(report){return JSON.stringify(verified(report),null,2);}
export function markdown(report){
 const {sections,missing}=verified(report);
 const lines=['# Offline assessment summary','','Provisional. Counts describe review cues or external records, not unique vulnerabilities.',
 'Not supplied — '+(missing.join(', ')||'none')];
 for(const s of sections){
   lines.push('','## '+s.tool+' ('+s.origin+')'+(s.rejected?' — rejected':''));
   if(s.selector)lines.push('Profile '+s.selector);
   if(s.sourceStatus)lines.push('Source '+s.sourceStatus+' • omitted findings '+s.omittedFindings+' • omitted diagnostics '+s.omittedDiagnostics);
   for(const r of s.rules){
     lines.push('','### '+r.id+' · '+r.title,
       r.coverage+' • '+r.flags+' flagged • '+r.gaps+' gaps • '+r.observations+' observations • '+r.severity,
       r.remedy);
   }
   if(s.origin==='imported'){
     lines.push('','Inventory '+s.inventory+' • groups '+s.groups+' • seen '+s.seen+' • omitted by cap '+s.omitted);
     for(const rec of s.records)lines.push('- Record '+rec.ordinal+' · '+rec.kind+' · '+rec.severity);
   }
 }
 return lines.join('\n');
}
// Detached browser component. No network, raw HTML, storage, automatic downloads or navigation.
export function panel(report,doc=document){
 const {sections,missing}=verified(report);
 function el(name,text){
   const n=doc.createElement(name);
   if(text!==undefined)n.textContent=String(text);
   return n;
 }
 const root=el('section');
 root.setAttribute('aria-label','Offline assessment summary');
 root.append(el('h2','Offline assessment summary'),
  el('p','Provisional checks. Imported rows are unverified. Counts are not unique vulnerabilities.'),
  el('p','Not supplied — '+(missing.join(', ')||'none')));
 const select=el('select');
 select.setAttribute('aria-label','Filter checks by origin');
 for(const origin of ['all','native','imported']){
   const option=el('option',origin);option.value=origin;select.append(option);
 }
 const output=el('div'), status=el('p');
 status.setAttribute('role','status');
 root.append(select,status,output);
 function draw(){
   output.replaceChildren();
   const view=sections.filter(s=>select.value==='all'||s.origin===select.value);
   status.textContent=view.length+' of '+sections.length+' sections shown';
   for(const s of view){
     const a=el('article');
     a.append(el('h3',s.tool+' · '+s.origin+(s.rejected?' · rejected':'')));
     if(s.selector)a.append(el('p','Profile '+s.selector));
     if(s.sourceStatus)a.append(el('p','Source '+s.sourceStatus+' · omitted findings '+s.omittedFindings+' · omitted diagnostics '+s.omittedDiagnostics));
     for(const r of s.rules){
       a.append(el('h4',r.id+' · '+r.title),
         el('p',r.coverage+' · '+r.flags+' flagged · '+r.gaps+' gaps · '+r.observations+' observations · '+r.severity),
         el('p',r.remedy));
     }
     if(s.origin==='imported'){
       a.append(el('p','Inventory '+s.inventory+' · groups '+s.groups+' · seen '+s.seen+' · omitted by cap '+s.omitted));
       for(const rec of s.records)a.append(el('p','Record '+rec.ordinal+' · '+rec.kind+' · '+rec.severity));
     }
     output.append(a);
   }
 }
 select.addEventListener('change',draw);draw();
 for(const [name,render] of [['Markdown',markdown],['JSON',json]]){
   const details=el('details');
   details.append(el('summary',name+' · all sections regardless of filter'),el('pre',render(report)));
   root.append(details);
 }
 return root;
}
