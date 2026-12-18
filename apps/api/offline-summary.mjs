// In-memory companion only. No ingestion or storage and no change to gateway wire format.
import {verified} from './src/services/offline/report.mjs';

function histogram(){
  return {critical:0,high:0,medium:0,low:0,info:0,unknown:0,mixed:0};
}
function add(bins,level,count) {
  const key=Object.hasOwn(bins,level)?level:'unknown';
  bins[key]+=count;
}
export function offlineSummary(input){
  const report=verified(input);
  const nativeFlags=histogram(), importedRecords=histogram();
  const rejected=[], incomplete=[], guidance=[];
  let omittedRecords=0, unclassifiedRecords=0, omittedFindings=0, omittedDiagnostics=0;
  for(const section of report.sections){
    if(section.rejected){ rejected.push(section.tool); continue; }
    if(section.rules.some(r=>r.gaps || ['unassessed','partial','unavailable'].includes(r.coverage))){
      incomplete.push(section.tool);
    }
    if(section.origin==='imported'){
      for(const r of section.records) add(importedRecords,r.severity,1);
      omittedRecords+=section.omitted;
      unclassifiedRecords+=section.seen-section.records.length-section.omitted;
    }else{
      omittedFindings+=section.omittedFindings??0;
      omittedDiagnostics+=section.omittedDiagnostics??0;
      for(const r of section.rules) add(nativeFlags,r.severity,r.flags);
    }
    for(const r of section.rules){
      if(r.flags) guidance.push({tool:section.tool,rule:r.id,origin:section.origin,remedy:r.remedy});
    }
  }
  return {scope:report.sections.map(s=>s.tool),missing:[...report.missing],rejected,incomplete,
    nativeFlags,importedRecords,omittedRecords,unclassifiedRecords,omittedFindings,omittedDiagnostics,
    guidance,notice:'Provisional. Native flags and unverified imported records are separate. Repeated records count separately. No unique vulnerability total or clean assessment is inferred.'};
}