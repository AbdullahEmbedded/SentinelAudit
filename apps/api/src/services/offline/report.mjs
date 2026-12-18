import {check,object,own,list,review} from './core.mjs';
import {http} from './http.mjs';
import {dependencies} from './dependencies.mjs';
import {openapi} from './openapi.mjs';
import {configuration} from './configuration.mjs';
import {importReport} from './imports.mjs';

const df={
 'SA-DF-CAND-02':['Unpinned base declaration','medium','Review and pin the trusted image digest.'],
 'SA-DF-CAND-03':['Potentially sensitive variable name','medium','Use secure build inputs and runtime secret storage.'],
 'SA-DF-CAND-04':['Broad permission declaration','medium','Review special bits, ownership and write permissions.'],
 'SA-DF-CAND-05':['ADD source requires review','variable','Verify source integrity and archive handling.']
};
// Accept only a trusted, already authorized v0.3 result projection, never an upload.
// No USER classification, accepted findings, local paths or raw identities copied.
function docker(d){
 let omittedFindings=0,omittedDiagnostics=0;
 const addLevels=new Set(), incomplete=new Set();
 const result=review('docker',df,put=>{
   const ids=Object.keys(df);
   check(object(d)&&d.userPolicy==='excluded'&&d.profile==='SA-DF-EXP-prep-0.3'&&list(d.records,16));
   const unique=new Set(),seen=new Set();
   let partial=false;
   for(const row of d.records){
     check(object(row)&&typeof row.artifact==='string'&&/^[a-f0-9]{64}$/.test(row.artifact)&&!unique.has(row.artifact));
     unique.add(row.artifact);
     check(list(row.findings,48)&&list(row.coverage,4)&&row.coverage.length===4);
     const counts=new Map(ids.map(id=>[id,0]));
     for(const f of row.findings){
       check(object(f)&&counts.has(f.ruleId)&&typeof f.fingerprint==='string'&&/^[a-f0-9]{64}$/.test(f.fingerprint)&&!seen.has(f.fingerprint));
       seen.add(f.fingerprint);check(seen.size<=48);
       if(f.ruleId==='SA-DF-CAND-05'){
         check(['low','medium'].includes(f.severity));
         addLevels.add(f.severity);
       }
       counts.set(f.ruleId,counts.get(f.ruleId)+1);
     }
     let gap=false;
     for(const id of ids){
       const entries=row.coverage.filter(c=>c?.ruleId===id);
       check(entries.length===1);
       const status=entries[0].status;
       check(['partial','not-applicable','evaluated-supported-subset'].includes(status));
       check(status!=='not-applicable'||counts.get(id)===0);
       if(status==='partial'){gap=true;incomplete.add(id);put(id,'gap');}
       if(status==='evaluated-supported-subset'&&!counts.get(id))put(id,'clear');
       for(let i=0;i<counts.get(id);i++)put(id,'flag');
     }
     check(row.status===(gap?'partial':'supported-subset-only'));
     for(const n of [row.omittedFindings,row.omittedDiagnostics])check(Number.isSafeInteger(n)&&n>=0&&(!n||gap));
     omittedFindings+=row.omittedFindings;
     omittedDiagnostics+=row.omittedDiagnostics;
     check(omittedFindings<=1000000 && omittedDiagnostics<=1000000);
     if(row.omittedFindings||row.omittedDiagnostics)check(row.coverage.every(c=>c.status==='partial'));
     partial ||= gap;
   }
   check(d.status===(!d.records.length?'unassessed':partial?'partial':'supported-subset-only'));
 });
 if(result.rejected)return result;
 for(const rule of result.rules){
   if(d.status==='unassessed')rule.coverage='unassessed';
   else if(incomplete.has(rule.id))rule.coverage='partial';
   if(rule.id==='SA-DF-CAND-05'&&addLevels.size)rule.severity=addLevels.size>1?'mixed':[...addLevels][0];
 }
 return {...result,sourceStatus:d.status,omittedFindings,omittedDiagnostics};
}
const valid=new WeakSet();
function seal(x){
 if(x&&typeof x==='object'){for(const v of Object.values(x))seal(v);Object.freeze(x);}
 return x;
}
const selectors=['docker','http','dependencies','openapi','configuration','sarif','trivy','opengrep','zap','gitleaks','cyclonedx'];
// One trusted in-memory current assessment per call. No authorizing or session role.
export function summarize(jobs){
 check(object(jobs)&&Object.keys(jobs).every(k=>selectors.includes(k)));
 const sections=[];
 for(const k of selectors){
   if(!own(jobs,k))continue;
   const input=jobs[k];
   const r=k==='docker'?docker(input):k==='http'?http(input):
    k==='openapi'?openapi(input):k==='dependencies'?dependencies(input?.format,input?.text):
    k==='configuration'?configuration(input?.profile,input?.text):importReport(k,input);
   if(k==='dependencies'&&['npm','composer'].includes(input?.format))r.selector=input.format;
   if(k==='configuration'&&['django-json-v1','spring-json-v1'].includes(input?.profile))r.selector=input.profile;
   sections.push(r);
 }
 const missing=selectors.filter(k=>!own(jobs,k));
 const result=seal({version:'external-review-1',sections,missing});
 valid.add(result);
 return result;
}
export function verified(report){check(valid.has(report));return report;}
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
