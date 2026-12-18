// No scanner import or local fallback. The server only validates a future admitted broker's output.
import {z} from 'zod';

export const kinds=['docker','http','dependencies','openapi','configuration','sarif','trivy','opengrep','zap','gitleaks','cyclonedx'] as const;
type Kind=typeof kinds[number];
const kind=z.enum(kinds);
const id=z.string().uuid();
const count=z.number().int().min(0).max(1000000);
const selected=z.array(kind).min(1).max(kinds.length).refine(v=>new Set(v).size===v.length);
export const requestSchema=z.object({inspection:id,attempt:id,selection:selected}).strict();
const metadata:Record<string,string[]>={
 "SA-OBS-01": [
  "Missing nosniff policy",
  "low",
  "Review MIME types and set X-Content-Type-Options to nosniff."
 ],
 "SA-OBS-02": [
  "No observed framing restriction",
  "medium",
  "Review intended embedding and set an enforcing frame-ancestors policy."
 ],
 "SA-OBS-03": [
  "Referrer policy outside selected subset",
  "low",
  "Consider no-referrer, same-origin or strict-origin-when-cross-origin."
 ],
 "SA-OBS-04": [
  "No explicit feature permissions policy",
  "low",
  "Define an explicit Permissions-Policy for required browser features."
 ],
 "SA-OBS-05": [
  "Sensitive response lacks no-store",
  "medium",
  "Review storage needs and consider Cache-Control: no-store."
 ],
 "SA-DEP-01": [
  "Non-exact registry requirement",
  "low",
  "Review version ranges and enforce a reviewed lockfile during installation."
 ],
 "SA-DEP-02": [
  "Cleartext dependency source",
  "medium",
  "Use a verified encrypted source and review content integrity."
 ],
 "SA-DEP-03": [
  "External source without full commit pin",
  "medium",
  "Review source ownership and bind the dependency to a verified immutable revision."
 ],
 "SA-DEP-04": [
  "Install lifecycle hook declared",
  "low",
  "Review lifecycle scripts and restrict automatic execution."
 ],
 "SA-DEP-05": [
  "Secure transport requirement disabled",
  "medium",
  "Enable secure-http and TLS verification."
 ],
 "SA-OAS-01": [
  "Missing security declaration or anonymous alternative",
  "medium",
  "Confirm public intent or require a declared security scheme."
 ],
 "SA-OAS-02": [
  "Cleartext server declaration",
  "medium",
  "Review transport requirements and configure an HTTPS endpoint."
 ],
 "SA-OAS-03": [
  "API key declared in query",
  "medium",
  "Use a protected header and redact credentials from logs."
 ],
 "SA-OAS-04": [
  "External reference declared",
  "low",
  "Review and pin trusted dependencies before offline bundling."
 ],
 "SA-CFG-01": [
  "Debug mode explicitly enabled",
  "medium",
  "Disable debug mode in deployed profiles and check the effective environment."
 ],
 "SA-CFG-02": [
  "Cookie secure flag disabled",
  "medium",
  "Review HTTPS termination and enable secure session and CSRF cookies."
 ],
 "SA-CFG-03": [
  "Session cookie readable by scripts",
  "medium",
  "Review client access and enable HttpOnly for session cookies."
 ],
 "SA-CFG-04": [
  "Wildcard host allowance",
  "low",
  "Review reverse proxy validation and restrict allowed hosts."
 ],
 "SA-CFG-05": [
  "Explicit TLS protection opt-out",
  "medium",
  "Check trusted proxies and enforce the required HTTPS or redirect policy."
 ],
 "SA-CFG-06": [
  "Error detail exposure configured",
  "medium",
  "Limit error details in production and keep diagnostics in protected logs."
 ],
 "SA-CFG-07": [
  "Potential literal application secret",
  "medium",
  "Verify whether the value is sensitive, move it to managed secret storage and rotate if exposed."
 ],
 "SA-DF-CAND-02": [
  "Unpinned base declaration",
  "medium",
  "Review and pin the trusted image digest."
 ],
 "SA-DF-CAND-03": [
  "Potentially sensitive variable name",
  "medium",
  "Use secure build inputs and runtime secret storage."
 ],
 "SA-DF-CAND-04": [
  "Broad permission declaration",
  "medium",
  "Review special bits, ownership and write permissions."
 ],
 "SA-DF-CAND-05": [
  "ADD source requires review",
  "variable",
  "Verify source integrity and archive handling."
 ],
 "SA-IMPORT-SARIF": [
  "SARIF external records",
  "unknown",
  "Review the originating analyzer rule and source context."
 ],
 "SA-IMPORT-TRIVY": [
  "Trivy external records",
  "unknown",
  "Confirm the affected component or setting and review the vendor guidance."
 ],
 "SA-IMPORT-OPENGREP": [
  "Opengrep external records",
  "unknown",
  "Validate the reported code pattern and review the matched rule."
 ],
 "SA-IMPORT-ZAP": [
  "OWASP ZAP external records",
  "unknown",
  "Confirm the alert against the authorized assessment record."
 ],
 "SA-IMPORT-GITLEAKS": [
  "Gitleaks external records",
  "unknown",
  "Check the finding privately and revoke exposed credentials if confirmed."
 ],
 "SA-IMPORT-CYCLONEDX": [
  "CycloneDX external records",
  "unknown",
  "Check component applicability and advisory status against the reviewed SBOM."
 ]
};
const prefix:Partial<Record<Kind,string>>={docker:'SA-DF-CAND-',http:'SA-OBS-',dependencies:'SA-DEP-',openapi:'SA-OAS-',configuration:'SA-CFG-'};
const coverage=z.enum(['rejected','unavailable','unassessed','partial','not-applicable','evaluated-subset']);
const row=z.object({id:z.string().max(40),coverage,observations:count,flags:count,gaps:count,
 title:z.string().max(120),remedy:z.string().max(240),severity:z.enum(['unknown','medium','low','mixed','variable'])}).strict();
const section=z.object({tool:kind,origin:z.enum(['native','imported']),rejected:z.boolean(),rules:z.array(row).min(1).max(7),
 selector:z.enum(['npm','composer','django-json-v1','spring-json-v1']).optional(),
 sourceStatus:z.enum(['unassessed','partial','supported-subset-only']).optional(),
 omittedDiagnostics:count.optional(),omittedFindings:count.optional(),
 inventory:count.optional(),groups:count.optional(),omitted:count.optional(),seen:count.optional(),
 records:z.array(z.object({ordinal:count,kind:z.enum(['secret','advisory','configuration','alert','advisory-record','pattern','result']),
 severity:z.enum(['info','unknown','low','medium','high','critical'])}).strict()).max(128).optional()
}).strict();
const result=z.object({version:z.literal('external-review-1'),sections:z.array(section).max(11),missing:z.array(kind).max(11)}).strict();
function requireValid(ok:boolean):asserts ok{if(!ok)throw Error('Unavailable');}
function validate(value:unknown,picks:readonly Kind[]){
 const r=result.parse(value);
 const wanted=kinds.filter(k=>picks.includes(k));
 requireValid(JSON.stringify(r.missing)===JSON.stringify(kinds.filter(k=>!picks.includes(k)))&&r.sections.length===wanted.length);
 r.sections.forEach((s,i)=>{
  requireValid(s.tool===wanted[i]);
  const pre=prefix[s.tool];
  const ids=pre?Object.keys(metadata).filter(k=>k.startsWith(pre)):['SA-IMPORT-'+s.tool.toUpperCase()];
  requireValid(s.rules.length===ids.length&&s.origin===(pre?'native':'imported'));
  s.rules.forEach((f,j)=>{
   requireValid(f.id===ids[j]);
   const [title,level,remedy]=metadata[f.id];
   requireValid(f.title===title&&f.remedy===remedy&&
     (level==='variable'?['low','medium','mixed','variable'].includes(f.severity):f.severity===level));
   requireValid(f.flags<=f.observations&&s.rejected===(f.coverage==='rejected'));
   if(s.rejected)requireValid(f.flags+f.gaps+f.observations===0);
   else if(s.tool!=='docker')requireValid(f.coverage===(f.gaps?(f.observations?'partial':'unavailable'):f.observations?'evaluated-subset':'not-applicable'));
  });
  if(s.tool==='http')requireValid(!s.rejected&&s.rules.every(f=>f.gaps===1&&f.flags===0&&f.observations===0));
  if(!pre){
   requireValid(s.records!==undefined&&s.records.length===s.rules[0].flags&&s.seen!==undefined&&s.seen<=512&&
    s.omitted!==undefined&&s.seen>=s.records.length+s.omitted&&s.inventory!==undefined&&s.groups!==undefined);
   const allowed:Record<string,string[]>={
    sarif:['result'],trivy:['advisory','configuration','secret'],opengrep:['pattern'],
    zap:['alert'],gitleaks:['secret'],cyclonedx:['advisory-record']
   };
   requireValid(s.rules[0].observations===s.records.length&&s.inventory<=512&&s.groups<=1537&&
     (s.tool==='cyclonedx'||!s.inventory)&&s.records.every(rec=>allowed[s.tool].includes(rec.kind))&&
     (s.tool!=='gitleaks'||s.records.every(rec=>rec.severity==='unknown')));
   if(s.tool==='gitleaks'&&!s.rejected)requireValid(s.groups===1&&s.rules[0].gaps===s.seen-s.records.length);
   if(s.tool==='sarif')requireValid(s.records.every(rec=>['unknown','high','medium','low','info'].includes(rec.severity)));
   if(s.tool==='zap')requireValid(s.records.every(rec=>rec.severity!=='critical'));
   if(s.rejected)requireValid(!s.groups&&!s.seen&&!s.inventory&&!s.omitted);
   else requireValid(s.groups>0);
   requireValid(s.rules[0].gaps>=s.seen-s.records.length&&(!s.omitted||s.records.length===128));
   let prior=0;
   for(const rec of s.records){requireValid(rec.ordinal>prior&&rec.ordinal<=s.seen);prior=rec.ordinal;}
   requireValid(s.omitted<=s.seen-prior);
  }else requireValid([s.records,s.inventory,s.groups,s.seen,s.omitted].every(x=>x===undefined));
  if(s.tool==='docker'&&s.rejected)requireValid(s.rules[3].severity==='variable');
  if(s.tool==='docker'&&!s.rejected){
   requireValid(s.sourceStatus!==undefined&&s.omittedDiagnostics!==undefined&&s.omittedFindings!==undefined);
   requireValid(s.rules.reduce((n,f)=>n+f.flags,0)<=48);
   if(s.sourceStatus==='unassessed')requireValid(s.rules.every(f=>!f.flags&&!f.gaps&&!f.observations));
   for(const f of s.rules)requireValid(f.gaps+f.observations-f.flags<=16);
   const add=s.rules[3];
   requireValid(add.flags===0?add.severity==='variable':
    add.severity==='medium'||add.severity==='low'||(add.severity==='mixed'&&add.flags>=2));
   const partial=s.rules.some(f=>f.coverage==='partial');
   requireValid((s.sourceStatus==='partial')===partial);
   if(s.omittedDiagnostics+s.omittedFindings)requireValid(s.rules.every(f=>f.coverage==='partial'));
   for(const f of s.rules)requireValid(f.coverage===(s.sourceStatus==='unassessed'?'unassessed':f.gaps?'partial':f.observations?'evaluated-subset':'not-applicable'));
  }else requireValid([s.sourceStatus,s.omittedDiagnostics,s.omittedFindings].every(x=>x===undefined));
  if(s.tool==='dependencies')requireValid(['npm','composer'].includes(s.selector??''));
  else if(s.tool==='configuration')requireValid(['django-json-v1','spring-json-v1'].includes(s.selector??''));
  else requireValid(s.selector===undefined);
 });
 return r;
}
export const scopeSchema=z.object({audit:id,owner:id,attempt:id,inspection:id,activeRun:id}).strict();
type Scope=z.infer<typeof scopeSchema>;
// Future supervisor must independently authenticate, debit, stage, contain,
// observe, clean up and verify the worker, then authenticate the whole reply.
interface Supervisor {
 currentRevision(scope:Readonly<Scope>,signal:AbortSignal):Promise<string>;
 review(scope:Readonly<Scope>,revision:string,selection:readonly Kind[],nonce:string,signal:AbortSignal):Promise<string>;
}
function admitted():Supervisor|undefined {return undefined;}
export async function project(current:()=>Scope,selection:Kind[],nonce:string,signal:AbortSignal){
 const before=Object.freeze(scopeSchema.parse(current()));
 const picks=Object.freeze(requestSchema.shape.selection.parse(selection));
 const supervisor=admitted();
 if(!supervisor||signal.aborted)return {status:'unavailable' as const};
 const revision=id.parse(await supervisor.currentRevision(before,signal));
 requireValid(!signal.aborted&&JSON.stringify(scopeSchema.parse(current()))===JSON.stringify(before));
 const raw=await supervisor.review(before,revision,picks,nonce,signal);
 requireValid(!signal.aborted&&typeof raw==='string'&&Buffer.byteLength(raw)<=135168);
 const reply=z.object({scope:scopeSchema,nonce:id,revision:id,status:z.literal('reviewed'),report:result}).strict().parse(JSON.parse(raw));
 requireValid(reply.revision===revision&&reply.nonce===nonce&&JSON.stringify(reply.scope)===JSON.stringify(before));
 const report=validate(reply.report,picks);
 requireValid(await supervisor.currentRevision(before,signal)===revision);
 requireValid(!signal.aborted&&JSON.stringify(scopeSchema.parse(current()))===JSON.stringify(before));
 return {status:'reviewed' as const,audit:before.audit,inspection:before.inspection,attempt:before.attempt,
   review:nonce,revision:reply.revision,report};
}
