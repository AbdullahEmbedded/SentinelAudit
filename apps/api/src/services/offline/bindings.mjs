// Private worker contract. No request body, URL, filename, or raw report is a context.
// The admitted supervisor supplies only plain, already validated, current snapshots.
import {check,object,own} from './core.mjs';
const uuid=x=>typeof x==='string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x);
const keys=['owner','audit','inspection','attempt','activeRun','revision'];
export function same(a,b){
 return object(a)&&object(b)&&keys.every(k=>own(a,k)&&own(b,k)&&uuid(a[k])&&a[k]===b[k]);
}
export function observation(ctx,item){
 check(same(ctx,item)&&item.kind==='http'&&item.source==='fixture'&&item.state==='completed'&&
  item.policyVersion==='SA-HEAD-1.0.0'&&uuid(item.run)&&item.run===item.policyRun&&
  item.method==='HEAD'&&item.https==='observed'&&item.certificate==='verified'&&
  Number.isInteger(item.status)&&item.status>=100&&item.status<=599);
 // SA-HEAD-1.0.0 retained presence markers only. No values for the five new
 // policies. Do not forward arbitrary properties, infer header absence, or issue I/O.
 return {transport:'verified-https',method:'HEAD',completed:true};
}
export function docker(ctx,item){
 check(same(ctx,item)&&item.kind==='docker'&&item.source==='ephemeral'&&uuid(item.policyRun)&&
  item.policyRun===item.currentPolicyRun&&item.current===true&&object(item.result));
 return item.result;
}

function staged(ctx,item,kind,source){
 check(same(ctx,item)&&item.kind===kind&&item.source===source&&item.state==='ready'&&
   uuid(item.artifact)&&typeof item.text==='string'&&item.text.length<=262144&&
   new TextEncoder().encode(item.text).length<=262144);
 return item.text;
}
export function dependencies(ctx,item){
 const text=staged(ctx,item,'dependencies','inspection');
 check((item.format==='npm'&&item.baseName==='package.json')||
       (item.format==='composer'&&item.baseName==='composer.json'));
 return {format:item.format,text};
}

export function openapi(ctx,item){
 const text=staged(ctx,item,'openapi','inspection');
 check(item.format==='openapi-json' && item.media==='application/json');
 return text;
}

export function configuration(ctx,item){
 const text=staged(ctx,item,'configuration','inspection');
 check(item.format==='settings-json'&&['django-json-v1','spring-json-v1'].includes(item.profile));
 return {profile:item.profile,text};
}

export const imports=Object.freeze(['sarif','trivy','opengrep','zap','gitleaks','cyclonedx']);
export function imported(ctx,item,kind){
 check(imports.includes(kind)&&item.format===kind&&item.media==='application/json');
 return staged(ctx,item,kind,'external-report');
}
