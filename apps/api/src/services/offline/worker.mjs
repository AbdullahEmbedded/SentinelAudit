// Entrypoint for a separately qualified offline supervisor only. Never load in the web server.
import {check,object,list,own} from './core.mjs';
import {same,observation,dependencies,configuration,openapi,docker,imports,imported} from './bindings.mjs';
import {summarize} from './report.mjs';

const adapters=new Map([['http',observation],['docker',docker],['dependencies',dependencies],
 ['openapi',openapi],['configuration',configuration],...imports.map(x=>[x,imported])]);
export function evaluate(context,selection,staged){
 try{
  check(same(context,context)&&list(selection,11)&&selection.length>0&&selection.every(k=>adapters.has(k)));
  check(new Set(selection).size===selection.length && object(staged)&&Object.keys(staged).length===selection.length);
  const jobs=Object.create(null),artifacts=new Set();
  let bytes=0;
  for(const kind of selection){
    check(own(staged,kind));
    const item=staged[kind];
    const job=adapters.get(kind)(context,item,kind);
    if(kind!=='http'&&kind!=='docker'){
      check(!artifacts.has(item.artifact));artifacts.add(item.artifact);
      bytes+=new TextEncoder().encode(item.text).length;
      check(bytes<=1048576);
    }
    jobs[kind]=job;
  }
  const report=summarize(jobs);
  check(new TextEncoder().encode(JSON.stringify(report)).length<=131072);
  return {status:'reviewed',report};
 }catch{return {status:'unavailable'};}
}
