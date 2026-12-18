import { it, expect } from 'vitest';
import { randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtempSync,mkdirSync,writeFileSync,linkSync,rmSync } from 'node:fs';
import { interpret, summarize, limits } from './services/docker-user.js';
import { inspectDockerfiles } from './services/docker-workspace.js';

const key={audit:randomUUID(),owner:randomUUID(),run:randomUUID(),attempt:randomUUID()};
const parse=(s:string,path='Dockerfile')=>interpret(path,Buffer.from(s));
it('uses only the last stage and last instruction with explicit UID semantics',()=>{
  const row=parse(' FROM alpine AS build\r\nUSER 1\r\nfrom scratch\r\nUser 2\r\n# USER nobody\r\nuser 0:staff');
  expect(row).toMatchObject({stage:2,line:6,reason:'root'});
  expect(parse('FROM alpine\nUSER root\nUSER 1:0').reason).toBe('numeric');
  expect(parse('FROM alpine AS build\nUSER 1\nFROM build').reason).toBe('inherited');
  expect(parse('FROM alpine\nUSER root\nFROM scratch').reason).toBe('inherited');
});
it('keeps names, missing evidence and expansions uncertain',()=>{
  for(const suffix of ['','\nUSER guest','\nARG U=root\nUSER $U','\nUSER ${U}']){
    const p=summarize(key,[parse('FROM alpine'+suffix)],0);
    expect(p.counts.indeterminate).toBe(1);
    expect(p.findings).toHaveLength(0);
  }
});
it('rejects ambiguous grammar even around a positive declaration',()=>{
  for(const text of ['FROM','USER 2','FROM alpine\nUSER 01','FROM x\nUSER 2147483648','FROM x\nUSER +1',
    'FROM x\nUSER 1 # text','FROM x\nUSER 1\nRUN <<EOF\nFROM x\nEOF','# syntax=docker/dockerfile:1\nFROM x\nUSER 1',
    'FROM x\nUSER 2\\\n0','FROM $BASE\nUSER 1','FROM x\nUSER 1\0','FROM x\nUSER é','FROM x\rUSER 2']){
    expect(summarize(key,[parse(text)],0).counts.unsupported).toBe(1);
  }
});
it('bounds bytes, physical lines and paths',()=>{
  expect(()=>parse('x'.repeat(limits.bytes+1))).toThrow();
  expect(parse('\n'.repeat(1024)).reason).toBe('limit');
  expect(parse('#'.repeat(1025)).reason).toBe('limit');
  for(const path of ['../Dockerfile','C:/Dockerfile','a/b/c/d/e/Dockerfile','[x]/Dockerfile'])expect(()=>parse('',path)).toThrow();
});
it('binds distinct minimal findings and rejects duplicate paths',()=>{
  const rows=['a','b'].map(d=>parse('FROM scratch\n# CANARY\nUSER root',d+'/Dockerfile'));
  const p=summarize(key,rows,0);
  expect(p).toEqual(summarize(key,[...rows].reverse(),0));
  expect(p.findings[0]).toMatchObject({priority:'Low',rule:'SA-DF-USER-01',version:'SA-DF-1.0.0',type:'policy'});
  expect(new Set(p.findings.map(f=>f.fingerprint)).size).toBe(2);
  expect(JSON.stringify(p)).not.toContain('CANARY');
  for(const field of Object.keys(key))expect(summarize({...key,[field]:randomUUID()},rows,0).files[0].fingerprint).not.toBe(p.files[0].fingerprint);
  expect(()=>summarize(key,[...rows,rows[0]],0)).toThrow();
});
async function workspace(fn:(root:string,source:string)=>Promise<void>){
  const root=mkdtempSync(join(tmpdir(),'df-test-'));
  try {const source=join(root,'source');mkdirSync(source);await fn(root,source);}
  finally {rmSync(root,{recursive:true,force:true});}
}
it('distinguishes empty discovery and excluded names, rejects outside roots and hard links',()=>workspace(async(root,source)=>{
  const inspect=()=>inspectDockerfiles(root,source,()=>{});
  expect(summarize(key,(await inspect()).files,0).coverage).toBe('not applicable');
  writeFileSync(join(source,'Dockerfile.dev'),'FROM x');
  expect((await inspect()).otherNames).toBe(1);
  expect(summarize(key,[],1).coverage).toBe('incomplete');
  await expect(inspectDockerfiles(source,root,()=>{})).rejects.toThrow();
  linkSync(join(source,'Dockerfile.dev'),join(source,'Dockerfile'));
  await expect(inspect()).rejects.toThrow();
}));
it('stops discovery on cancellation or aggregate overflow',()=>workspace(async(root,source)=>{
  await expect(inspectDockerfiles(root,source,()=>{throw Error('stop')})).rejects.toThrow('stop');
  for(let i=0;i<5;i++){
    const dir=join(source,String(i));mkdirSync(dir);writeFileSync(join(dir,'Dockerfile'),Buffer.alloc(limits.bytes));
  }
  await expect(inspectDockerfiles(root,source,()=>{})).rejects.toThrow('Input limit');
}));
