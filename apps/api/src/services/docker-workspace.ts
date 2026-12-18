import { lstatSync, opendirSync, openSync, fstatSync, closeSync, readSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { setImmediate as yieldTurn } from 'node:timers/promises';
import { verifyCanonicalPathChainSync } from './scan-workspace.js';
import { interpret, limits, location, type Evidence } from './docker-user.js';

// Only called with a completed, controller-selected local inspection attempt.
// Snapshot each eligible regular file into bounded memory. Never resolve archive names here.
export async function inspectDockerfiles(root:string, source:string, guard:()=>void,
  collect?:(path:string, bytes:Buffer)=>void) {
  const dirs=[source];
  const files:Evidence[]=[];
  let entries=0, total=0, otherNames=0;
  while (dirs.length) {
    guard();
    const current=dirs.pop()!;
    verifyCanonicalPathChainSync(current,root);
    const dir=opendirSync(current,{bufferSize:1});
    try {
      for(let ent=dir.readSync();ent;ent=dir.readSync()) {
        guard();
        if (++entries>limits.entries) throw Error('Discovery limit');
        const path=join(current,ent.name);
        const rel=relative(source,path).split(sep).join('/');
        if (rel.length>240 || /[:\\]/.test(rel)) throw Error('Unsafe path');
        verifyCanonicalPathChainSync(path,root,{requireTargetDirectory:false});
        const stat=lstatSync(path,{bigint:true});
        if(stat.isDirectory()){
          if(rel.split('/').length>limits.depth) throw Error('Depth limit');
          dirs.push(path);
        } else if(!stat.isFile() || stat.nlink!==1n) {
          throw Error('Unsafe entry');
        } else if (location.safeParse(rel).success) {
          if (files.length>=limits.files || stat.size>BigInt(limits.bytes) ||
              (total+=Number(stat.size))>limits.total) throw Error('Input limit');
          const fd=openSync(path,'r');
          try {
            const matches=()=>{
              const opened=fstatSync(fd,{bigint:true});
              if (!opened.isFile() || opened.nlink!==1n || stat.dev!==opened.dev || stat.ino!==opened.ino ||
                  stat.size!==opened.size || stat.ctimeNs!==opened.ctimeNs) throw Error('File changed');
              verifyCanonicalPathChainSync(path,root,{requireTargetDirectory:false});
            };
            matches();
            const bytes=Buffer.alloc(Number(stat.size)+1);
            if(readSync(fd,bytes,0,bytes.length,0)!==Number(stat.size)) throw Error('Short or expanded input');
            matches();
            const original=bytes.subarray(0,-1);
            files.push(interpret(rel,original));
            collect?.(rel,original);
          } finally { closeSync(fd); }
        } else if (/dockerfile/i.test(ent.name)) otherNames++;
        await yieldTurn();
      }
    } finally { dir.closeSync(); }
  }
  guard();
  return {files,otherNames,...(collect ? {entries} : {})};
}
