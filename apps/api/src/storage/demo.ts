import { Readable } from 'node:stream';
import { getDatabaseAdapter } from '../db/index.js';
import { getStorage } from './index.js';
import type { StorageSaveOptions } from './adapter.js';
function valid(key:string) {
 if(!/^tenants\/[a-f0-9-]{36}\/reports\/[a-f0-9-]{36}\/[a-f0-9-]{36}\.(md|json)$/.test(key)) throw Error('Private key required');
}
async function get(key:string){
 valid(key);
 // Never read a detached object. Existing route also checks the session owner.
 const row=await getDatabaseAdapter().get<{bytes:Buffer}>('SELECT f.bytes FROM sa_files f JOIN reports r ON r.stored_key=f.key JOIN audits a ON a.id=r.audit_id AND a.user_id=r.user_id WHERE f.key=?',[key]);
 if(!row)throw Error('Unavailable');
 return row.bytes;
}
const store={
 get,
 async put(key:string,bytes:Buffer|Uint8Array,opts?:StorageSaveOptions){
   valid(key);
   if(!opts?.isPrivate||!opts.ownerId||key.split('/')[1]!==opts.ownerId) throw Error('Private tenant required');
   await getDatabaseAdapter().run('INSERT INTO sa_files(key,bytes) VALUES(?,?)',[key,Buffer.from(bytes)]);
 },
 async delete(key:string){valid(key);await getDatabaseAdapter().run('DELETE FROM sa_files WHERE key=?',[key]);},
 async getStream(key:string){
   const bytes=await get(key);
   return {stream:Readable.from([bytes]),size:bytes.length,contentType:key.endsWith('.md')?'text/markdown':'application/json'};
 }
};
export const reportStore=()=>process.env.SA_UNIVERSITY==='1'?store:getStorage();
