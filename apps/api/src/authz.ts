import { AsyncLocalStorage } from 'node:async_hooks';
import type { IDatabaseClient } from './db/adapter.js';
export const universityAuthorization = new AsyncLocalStorage<(db:IDatabaseClient)=>Promise<void>>();
export async function verifyAtCommit(tx:IDatabaseClient) {
 if(process.env.SA_UNIVERSITY!=='1')return;
 const check=universityAuthorization.getStore();
 if(!check)throw Error('Session required');
 await check(tx);
}
