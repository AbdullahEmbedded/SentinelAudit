// Separate offline PostgreSQL grant required. This driver accepts only a fresh
// loopback database provisioned by the test supervisor with the exact nonce.
import {randomBytes,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {test} from 'node:test';


import {exercise} from './policy.integration.mjs';
test('two isolated application instances share revocable policy',async()=>{
 const nonce=process.env.SA_TEST_NONCE;
 if(!/^[a-f0-9]{32}$/.test(nonce||''))throw Error('Missing private attempt');
 const url=new URL(process.env.TEST_DATABASE_URL);
 if(url.protocol!=='postgresql:'||url.hostname!=='127.0.0.1'||url.pathname!=='/sa_test_'+nonce||
   url.username!=='sa_test_'+nonce||url.search||url.hash||!url.port)throw Error('Disposable database required');
 Object.assign(process.env,{NODE_ENV:'test',DB_TYPE:'postgres',DATABASE_URL:url.href,DB_SSL:'false',
   AUTH_ENABLED:'true',SA_UNIVERSITY:'1',SCANNER_NETWORK_EGRESS:'false',STORAGE_TYPE:'local'});
 const {getDatabaseAdapter,runPostgresMigrations}=await import('../release/apps/api/dist/db/index.js');
 const db=getDatabaseAdapter();
 try{
   const dbInfo=await db.get("SELECT current_database() AS db,current_user AS actor,to_regclass('public.users') AS existing");
   assert.equal(dbInfo.db,'sa_test_'+nonce);assert.equal(dbInfo.actor,dbInfo.db);assert.equal(dbInfo.existing,null);
   await runPostgresMigrations(db);
   await db.exec(readFileSync(new URL('../access.sql',import.meta.url),'utf8'));
   const env={SA_HOSTING_ENABLED:'1',OWNER_ID:randomUUID(),OWNER_EMAIL:'owner@example.invalid',OWNER_GOOGLE_SUB:'owner',
     CHALLENGE_KEY:randomBytes(32).toString('hex'),GOOGLE_CLIENT_ID:'123-test.apps.googleusercontent.com'};
   const seeded=await db.run(readFileSync(new URL('../bootstrap.sql',import.meta.url),'utf8'),[env.OWNER_ID,env.OWNER_EMAIL,env.OWNER_GOOGLE_SUB]);
   assert.equal(seeded.changes,1);
   await exercise(db,env);
 }finally{await db.close();}
});
