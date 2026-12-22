// Run after a clean API TypeScript build. Refuse symlinks and stale outputs.
import {copyFileSync,constants,lstatSync,readFileSync,realpathSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
const root=dirname(fileURLToPath(import.meta.url));
const must=x=>{if(!x)throw Error('Runtime asset verification failed')};
const plan=['db/hosted-pg.mjs','services/docker-expansion/dockerfile-expansion.mjs'].map(name=>{
 const from=join(root,'src',name),to=join(root,'dist',name);
 must(realpathSync(from)===from&&lstatSync(from).isFile()&&realpathSync(dirname(to))===dirname(to));
 return {from,to};
});
for(const {from,to} of plan){
 copyFileSync(from,to,constants.COPYFILE_EXCL);
 must(lstatSync(to).isFile()&&readFileSync(from).equals(readFileSync(to)));
}