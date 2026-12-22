// Inactive. Fresh network-none job only, independently verified empty private /scratch tmpfs.
// Read-only resealed dist-auth-fixture. No listener. Discard the whole scratch mount after exit.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdirSync} from 'node:fs';
import {randomBytes} from 'node:crypto';

test('AN3 real SQLite auth service enforces bootstrap, session revocation and tenant role boundaries',async()=>{
  const env=process.env;
  if(process.platform!=='linux'||env.NODE_ENV!=='test'||env.AUTH_ENABLED!=='true'||
     env.DB_TYPE!=='sqlite'||env.DB_PATH!=='/scratch/auth-fixture/session.db'||
     env.STORAGE_TYPE!=='local'||env.TRUST_PROXY_HOPS!=='0'||
     env.AUTH_BOOTSTRAP_SECRET!==undefined||env.DATABASE_URL!==undefined)
    throw Error('Fixture environment refused');
  mkdirSync('/scratch/auth-fixture',{mode:0o700,recursive:false});
  const {config}=await import('./dist-auth-fixture/config/index.js');
  if(!config.auth.enabled||config.isProduction||config.auth.trustProxyHops!==0||
     config.auth.bootstrapSecret||config.db.type!=='sqlite'||config.db.url||
     config.db.path!=='/scratch/auth-fixture/session.db'||config.storage.type!=='local')
    throw Error('Fixture configuration refused');
  const db=await import('./dist-auth-fixture/db/index.js');
  let adapter;
  let phase='migrations';
  try{
    await db.initializeDatabase();
    await db.ensureDatabaseReady();
    adapter=db.getDatabaseAdapter();
    const {authService:service,AuthenticationError,BootstrapForbiddenError}=await import('./dist-auth-fixture/auth/service.js');
    const {authenticateRequest,resolveTenantScope,requireRole}=await import('./dist-auth-fixture/auth/middleware.js');
    const password=()=>randomBytes(32).toString('hex');
    const email='owner@example.invalid', pw=password();
    phase='bootstrap';
    const owner=await service.bootstrapAdmin(email,pw);
    assert.equal(owner.role,'admin');
    await assert.rejects(service.bootstrapAdmin('other@example.invalid',password()),BootstrapForbiddenError);
    phase='login';
    await assert.rejects(service.authenticate(email,password()),AuthenticationError);
    const session=await service.authenticate(email,pw);
    const viewerPassword=password();
    const viewer=await service.createUser('viewer@example.invalid',viewerPassword,'viewer');
    const other=await service.authenticate('viewer@example.invalid',viewerPassword);
    assert.ok(owner.id!==viewer.id);
    assert.equal(resolveTenantScope({}),null);
    async function access(headers,expected,user){
      const req={headers};
      let code=0, advances=0, sent=0;
      const res={status(value){code=value;return this;},json(){sent++;return this;}};
      await authenticateRequest(req,res,()=>{advances++;});
      assert.equal(advances,user?1:0);
      if(user){
        assert.ok(req.user?.id===user.id);
        const scope=resolveTenantScope(req);
        assert.ok(scope?.userId===user.id && scope.isAdmin===(user.role==='admin'));
        requireRole(['admin'])(req,res,()=>{advances++;});
      }
      assert.equal(code,expected);
      assert.equal(sent,expected?1:0);
      assert.equal(advances,expected===401?0:expected===403?1:2);
    }
    phase='middleware';
    const bearer={authorization:'Bearer '+session.token};
    const cookie={cookie:config.auth.cookieName+'='+other.token};
    await access({},401);
    await access(bearer,0,owner);
    await access(cookie,403,viewer);
    phase='revocation';
    await service.revokeSession(session.token);
    await access(bearer,401);
    await access(cookie,403,viewer);
    await service.revokeSession(other.token);
    await access(cookie,401);
  }catch{
    throw Error('Synthetic auth check failed at '+phase);
  }finally{
    try{if(adapter)await adapter.close();}finally{db.closeDb();}
  }
});