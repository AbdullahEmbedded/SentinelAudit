import pg from 'pg';
import {checkServerIdentity} from 'node:tls';
const stop=()=>{throw Error('Database admission refused')};
class BoundClient extends pg.Client {
  #complete=false;
  verifiedFor(host,user,database){
    const s=this.connection.stream;
    return this.#complete&&this.#offered&&this.enableChannelBinding===true&&
      this.host===host&&this.user===user&&this.database===database&&this.port===5432&&
      s.encrypted===true&&s.authorized===true&&!s.destroyed&&s.servername===host&&
      ['TLSv1.2','TLSv1.3'].includes(s.getProtocol())&&
      !checkServerIdentity(host,s.getPeerCertificate());
  }
  #offered=false;
  #reject(){
    this.connection.stream.destroy(new Error('Database admission refused'));
  }
  _handleAuthCleartextPassword(){this.#reject()}
  _handleAuthMD5Password(){this.#reject()}
  _handleAuthSASL(message){
    const socket=this.connection.stream;
    if(this.#offered || !socket.encrypted || !socket.authorized ||
       socket.servername!==this.host || !this.enableChannelBinding ||
       !Array.isArray(message.mechanisms) || !message.mechanisms.includes('SCRAM-SHA-256-PLUS'))
      return this.#reject();
    this.#offered=true;
    return super._handleAuthSASL({...message,mechanisms:['SCRAM-SHA-256-PLUS']});
  }
  _handleAuthSASLFinal(message){
    if(!this.#offered || this.#complete || this.saslSession?.mechanism!=='SCRAM-SHA-256-PLUS')
      return this.#reject();
    super._handleAuthSASLFinal(message);
    this.#complete=this.saslSession===null;
    if(!this.#complete) this.#reject();
  }
  _handleReadyForQuery(message){
    if(!this.#complete || !this.connection.stream.authorized) return this.#reject();
    return super._handleReadyForQuery(message);
  }
}

// Hosted production only. The separate migration and test hosts keep their own gates.
export function hostedSettings(url,env){
 try {
  const u=new URL(url);
  const host=env.APPROVED_DB_HOST,user=env.APPROVED_DB_USER,database=env.APPROVED_DB_NAME;
  const safeName=x=>typeof x==='string'&&/^[a-z_][a-z0-9_]{0,62}$/.test(x);
  if(env.SA_HOSTING_ENABLED!=='1'||!(env.RENDER==='true'||env.VERCEL==='1')||env.DB_SSL!=='true'||
     env.NODE_TLS_REJECT_UNAUTHORIZED==='0'||!safeName(user)||!safeName(database)||
     typeof host!=='string'||!/^ep-[a-z0-9-]+(?:\.[a-z0-9-]+)+\.neon\.tech$/.test(host)||
     host.includes('-pooler.')||u.hostname!==host||u.username!==user||u.pathname!=='/'+database||
     !/^postgresql:\/\/[a-z0-9_]+:(?:[A-Za-z0-9._~-]|%[0-9a-fA-F]{2})+@[a-z0-9.-]+(?::5432)?\/[a-z0-9_]+$/.test(url)||
     /[\s\x00-\x1f\x7f]/.test(url)||/[\x00-\x1f\x7f]/.test(decodeURIComponent(u.password)))stop();
  return {Client:BoundClient,user,host,database,password:decodeURIComponent(u.password),port:5432,
   sslnegotiation:'postgres',enableChannelBinding:true,
   ssl:{rejectUnauthorized:true,servername:host,minVersion:'TLSv1.2',checkServerIdentity},
   options:'-c search_path=pg_catalog,public',
   async onConnect(client){
    try{
     if(!(client instanceof BoundClient)||!client.verifiedFor(host,user,database))stop();
     const r=await client.query({text:
      "SELECT current_user::text=$1 AND session_user=current_user AND current_database()::text=$2 "+
      "AND current_setting('server_version_num')::integer/10000=18 "+
      "AND current_schemas(true)=ARRAY['pg_catalog','public']::name[] "+
      "AND NOT has_database_privilege(current_user,current_database(),'CREATE,TEMP') "+
      "AND NOT has_schema_privilege(current_user,'public','CREATE') "+
      "AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid) "+
      "AND NOT EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relowner=r.oid) "+
      "AND NOT has_table_privilege(current_user,'public.schema_migrations','DELETE,TRUNCATE') "+
      "AND NOT has_any_column_privilege(current_user,'public.schema_migrations','INSERT,UPDATE') "+
      "AND NOT has_any_column_privilege(current_user,'public.sa_policy','INSERT') "+
      "AND NOT has_table_privilege(current_user,'public.sa_policy','DELETE,TRUNCATE') "+
      "AND NOT EXISTS(SELECT FROM unnest(ARRAY['owner_id','owner_email','owner_sub','singleton']) AS k(col) "+
      "WHERE has_column_privilege(current_user,'public.sa_policy',col,'UPDATE')) "+
      "AND has_table_privilege(current_user,'public.schema_migrations','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.sa_policy','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.sa_history','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.sa_history','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.users','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.users','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.sa_members','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.sa_members','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.sa_members','UPDATE') "+ 
      "AND has_table_privilege(current_user,'public.sa_usage','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.sa_usage','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.sa_usage','UPDATE') "+ 
      "AND has_table_privilege(current_user,'public.sa_usage','DELETE') "+ 
      "AND has_table_privilege(current_user,'public.sa_challenges','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.sa_challenges','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.sa_challenges','UPDATE') "+ 
      "AND has_table_privilege(current_user,'public.sa_challenges','DELETE') "+ 
      "AND has_table_privilege(current_user,'public.sessions','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.sessions','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.sessions','DELETE') "+ 
      "AND has_table_privilege(current_user,'public.reports','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.reports','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.reports','DELETE') "+ 
      "AND has_table_privilege(current_user,'public.sa_files','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.sa_files','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.sa_files','DELETE') "+ 
      "AND has_table_privilege(current_user,'public.audits','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.audits','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.audits','DELETE') "+ 
      "AND has_table_privilege(current_user,'public.audits','UPDATE') "+ 
      "AND has_table_privilege(current_user,'public.audit_scans','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.audit_scans','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.vulnerability_findings','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.vulnerability_findings','INSERT') "+ 
      "AND has_table_privilege(current_user,'public.audit_inspections','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.scan_executions','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.scan_jobs','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.inspection_jobs','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.inspection_attempts','SELECT') "+ 
      "AND has_table_privilege(current_user,'public.upload_intents','SELECT') "+ 
      "AND has_schema_privilege(current_user,'public','USAGE') "+
      "AND NOT has_any_column_privilege(current_user,'public.sa_history','UPDATE') "+
      "AND NOT has_table_privilege(current_user,'public.sa_history','DELETE,TRUNCATE') "+
      "AND NOT EXISTS(SELECT FROM unnest(ARRAY['mode','expires','version','changed']) AS p(col) "+
      "WHERE NOT has_column_privilege(current_user,'public.sa_policy',col,'UPDATE')) "+
      "AND NOT EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p') AND row_security_active(oid)) "+
      "AND rolcanlogin AND NOT(rolinherit OR rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) "+
      "AS accepted FROM pg_roles r WHERE rolname=current_user",
      values:[user,database],query_timeout:8000});
     if(r.rows.length!==1||r.rows[0].accepted!==true||!client.verifiedFor(host,user,database))stop();
    }catch{stop()}
   }
  };
 }catch{stop()}
}