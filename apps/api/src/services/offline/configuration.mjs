import {check,documentOf,word,own,object,list,review} from './core.mjs';
const rules={
 'SA-CFG-01':['Debug mode explicitly enabled','medium','Disable debug mode in deployed profiles and check the effective environment.'],
 'SA-CFG-02':['Cookie secure flag disabled','medium','Review HTTPS termination and enable secure session and CSRF cookies.'],
 'SA-CFG-03':['Session cookie readable by scripts','medium','Review client access and enable HttpOnly for session cookies.'],
 'SA-CFG-04':['Wildcard host allowance','low','Review reverse proxy validation and restrict allowed hosts.'],
 'SA-CFG-05':['Explicit TLS protection opt-out','medium','Check trusted proxies and enforce the required HTTPS or redirect policy.'],
 'SA-CFG-06':['Error detail exposure configured','medium','Limit error details in production and keep diagnostics in protected logs.'],
 'SA-CFG-07':['Potential literal application secret','medium','Verify whether the value is sensitive, move it to managed secret storage and rotate if exposed.']
};
// JSON-only. Never import framework settings, execute Python, or expand placeholders.
export function configuration(profile,text){
 return review('configuration',rules,put=>{
  const m=documentOf(text);
  const emit=(id,state)=>put('SA-CFG-0'+id,state);
  const gap=id=>emit(id,'gap');
  function field(id,path,assess){
   let node=m;
   for(const key of path.split('.')){
     if(!object(node)){gap(id);return;}
     if(!own(node,key))return;
     node=node[key];
   }
   const risk=assess(node);
   if(typeof risk==='boolean')emit(id,risk?'flag':'clear');else gap(id);
  }
  const enabled=x=>typeof x==='boolean'?x:undefined;
  const disabled=x=>typeof x==='boolean'?!x:undefined;
  const secret=x=>word(x)&&!x.includes('$')&&!/[{}]/.test(x)?true:undefined;
  if(profile==='django-json-v1'){
   field(1,'DEBUG',enabled);
   field(2,'SESSION_COOKIE_SECURE',disabled);
   field(2,'CSRF_COOKIE_SECURE',disabled);
   field(3,'SESSION_COOKIE_HTTPONLY',disabled);
   field(4,'ALLOWED_HOSTS',v=>list(v,128)&&v.every(word)?v.some(h=>h.trim()==='*'):undefined);
   field(5,'SECURE_SSL_REDIRECT',disabled);
   field(7,'SECRET_KEY',secret);
  }else if(profile==='spring-json-v1'){
   // Exact nested keys or full dotted keys. Reject ambiguity across forms.
   const paths=[
    [1,'debug',enabled],
    [2,'server.servlet.session.cookie.secure',disabled],
    [3,'server.servlet.session.cookie.http-only',disabled],
    [5,'server.ssl.enabled',disabled],
    [6,'server.error.include-stacktrace',detail],
    [6,'server.error.include-message',detail],
    [6,'server.error.include-binding-errors',detail],
    [7,'spring.datasource.password',secret]
   ];
   function detail(v){
    if(!word(v))return;
    switch(v.trim().toLowerCase()){
     case 'always':case 'on_param':case 'on-param':return true;
     case 'never':return false;
    }
   }
   for(const [id,path,assess] of paths){
     const parts=path.split('.');
     let current=m, ambiguous=false;
     for(let i=0;i<parts.length;i++){
       if(!object(current)){ambiguous=true;break;}
       // Partial dotted groups can hide an alternative spelling of this path.
       for(let end=i+2;end<=parts.length;end++){
         if(i===0 && end===parts.length)continue;
         if(own(current,parts.slice(i,end).join('.')))ambiguous=true;
       }
       if(!own(current,parts[i])){current=undefined;break;}
       current=current[parts[i]];
     }
     const flat=parts.length>1 && own(m,path);
     if(ambiguous || (flat && current!==undefined)){gap(id);continue;}
     if(!flat && current===undefined)continue;
     const risk=assess(flat?m[path]:current);
     if(typeof risk!=='boolean')gap(id);else emit(id,risk?'flag':'clear');
   }
  }else check(false);
 });
}
