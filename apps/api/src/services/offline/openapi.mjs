import {object,own,word,documentOf,check,review,list} from './core.mjs';
const rules={
 'SA-OAS-01':['Missing security declaration or anonymous alternative','medium','Confirm public intent or require a declared security scheme.'],
 'SA-OAS-02':['Cleartext server declaration','medium','Review transport requirements and configure an HTTPS endpoint.'],
 'SA-OAS-03':['API key declared in query','medium','Use a protected header and redact credentials from logs.'],
 'SA-OAS-04':['External reference declared','low','Review and pin trusted dependencies before offline bundling.']
};
const verbs=['get','put','post','delete','options','head','patch','trace'];
export function openapi(text){
 return review('openapi',rules,put=>{
  const d=documentOf(text);
  check(typeof d.openapi==='string' && /^3\.[01]\.\d+$/.test(d.openapi) && !own(d,'swagger'));
  check(object(d.paths) && Object.keys(d.paths).length<=256);
  const schemes=d.components?.securitySchemes;
  if(own(d,'components'))check(object(d.components));
  if(own(d.components,'securitySchemes'))check(object(schemes));
  const known=new Set();
  for(const [name,s] of Object.entries(schemes??{})){
    if(!word(name)||!object(s)||own(s,'$ref')){put('SA-OAS-03','gap');continue;}
    if(s.type==='apiKey'){
      if(!word(s.name)||!['header','query','cookie'].includes(s.in)){put('SA-OAS-03','gap');continue;}
      put('SA-OAS-03',s.in==='query'?'flag':'clear');
    }else if(!(s.type==='http'&&word(s.scheme)) && !(s.type==='oauth2'&&object(s.flows)&&Object.keys(s.flows).length)
      && !(s.type==='openIdConnect'&&word(s.openIdConnectUrl)) && !(s.type==='mutualTLS'&&d.openapi.startsWith('3.1.'))){
      put('SA-OAS-03','gap');continue;
    }
    known.add(name);
  }
  function refs(x){
   if(!x||typeof x!=='object')return;
   if(own(x,'$ref')){
     const v=x.$ref;
     put('SA-OAS-04',!word(v)||v.trim()!==v?'gap':v.startsWith('#')?'clear':'flag');
   }
   for(const child of Object.values(x))refs(child);
  }
  refs(d);
  function servers(x){
   if(!own(x,'servers'))return;
   if(!list(x.servers,64)){put('SA-OAS-02','gap');return;}
   for(const s of x.servers){
     const v=s?.url;
     put('SA-OAS-02',!word(v)||!/^https?:\/\/[^\s{}]+$/i.test(v)?'gap':/^http:/i.test(v)?'flag':'clear');
   }
  }
  servers(d);
  const auth=new Map();
  function security(req){
   if(req===undefined)return 'flag';
   if(auth.has(req))return auth.get(req);
   if(!list(req,32))return 'gap';
   const state=!req.length||req.some(x=>object(x)&&!Object.keys(x).length)?'flag':
    req.every(x=>object(x)&&Object.entries(x).every(([k,v])=>known.has(k)&&list(v,64)&&v.every(word)))?'clear':'gap';
   auth.set(req,state);
   return state;
  }
  let count=0;
  for(const [path,item] of Object.entries(d.paths)){
   if(path.startsWith('x-'))continue;
   if(!path.startsWith('/')||!object(item)||own(item,'$ref')){
    put('SA-OAS-01','gap'); put('SA-OAS-02','gap');continue;
   }
   servers(item);
   for(const method of verbs){
    if(!own(item,method))continue;
    check(++count<=512);
    const op=item[method];
    if(!object(op)||own(op,'$ref')){put('SA-OAS-01','gap');put('SA-OAS-02','gap');continue;}
    servers(op);
    put('SA-OAS-01',security(own(op,'security')?op.security:d.security));
    if(own(op,'callbacks')){put('SA-OAS-01','gap');put('SA-OAS-02','gap');}
   }
  }
  if(own(d,'webhooks')){put('SA-OAS-01','gap');put('SA-OAS-02','gap');}
 });
}
