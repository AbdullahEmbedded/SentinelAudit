import {check,object,own,word,review} from './core.mjs';
const rules={
 'SA-OBS-01':['Missing nosniff policy','low','Review MIME types and set X-Content-Type-Options to nosniff.'],
 'SA-OBS-02':['No observed framing restriction','medium','Review intended embedding and set an enforcing frame-ancestors policy.'],
 'SA-OBS-03':['Referrer policy outside selected subset','low','Consider no-referrer, same-origin or strict-origin-when-cross-origin.'],
 'SA-OBS-04':['No explicit feature permissions policy','low','Define an explicit Permissions-Policy for required browser features.'],
 'SA-OBS-05':['Sensitive response lacks no-store','medium','Review storage needs and consider Cache-Control: no-store.']
};
// Trusted normalized successful fixture HEAD only. Omitted=unobserved.
// null means absence explicitly recorded by the accepted observer.
// Single unambiguous field only. No browser-effectiveness inference.
export function http(o){
 return review('http',rules,put=>{
   check(object(o) && o.transport==='verified-https' && o.method==='HEAD' && o.completed===true);
   function field(k){
     if(!own(o,k))return undefined;
     const v=o[k];
     return v===null?null:word(v)?v.trim().toLowerCase():undefined;
   }
   function simple(id,v,ok){
     put(id,v===undefined?'gap':v===null?'flag':ok(v)?'clear':'flag');
   }
   simple('SA-OBS-01',field('nosniff'),v=>v==='nosniff');
   if(o.document!==false){
     const x=field('xFrameOptions'),c=field('enforcedCsp');
     const framing=c?.split(';').filter(s=>/^frame-ancestors(?:\s|$)/.test(s.trim()));
     let status='gap';
     if(o.document===true && c!==undefined && !c?.includes(',')){
       if(framing?.length===1 && /^frame-ancestors +'(none|self)'$/.test(framing[0].trim()))status='clear';
       else if(!framing?.length){
         if(x==='deny'||x==='sameorigin')status='clear';
         else if(x===null)status='flag';
       }
     }
     put('SA-OBS-02',status);
     const p=field('permissionsPolicy');
     put('SA-OBS-04',o.document!==true || p===undefined?'gap':p===null?'flag':'clear');
   }
   const ref=field('referrerPolicy');
   if(ref?.includes(',')) put('SA-OBS-03','gap');
   else simple('SA-OBS-03',ref,v=>['no-referrer','same-origin','strict-origin','strict-origin-when-cross-origin'].includes(v));
   if(o.sensitive!==false){
     const cache=field('cacheControl');
     if(o.sensitive!==true || cache===undefined || (cache!==null && !cache.split(',').every(v=>/^(?:[a-z][a-z0-9-]*|(?:s-maxage|max-age)=\d+)$/.test(v.trim()))))
       put('SA-OBS-05','gap');
     else put('SA-OBS-05',cache?.split(',').some(v=>v.trim()==='no-store')?'clear':'flag');
   }
 });
}
