// All result text comes from internal rule definitions. Never attach source data.
export const object = x => x !== null && typeof x === 'object' && !Array.isArray(x);
export const own = (x,k) => object(x) && Object.hasOwn(x,k);
export const list = (x,n=512) => Array.isArray(x) && x.length<=n;
export const word = x => typeof x==='string' && x.length>0 && x.length<=512 && x.trim()!=='' && !/[\x00-\x1f\x7f]/.test(x);
export function check(ok){ if(!ok) throw Error('unsupported'); }

// Bound before parsing. Reject duplicate decoded keys and prototype-sensitive keys.
export function documentOf(text,arrayRoot=false){
  check(typeof text==='string' && text.length<=262144 && new TextEncoder().encode(text).length<=262144);
  const stack=[];
  let nodes=0;
  for(let i=0;i<text.length;i++){
    const c=text[i];
    if(c==='"'){
      const start=i;
      while(++i<text.length && text[i]!=='"') if(text[i]==='\\') i++;
      check(i<text.length && i-start<=8193);
      let j=i+1;
      while(' \t\r\n'.includes(text[j]) && j<text.length) j++;
      if(text[j]===':'){
        const key=JSON.parse(text.slice(start,i+1)), keys=stack.at(-1);
        check(keys && !keys.has(key) && !['__proto__','constructor','prototype'].includes(key));
        keys.add(key);
      }
    }else if(c==='{' || c==='['){
      check(stack.length<32);
      stack.push(new Set());
    }else if(c==='}' || c===']') stack.pop();
    if(c===',' || c==='{' || c==='[') check(++nodes<=12000);
  }
  const data=JSON.parse(text,(_,v)=>{ check(typeof v!=='number'||Number.isFinite(v)); return v; });
  check(arrayRoot ? Array.isArray(data) : object(data));
  return data;
}
export function review(tool,definitions,evaluate,origin='native'){
  const make=()=>Object.entries(definitions).map(([id,[title,severity,remedy]])=>
    ({id,title,severity,remedy,observations:0,flags:0,gaps:0}));
  let rules=make(), rejected=false;
  function observe(id,state){
    const r=rules.find(x=>x.id===id);
    check(r && ['flag','clear','gap'].includes(state));
    if(state==='gap') r.gaps++;
    else {r.observations++; if(state==='flag')r.flags++;}
  }
  try {evaluate(observe);}
  catch {rules=make();rejected=true;}
  for(const r of rules) r.coverage=rejected?'rejected':r.gaps?(r.observations?'partial':'unavailable'):
    r.observations?'evaluated-subset':'not-applicable';
  return {tool,origin,rejected,rules};
}
