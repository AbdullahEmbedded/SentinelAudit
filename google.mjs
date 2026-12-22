import {createPublicKey,verify} from 'node:crypto';

// Only the fixed Google key service is contacted. No token or user data leaves this process.
const need=ok=>{if(!ok)throw Error('Identity unavailable')};
let keys=new Map(),until=0,next=0,pending;
async function signingKey(kid){
 const now=Date.now();
 if((now>=until||!keys.has(kid))&&!pending&&now>=next){
  next=now+30000;
  pending=(async()=>{
   const r=await fetch('https://www.googleapis.com/oauth2/v3/certs',{
    redirect:'error',signal:AbortSignal.timeout(5000),credentials:'omit'});
   need(r.ok);
   const data=await r.json();
   need(Array.isArray(data.keys)&&data.keys.length>0&&data.keys.length<=32);
   const fresh=new Map();
   for(const k of data.keys){
    need(k.kty==='RSA'&&k.use==='sig'&&k.alg==='RS256'&&!fresh.has(k.kid));
    const key=createPublicKey({key:k,format:'jwk'});
    need(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048);
    fresh.set(k.kid,key);
   }
   const age=Number(r.headers.get('age')||0);
   const ttl=Number(/(?:^|,)\s*max-age=(\d+)/i.exec(r.headers.get('cache-control')||'')?.[1]||0);
   need(Number.isSafeInteger(age)&&age>=0&&ttl>age);
   keys=fresh;until=Date.now()+1000*Math.min(3600,ttl-age);
  })().finally(()=>{pending=undefined});
 }
 if(pending)await pending;
 need(Date.now()<until&&keys.has(kid));
 return keys.get(kid);
}
export function claims(c,audience,nonce,now){
 need(c&&['https://accounts.google.com','accounts.google.com'].includes(c.iss));
 need(typeof audience==='string'&&audience.length>0&&c.aud===audience&&(c.azp===undefined||c.azp===audience));
 need(Number.isSafeInteger(c.exp)&&c.exp>now&&Number.isSafeInteger(c.iat)&&c.iat<=now+30&&c.iat>=now-180&&c.exp>c.iat);
 need(c.nbf===undefined||(Number.isSafeInteger(c.nbf)&&c.nbf<=now));
 need(typeof nonce==='string'&&/^[a-f0-9]{64}$/.test(nonce)&&c.nonce===nonce);
 need(typeof c.sub==='string'&&/^[A-Za-z0-9_-]{1,255}$/.test(c.sub));
 need(c.email_verified===true&&typeof c.email==='string'&&c.email.length<=254&&/^[^\s@]+@[^\s@]+$/.test(c.email));
 // Only the sub proves identity. Third-party email values are never used to invite or recover.
 return {sub:c.sub,email:c.email.toLowerCase()};
}
export async function googleIdentity(token,audience,nonce){
 need(typeof token==='string'&&token.length<=6144);
 const parts=token.split('.');
 need(parts.length===3&&parts.every(x=>/^[a-zA-Z0-9_-]+$/.test(x)));
 const [head,payload,sig]=parts;
 const h=JSON.parse(Buffer.from(head,'base64url').toString('utf8'));
 need(h.alg==='RS256'&&typeof h.kid==='string'&&/^[a-zA-Z0-9_-]{1,128}$/.test(h.kid)&&!h.crit);
 const key=await signingKey(h.kid);
 need(verify('RSA-SHA256',Buffer.from(head+'.'+payload),key,Buffer.from(sig,'base64url')));
 return claims(JSON.parse(Buffer.from(payload,'base64url').toString('utf8')),audience,nonce,Math.floor(Date.now()/1000));
}