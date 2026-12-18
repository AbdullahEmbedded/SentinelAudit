import {object,word,own,documentOf,check,review} from './core.mjs';
const rules={
 'SA-DEP-01':['Non-exact registry requirement','low','Review version ranges and enforce a reviewed lockfile during installation.'],
 'SA-DEP-02':['Cleartext dependency source','medium','Use a verified encrypted source and review content integrity.'],
 'SA-DEP-03':['External source without full commit pin','medium','Review source ownership and bind the dependency to a verified immutable revision.'],
 'SA-DEP-04':['Install lifecycle hook declared','low','Review lifecycle scripts and restrict automatic execution.'],
 'SA-DEP-05':['Secure transport requirement disabled','medium','Enable secure-http and TLS verification.']
};
// package.json and composer.json declarations only. No lockfile or database assessment.
export function dependencies(format,text){
 return review('dependencies',rules,put=>{
  const m=documentOf(text), npm=format==='npm';
  check(npm || format==='composer');
  const sections=npm?['dependencies','devDependencies','optionalDependencies','peerDependencies']:['require','require-dev'];
  const conflicts=npm?['require','require-dev','repositories']:['dependencies','devDependencies','optionalDependencies','peerDependencies'];
  check(!conflicts.some(k=>own(m,k)));
  const gap=()=>{for(const k of ['01','02','03'])put('SA-DEP-'+k,'gap');};
  for(const k of sections){
    if(!own(m,k))continue;
    check(object(m[k]) && Object.keys(m[k]).length<=512);
    for(const [name,raw] of Object.entries(m[k])){
      if(!word(name)||!word(raw)){gap();continue;}
      if(!npm && !name.includes('/') && /^(php(?:-.*)?|ext-.+|lib-.+|composer(?:-.*)?)$/i.test(name))continue;
      const v=raw.trim();
      if(/^(?:git\+)?(?:http|https|ssh|git):\/\/\S+$/i.test(v)){
        put('SA-DEP-02',/^(?:git\+)?(?:git|http):/i.test(v)?'flag':'clear');
        const vcs=/^(?:git\+|git:|ssh:)/i.test(v)||/\.git(?:#|$)/i.test(v);
        put('SA-DEP-03',vcs && /^[^#]+#[0-9a-f]{40}$/i.test(v)?'clear':'flag');
      }else if(npm && /^(?:(?:github|gitlab|bitbucket):)?[\w.-]+\/[\w.-]+(?:#\S+)?$/i.test(v) && !/^\./.test(v)){
        put('SA-DEP-03',/^[^#]+#[0-9a-f]{40}$/i.test(v)?'clear':'flag');
      }else if(/^v?\d+\.\d+\.\d+(?:-[0-9a-z.-]+)?(?:\+[0-9a-z.-]+)?$/i.test(v)){
        put('SA-DEP-01','clear');
      }else if(/^[\d*vXx~^<>=| .,-]+$/.test(v)||/^(?:latest|next|dev-[a-z0-9_-]+)$/i.test(v)){
        put('SA-DEP-01','flag');
      }else gap();
    }
  }
  if(own(m,'scripts')){
    check(object(m.scripts));
    const hooks=npm?['preinstall','install','postinstall','prepare']:['pre-install-cmd','post-install-cmd','pre-update-cmd','post-update-cmd'];
    for(const k of hooks) if(own(m.scripts,k))put('SA-DEP-04','flag');
  }
  if(!npm && own(m,'config')){
    check(object(m.config));
    for(const k of ['secure-http','disable-tls'])if(own(m.config,k)){
      const v=m.config[k];
      put('SA-DEP-05',typeof v!=='boolean'?'gap':v===(k==='disable-tls')?'flag':'clear');
    }
  }
  if(!npm && own(m,'repositories')){
    const repos=m.repositories;
    check(Array.isArray(repos)||object(repos));
    for(const r of Object.values(repos)){
      if(!object(r)||!word(r.url)||!/^https?:\/\/\S+$/i.test(r.url.trim()))put('SA-DEP-02','gap');
      else put('SA-DEP-02',/^http:/i.test(r.url.trim())?'flag':'clear');
    }
  }
  if((npm && ['bundledDependencies','bundleDependencies','overrides','workspaces','resolutions'].some(k=>own(m,k))))gap();
 });
}
