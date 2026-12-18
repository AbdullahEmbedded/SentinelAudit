import {object,own,word,check,list,documentOf,review} from './core.mjs';
const formats=new Map([
 ['sarif',['SARIF','Review the originating analyzer rule and source context.']],
 ['trivy',['Trivy','Confirm the affected component or setting and review the vendor guidance.']],
 ['opengrep',['Opengrep','Validate the reported code pattern and review the matched rule.']],
 ['zap',['OWASP ZAP','Confirm the alert against the authorized assessment record.']],
 ['gitleaks',['Gitleaks','Check the finding privately and revoke exposed credentials if confirmed.']],
 ['cyclonedx',['CycloneDX','Check component applicability and advisory status against the reviewed SBOM.']]
]);
const bands=new Map(Object.entries({
 sarif:{error:'high',warning:'medium',note:'low',none:'info'},
 opengrep:{error:'high',warning:'medium',info:'info',high:'high',low:'low',medium:'medium',critical:'critical'},
 zap:{0:'info',1:'low',2:'medium',3:'high'},
 trivy:{critical:'critical',high:'high',medium:'medium',low:'low',negligible:'info'},
 cyclonedx:{critical:'critical',high:'high',medium:'medium',low:'low',info:'info'}
}));
const level=(format,value)=>{
 const map=bands.get(format);
 const key=typeof value==='string' ? value.toLowerCase() : format==='zap' && Number.isInteger(value)?String(value):'';
 return map && own(map,key)?map[key]:'unknown';
};
// Ordinals represent distinct unverified source records, never distinct vulnerabilities.
export function importReport(format,text){
 const spec=formats.get(format);
 const source=spec?format:'unsupported';
 const id='SA-IMPORT-'+source.toUpperCase();
 let records=[],inventory=0,groups=0,omitted=0,seen=0;
 const result=review(source,{[id]:[(spec?.[0]??'Unsupported')+' external records','unknown',spec?.[1]??'Check report format.']},put=>{
  check(spec);
  const d=documentOf(text,format==='gitleaks');
  const gap=()=>put(id,'gap');
  function group(xs){check(list(xs,512));groups++;return xs;}
  function record(ok,value,kind){
   const ordinal=++seen;
   check(ordinal<=512);
   if(!ok){gap();return;}
   if(records.length>=128){omitted++;gap();return;}
   records.push({ordinal,kind,severity:level(format,value)});
   put(id,'flag');
  }
  if(format==='sarif'){
   check(d.version==='2.1.0');
   for(const run of group(d.runs)){
    if(!object(run)||!word(run.tool?.driver?.name)||!own(run,'results')){gap();continue;}
    if(own(run,'invocations')&&(!list(run.invocations)||run.invocations.some(x=>x?.executionSuccessful!==true)))gap();
    for(const r of group(run.results)){
      record(object(r)&&word(r.ruleId)&&object(r.message)&&(word(r.message.text)||word(r.message.id))&&
       (!own(r,'kind')||r.kind==='fail')&&!own(r,'suppressions')&&r.baselineState!=='absent',r?.level,'result');
    }
   }
  }else if(format==='trivy'){
   check(d.SchemaVersion===2);
   for(const target of group(d.Results)){
    if(!object(target)||!word(target.Target)){gap();continue;}
    let supported=false;
    for(const [key,identity,kind] of [['Vulnerabilities','VulnerabilityID','advisory'],['Misconfigurations','ID','configuration'],['Secrets','RuleID','secret']]){
     if(!own(target,key))continue;
     supported=true;
     for(const row of group(target[key])){
      record(object(row)&&word(row[identity])&&(key!=='Misconfigurations'||!own(row,'Status')||row.Status==='FAIL'),row?.Severity,kind);
     }
    }
    if(!supported||own(target,'Licenses')||own(target,'CustomResources'))gap();
   }
  }else if(format==='opengrep'){
   check(word(d.version)&&list(d.errors));
   if(d.errors.length || (own(d,'skipped_rules')&&(!list(d.skipped_rules)||d.skipped_rules.length)))gap();
   if(own(d,'paths')&&(!object(d.paths)||(own(d.paths,'skipped')&&(!list(d.paths.skipped)||d.paths.skipped.length))))gap();
   for(const row of group(d.results)){
    record(object(row)&&word(row.check_id)&&object(row.extra)&&!row.extra.is_ignored,row?.extra?.severity,'pattern');
   }
  }else if(format==='zap'){
   for(const site of group(d.site)){
    if(!object(site)||!word(site['@name'])){gap();continue;}
    for(const row of group(site.alerts)){
     record(object(row)&&word(row.alert)&&(word(row.pluginid)||Number.isSafeInteger(row.pluginid)),row?.riskcode,'alert');
    }
   }
  }else if(format==='gitleaks'){
   for(const row of group(d))record(object(row)&&word(row.RuleID)&&word(row.File),undefined,'secret');
  }else{
   check(d.bomFormat==='CycloneDX'&&['1.4','1.5','1.6'].includes(d.specVersion));
   check(own(d,'components')||own(d,'vulnerabilities'));
   if(own(d,'components'))for(const c of group(d.components)){
    if(object(c)&&word(c.name)&&word(c.type))inventory++;else gap();
    if(own(c,'components'))gap();
   }
   if(own(d,'vulnerabilities'))for(const row of group(d.vulnerabilities)){
    const ratings=row?.ratings;
    const rating=list(ratings)&&ratings.length===1?ratings[0]?.severity:undefined;
    record(object(row)&&word(row.id),rating,'advisory-record');
   }
  }
 },'imported');
 if(result.rejected){records=[];inventory=0;omitted=0;groups=0;seen=0;}
 return {...result,records,inventory,groups,omitted,seen};
}
