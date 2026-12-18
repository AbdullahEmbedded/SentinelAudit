import { describe, expect, it } from 'vitest';
import { evaluate, readObservation, source } from './fixture-policy.js';
import { reportService, type AuditReportData } from './services/report.js';

const uuid = (n:number) => '12345678-1234-4123-8123-12345678901' + n;
const ctx = { audit:uuid(1), owner:uuid(2), run:uuid(3), observation:uuid(4),
  destination:'https://fixture.sentinelaudit.invalid:50000/', at:'2026-01-01T00:00:00.000Z' };
const result = { HTTP:200, HTTPS:'observed', TLS:'TLSv1.3', Certificate:'verified',
  Valid_from:'2025-12-01T00:00:00.000Z', Valid_until:'2026-01-02T00:00:00.000Z',
  CSP:'present', HSTS:'present', Cookie_Secure:'present', Cookie_HttpOnly:'present', Cookie_SameSite_Strict:'present' };
const record = { source, run:ctx.run, at:ctx.at, state:'completed', result };
const policy = (change:Record<string, unknown>={}) => evaluate({...record,result:{...result,...change}},ctx)!;
const negative = { TLS:'TLSv1.2', Valid_until:'2026-01-01T23:59:59.999Z', HSTS:'absent', CSP:'absent',
  Cookie_Secure:'absent', Cookie_HttpOnly:'absent', Cookie_SameSite_Strict:'absent' };

describe('constructed synthetic C1 records only',()=>{
  it('uses the inclusive 24 hour boundary at historical completion time',()=>{
    const p = policy();
    expect(p.version).toBe('SA-HEAD-1.0.0');
    expect(p.counts.compliant).toBe(7);
    expect(p.findings).toEqual([]);
    expect(policy({Valid_until:negative.Valid_until}).findings.map(f=>f.id)).toEqual(['SA-CERT-01']);
    expect(policy({Valid_until:ctx.at}).counts.noncompliant).toBe(1);
    expect(policy({Valid_until:result.Valid_from}).counts.unavailable).toBe(1);
  });
  it('normalizes separate low priority findings without CVSS or static fingerprints',()=>{
    const p=policy(negative);
    expect(p.findings.map(f=>f.rule)).toEqual(['SA-TLS-01','SA-CERT-01','SA-HDR-01','SA-HDR-02','SA-CK-01','SA-CK-02','SA-CK-03']);
    expect(new Set(p.findings.map(f=>f.fingerprint)).size).toBe(7);
    expect(p.findings.every(f=>f.severity==='Low' && f.fingerprint.startsWith('policy:') && f.remediation && f.reference)).toBe(true);
    expect(JSON.stringify(p)).not.toMatch(/CVSS|CVE-|Gitleaks/i);
    expect(policy(negative)).toEqual(p);
  });
  it('reconciles mixed coverage without inventing cookie compliance',()=>{
    const p=policy({TLS:'unavailable',HSTS:'absent',Cookie_Secure:'not_applicable',
      Cookie_HttpOnly:'not_applicable',Cookie_SameSite_Strict:'not_applicable'});
    expect(p.counts).toEqual({compliant:2,noncompliant:1,unavailable:1,not_applicable:3});
    expect(p.findings.map(f=>f.rule)).toEqual(['SA-HDR-01']);
    expect(Object.values(p.counts).reduce((a,b)=>a+b)).toBe(p.rules.length);
  });
  it('rejects missing, malformed, mixed and unapproved evidence',()=>{
    for(const change of [{CSP:undefined},{Valid_until:'yesterday'},{Cookie_Secure:'not_applicable'},
      {TLS:'SSL'},{raw:'sensitive'},{HTTPS:'unverified'},{HTTP:900}]) expect(()=>policy(change)).toThrow();
    expect(()=>evaluate({...record,source:'other'},ctx)).toThrow();
    expect(()=>evaluate({...record,at:'tomorrow'},ctx)).toThrow();
  });
  it('preserves failed and invalidated lifecycle states without policy publication',()=>{
    for(const state of ['denied','cancelled','running','failed']) {
      expect(evaluate({...record,state,result:undefined},ctx)).toBeUndefined();
      expect(()=>evaluate({...record,state},ctx)).toThrow();
    }
    const failure = {HTTP:'unavailable', HTTPS:'unverified', TLS:'verification failed'};
    expect(evaluate({...record,state:'failed',result:failure},ctx)).toBeUndefined();
    expect(()=>evaluate({...record,result:failure},ctx)).toThrow();
  });
  it('rejects cross-audit, owner, target, time, run and row replay',()=>{
    const stored = {...record,policy:policy()};
    for(const change of [{audit:uuid(5)},{owner:uuid(6)},{observation:uuid(7)},{run:uuid(8)},
      {destination:'https://fixture.sentinelaudit.invalid:50001/'},{destination:'https://elsewhere.invalid/'},
      {at:result.Valid_until}]) expect(()=>readObservation(stored,{...ctx,...change})).toThrow();
    expect(()=>readObservation({...stored,policy:{...policy(),findings:policy(negative).findings}},ctx)).toThrow();
    expect(()=>readObservation({...stored,result:{...result,HSTS:'absent'}},ctx)).toThrow();
  });
  it('round trips a bound row and separates finding identities across assessments',()=>{
    const data={...record,result:{...result,...negative}};
    const stored={...data,policy:policy(negative)};
    expect(readObservation(JSON.parse(JSON.stringify(stored)),ctx)).toEqual(stored);
    const run=uuid(9);
    const second=evaluate({...data,run},{...ctx,run,observation:uuid(5)})!;
    expect(second.findings[0].fingerprint).not.toBe(stored.policy.findings[0].fingerprint);
  });
  it('keeps historical and policy reports distinct and origin-only',()=>{
    const fixture=readObservation(record,ctx);
    const data:AuditReportData={audit:{id:ctx.audit,project_name:'Lab',input_mode:'url_only',target_url:ctx.destination+'hidden?secret',
      original_filename:null,stored_filename:null,uploaded_file_size:null,authorization_confirmed:true,
      scope_description:'Synthetic',status:'created',created_at:ctx.at,updated_at:ctx.at},
      inspection:null,scan:null,findings:[],generatedAt:ctx.at,fixture};
    expect(fixture.policy).toBeUndefined();
    expect(reportService.generateMarkdownReport(data)).toContain('no policy recorded');
    const p=policy(negative);
    const text=reportService.generateMarkdownReport({...data,fixture:{...fixture,result:{...result,...negative} as typeof fixture.result,policy:p}});
    expect(text).toContain(p.version);
    expect(text).toContain(p.findings[0].fingerprint);
    expect(text).toContain('7 noncompliant');
    expect(text).not.toContain('hidden?secret');
  });
});
