import { createHash } from 'node:crypto';
import { z } from 'zod';

export const limits = { entries:256, depth:4, files:16, bytes:32768, total:131072, lines:1024, line:1024, ms:5000 } as const;
export const profile = {
  capability:'SentinelAudit Dockerfile user', version:'SA-DF-1.0.0', rule:'SA-DF-USER-01',
  title:'Explicit non-root final-stage user', category:'Static container configuration',
  requirement:'Declare a nonzero numeric user in the last stage.',
  limitation:'Text only. Base image defaults, account mappings, selected build targets and runtime overrides are unknown. No container security conclusion.',
  remediation:'Review whether elevated privileges are necessary. If feasible, select a suitable non-root account and check file ownership and startup compatibility.',
  reference:'https://docs.docker.com/build/building/best-practices/#user',
} as const;

const reasons = {
  root:'Final USER explicitly selects root or UID zero',
  numeric:'Final USER specifies a positive numeric UID',
  inherited:'No explicit final USER. Inherited identity unknown',
  named:'Named account has no verified UID',
  variable:'User expression requires expansion',
  syntax:'Unsupported syntax or parser directive',
  malformed:'Malformed or missing stage or instruction',
  encoding:'Unsupported encoding or control characters',
  limit:'File exceeds the text or line limit',
  filename:'Unsupported Dockerfile name',
} as const;
export type Reason = keyof typeof reasons;
export const location = z.string().regex(/^(?:[A-Za-z0-9_-]{1,40}\/){0,4}Dockerfile$/);
const sha = (data:string | Buffer) => createHash('sha256').update(data).digest('hex');
export const evidence = z.object({
  path:location, digest:z.string().regex(/^[a-f0-9]{64}$/),
  reason:z.enum(Object.keys(reasons) as [Reason,...Reason[]]),
  line:z.number().int().min(1).max(limits.lines).nullable(),
  stage:z.number().int().min(0).max(limits.lines),
}).strict();
export type Evidence = z.infer<typeof evidence>;

// One physical line per instruction. Never skip syntax that can hide a stage or USER.
export function interpret(path:string, bytes:Buffer): Evidence {
  location.parse(path);
  if (bytes.length > limits.bytes) throw Error('File budget exceeded');
  const digest = sha(bytes);
  let stage = 0;
  const result = (reason:Reason, line:number|null=null) => ({path,digest,stage,reason,line});
  if (bytes.some(b=>b>126 || (b<32 && ![9,10,13].includes(b)))) return result('encoding');
  const text = bytes.toString('ascii');
  if (/\r(?!\n)/.test(text)) return result('encoding');
  const lines = text.split(/\r?\n/);
  if (lines.length > limits.lines) return result('limit');
  const aliases = new Set<string>();
  let last: Evidence | undefined;
  for (const [index,raw] of lines.entries()) {
    const n = index+1;
    if (raw.length > limits.line) return result('limit',n);
    const line = raw.trim();
    if (!line) continue;
    if (/^#\s*[\w-]+\s*=/.test(line) || /[\\`]|<</.test(line)) return result('syntax',n);
    if (line.startsWith('#')) continue;
    const [word,...args] = line.split(/[ \t]+/);
    const [first,second,alias] = args;
    if (!first) return result('malformed',n);
    switch (word.toUpperCase()) {
      case 'FROM': {
        if (!/^[a-z0-9]+(?:[._/-][a-z0-9]+)*(?::[\w][\w.-]{0,127})?$/.test(first)) return result('syntax',n);
        if (args.length !== 1) {
          if (args.length!==3 || second.toUpperCase()!=='AS' || !/^[a-z][a-z0-9_-]*$/.test(alias) ||
              aliases.has(alias) || alias===first || alias==='scratch') return result('syntax',n);
          aliases.add(alias);
        }
        stage++;
        last = undefined;
        break;
      }
      case 'ARG':
        if (args.length!==1 || !/^[A-Za-z_][A-Za-z0-9_]*(?:=[a-zA-Z0-9_-]+)?$/.test(first)) return result('syntax',n);
        break;
      case 'WORKDIR':
        if (!stage || args.length!==1 || !/^\/[\w./-]*$/.test(first)) return result('syntax',n);
        break;
      case 'USER': {
        if (!stage || args.length!==1) return result('malformed',n);
        if (/^\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})$/.test(first)) {
          last=result('variable',n);
          break;
        }
        const parts=first.split(':');
        if (parts.length>2 || parts.some(p=>!(/^[a-z_][a-z0-9_-]{0,31}$/.test(p) ||
            (/^(0|[1-9][0-9]{0,9})$/.test(p) && Number(p)<=2147483647)))) return result('syntax',n);
        const user=parts[0];
        last=result(user==='root'||user==='0'?'root':/^\d/.test(user)?'numeric':'named',n);
        break;
      }
      default: return result('syntax',n);
    }
  }
  return last ?? result(stage?'inherited':'malformed');
}

export const binding = z.object({
  audit:z.string().uuid(), owner:z.string().uuid(), attempt:z.string().uuid(), run:z.string().uuid(),
}).strict();
export function summarize(context:z.infer<typeof binding>, input:Evidence[], otherNames:number) {
  const key=binding.parse(context);
  const records=evidence.array().max(limits.files).parse(input);
  z.number().int().min(0).max(limits.entries).parse(otherNames);
  if(new Set(records.map(r=>r.path.toLowerCase())).size!==records.length) throw Error('Duplicate evidence');
  const counts={eligible:records.length,evaluated:0,compliant:0,noncompliant:0,indeterminate:0,unsupported:0,otherNames};
  const files=records.sort((a,b)=>a.path<b.path?-1:1).map(row=>{
    const outcome=row.reason==='root'?'noncompliant':row.reason==='numeric'?'compliant':
      ['inherited','named','variable'].includes(row.reason)?'indeterminate':'unsupported';
    counts[outcome]++;
    if(outcome!=='unsupported') counts.evaluated++;
    return {path:row.path,line:row.line,stage:row.stage,outcome,summary:reasons[row.reason],
      fingerprint:'docker-user:'+sha(JSON.stringify([profile.rule,profile.version,key,row]))};
  });
  const findings=files.filter(f=>f.outcome==='noncompliant').map(f=>({
    ...profile,...f,run:key.run,attempt:key.attempt,audit:key.audit,priority:'Low',type:'policy',
  }));
  return {...profile,counts,files,findings,coverage:!files.length&&!otherNames?'not applicable':
    counts.indeterminate||counts.unsupported||otherNames?'incomplete':'decided within scope'};
}
