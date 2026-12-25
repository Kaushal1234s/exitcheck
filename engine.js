// ExitCheck — dependency-free, local archive auditing.
export const LIMITS = {entries: 5000, individual: 16*1024*1024, total: 96*1024*1024, compressed: 64*1024*1024};
const utf8 = new TextDecoder('utf-8', {fatal:true});
const enc = new TextEncoder();
const hex = b => Array.from(new Uint8Array(b), x=>x.toString(16).padStart(2,'0')).join('');
export async function sha256(b) { return hex(await crypto.subtle.digest('SHA-256', typeof b==='string'?enc.encode(b):b)); }
export function safePath(s) {
  s = s.normalize('NFC').replace(/\\/g,'/');
  if (!s || s.startsWith('/') || /^[a-z]:/i.test(s) || /[\x00-\x1f\x7f]/.test(s)) throw Error('Unsafe archive path');
  const p=s.split('/').filter(x=>x && x!=='.');
  if (!p.length || p.includes('..')) throw Error('Unsafe archive path');
  return p.join('/');
}
const CRC_TABLE=Array.from({length:256},(_,n)=>{for(let k=0;k<8;k++) n=(n&1)?0xedb88320^(n>>>1):n>>>1;return n>>>0});
export function crc32(b){let c=0xffffffff;for(const x of b)c=CRC_TABLE[(c^x)&255]^(c>>>8);return (c^0xffffffff)>>>0;}
async function inflate(bytes,size){
  const reader=new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
  let n=0;const chunks=[];
  try {while(true){const {done,value}=await reader.read();if(done)break;n+=value.length;if(n>size||n>LIMITS.individual)throw Error('ZIP expansion exceeds declared size');chunks.push(value);}}
  finally{await reader.cancel().catch(()=>{});}
  const out=new Uint8Array(n);let off=0;for(const c of chunks){out.set(c,off);off+=c.length;}return out;
}
export async function readZip(input){
  const a=new Uint8Array(input);if(a.length>LIMITS.compressed)throw Error('ZIP exceeds 64 MiB compressed limit');
  const v=new DataView(a.buffer,a.byteOffset,a.byteLength), u16=i=>v.getUint16(i,true),u32=i=>v.getUint32(i,true);
  let end=-1;for(let i=a.length-22;i>=Math.max(0,a.length-65557);i--)if(u32(i)===0x06054b50&&i+22+u16(i+20)===a.length){end=i;break;}
  if(end<0)throw Error('Not a valid ZIP archive');
  const count=u16(end+10), dir=u32(end+16), dirSize=u32(end+12);
  if(u16(end+4)||u16(end+6)||u16(end+8)!==count||count>LIMITS.entries||dir+dirSize!==end)throw Error('Unsupported ZIP layout or entry limit exceeded');
  let pos=dir,total=0;const files=[],seen=new Set();
  for(let i=0;i<count;i++){
    if(pos+46>end||u32(pos)!==0x02014b50)throw Error('Invalid ZIP central directory');
    const flags=u16(pos+8),method=u16(pos+10),crc=u32(pos+16),packed=u32(pos+20),size=u32(pos+24),nl=u16(pos+28),xl=u16(pos+30),cl=u16(pos+32),local=u32(pos+42), next=pos+46+nl+xl+cl;
    if(next>end||flags&1||u16(pos+34)||size>LIMITS.individual||total+size>LIMITS.total)throw Error('Encrypted, multidisk or oversized ZIP entry');
    const raw=utf8.decode(a.subarray(pos+46,pos+46+nl));pos=next;
    if(raw.endsWith('/'))continue;
    const path=safePath(raw);if(seen.has(path))throw Error('Duplicate normalized path: '+path);seen.add(path);
    if(local+30>dir||u32(local)!==0x04034b50||u16(local+8)!==method||u16(local+6)!==flags)throw Error('Invalid local ZIP header');
    const start=local+30+u16(local+26)+u16(local+28);
    if(start+packed>dir||start<local+30||utf8.decode(a.subarray(local+30,local+30+u16(local+26)))!==raw)throw Error('Invalid ZIP data bounds');
    let bytes;if(method===0)bytes=a.slice(start,start+packed);else if(method===8)bytes=await inflate(a.subarray(start,start+packed),size);else throw Error('Unsupported ZIP compression method: '+method);
    if(bytes.length!==size||crc32(bytes)!==crc)throw Error('ZIP integrity check failed: '+path);
    total+=size;files.push({path,bytes});
  }
  if(pos!==end)throw Error('Unexpected ZIP directory length');
  return files;
}
export async function readFiles(files){
  if(files.length>LIMITS.entries)throw Error('Too many files');
  if(files.length===1&&/\.zip$/i.test(files[0].name)){
    if(files[0].size>LIMITS.compressed)throw Error('ZIP exceeds 64 MiB'); return readZip(await files[0].arrayBuffer());
  }
  let total=0;const out=[],seen=new Set();
  const paths=files.map(f=>f.webkitRelativePath||f.name);
  const root=files.every(f=>f.webkitRelativePath)&&paths.every(p=>p.split('/')[0]===paths[0].split('/')[0]);
  for(let i=0;i<files.length;i++){const f=files[i];total+=f.size;
    if(f.size>LIMITS.individual||total>LIMITS.total)throw Error('File size limit exceeded');
    const path=safePath(root?paths[i].split('/').slice(1).join('/'):paths[i]);if(seen.has(path))throw Error('Duplicate path '+path);seen.add(path);
    out.push({path,bytes:new Uint8Array(await f.arrayBuffer())});
  }return out;
}
const docRe=/\.(md|markdown|txt|html?|csv|json)$/i;
const linkRe=/!?\[[^\]\n]*\]\(<?([^\s)>]+)>?(?:\s+"[^"]*")?\)|\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]|(?:href|src)\s*=\s*["']([^"']+)["']/gi;
function links(text,path,all){
  const result=[];for(const m of text.matchAll(linkRe)){
    if(!/\.(md|markdown|html?)$/i.test(path))continue;
    const raw=m[1]||m[2]||m[3];if(!raw||/^(?:[a-z][a-z0-9+.-]*:|\/\/|#)/i.test(raw))continue;
    let target;try{target=decodeURIComponent(raw.split('#')[0].split('?')[0]);}catch{target=raw;}
    if(!target)continue;
    const parts=target.startsWith('/')?[]:path.split('/').slice(0,-1);let valid=true;
    for(const p of target.split('/')){if(!p||p==='.')continue;if(p==='..'){if(!parts.length){valid=false;break;}parts.pop();}else parts.push(p);}
    const resolved=parts.join('/').normalize('NFC');
    let candidates=[resolved];if(m[2]){candidates.push(resolved+'.md');const basename=target.split('/').pop();const matches=[...all].filter(p=>p===basename+'.md'||p.endsWith('/'+basename+'.md'));if(matches.length===1)candidates.push(matches[0]);}
    result.push({raw,target:candidates.find(p=>valid&&all.has(p))||resolved,ok:valid&&candidates.some(p=>all.has(p))});
  }return result;
}
function cleanText(t){return t.replace(/\r\n/g,'\n').replace(/^\uFEFF/,'').trim();}
export async function inventory(files){
  const paths=new Set(files.map(f=>f.path));
  const result=[];for(const f of files){let text=null;if(docRe.test(f.path)){try{text=utf8.decode(f.bytes);}catch{}}
    const hash=await sha256(f.bytes), normalized=text===null?null:await sha256(cleanText(text));
    result.push({path:f.path,size:f.bytes.length,kind:docRe.test(f.path)?'document':'attachment',hash,normalized,links:text===null?[]:links(text,f.path,paths)});
  }return result.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
}
export async function merkle(items){
  let level=await Promise.all(items.map(x=>sha256(JSON.stringify([x.path,x.size,x.hash]))));if(!level.length)return sha256('');
  while(level.length>1){const next=[];for(let i=0;i<level.length;i+=2)next.push(await sha256(level[i]+(level[i+1]||level[i])));level=next;}return level[0];
}
export async function compare(source,target){
  const left=await inventory(source),right=await inventory(target),byPath=new Map(right.map(x=>[x.path,x])),used=new Set(),rows=[],unmatched=[];
  const add=(a,b,status)=>{if(b)used.add(b.path);rows.push({source:a?.path||null,target:b?.path||null,kind:(a||b).kind,status,sourceHash:a?.hash||null,targetHash:b?.hash||null});};
  for(const a of left){const b=byPath.get(a.path);if(b){add(a,b,a.hash===b.hash?'identical':a.normalized&&a.normalized===b.normalized?'format-only':'modified');}else unmatched.push(a);}
  const byHash=new Map();for(const b of right)if(!used.has(b.path)){const arr=byHash.get(b.hash)||[];arr.push(b);byHash.set(b.hash,arr);}
  for(const a of unmatched){const candidates=(byHash.get(a.hash)||[]).filter(b=>!used.has(b.path));if(candidates.length===1)add(a,candidates[0],'moved');else if(candidates.length>1)add(a,null,'ambiguous');else add(a,null,'missing');}
  for(const b of right)if(!used.has(b.path))add(null,b,'added');
  const mapping=new Map(rows.filter(r=>r.source&&r.target).map(r=>[r.source,r.target])),rightMap=new Map(right.map(x=>[x.path,x]));
  const broken=right.flatMap(b=>b.links.filter(l=>!l.ok).map(l=>({page:b.path,reference:l.raw,target:l.target})));
  const relationships=[];for(const a of left){const mapped=mapping.get(a.path);if(!mapped)continue;for(const l of a.links.filter(l=>l.ok)){const expected=mapping.get(l.target);const present=expected&&rightMap.get(mapped).links.some(x=>x.ok&&x.target===expected);relationships.push({source:a.path,target:l.target,migratedPage:mapped,expected:expected||null,preserved:!!present});}}
  const counts=Object.fromEntries(['identical','format-only','moved','modified','missing','ambiguous','added'].map(s=>[s,rows.filter(r=>r.status===s).length]));
  const exact=counts.identical+counts.moved, verified=exact+counts['format-only'];
  const percent=(num,den)=>den?Math.round(1000*num/den)/10:null;
  return {schema:'exitcheck.audit.v1',source:{count:left.length,root:await merkle(left),files:left},target:{count:right.length,root:await merkle(right),files:right},counts,score:percent(verified,left.length),exactScore:percent(exact,left.length),relationships,relationshipScore:percent(relationships.filter(x=>x.preserved).length,relationships.length),broken,rows};
}
export function demo(){
 const file=(path,text)=>({path,bytes:enc.encode(text)});
 return {source:[file('Home.md','# Home\n[Research](Research.md)\n![diagram](assets/diagram.txt)\n[Budget](Budget.csv)'),file('Research.md','# Research\nMethod notes'),file('Budget.csv','item,cost\nkit,10'),file('assets/diagram.txt','diagram example'),file('assets/photo.bin','sample image bytes'),file('Lab.md','Lab log\n')],target:[file('Home.md','# Home\n[Research](notes/Research.md)\n![diagram](assets/diagram.txt)\n[Budget](Budget.csv)'),file('notes/Research.md','# Research\nMethod notes'),file('Budget.csv','item,cost\nkit,12'),file('assets/diagram.txt','diagram example'),file('Lab.md','Lab log\r\n'),file('Welcome.md','# Generated by importer')]};
}
