import {test} from 'node:test';import assert from 'node:assert/strict';import {deflateRawSync} from 'node:zlib';
import {compare,demo,readZip,crc32,safePath,sha256,merkle,inventory} from './engine.js';
const f=(path,value)=>({path,bytes:new TextEncoder().encode(value)});
function zip(path,text,{method=8,badcrc=false}={}){
 const name=Buffer.from(path),data=Buffer.from(text),compressed=method===8?deflateRawSync(data):data,crc=(crc32(data)+(badcrc?1:0))>>>0;
 const l=Buffer.alloc(30);l.writeUInt32LE(0x04034b50);l.writeUInt16LE(20,4);l.writeUInt16LE(method,8);l.writeUInt32LE(crc,14);l.writeUInt32LE(compressed.length,18);l.writeUInt32LE(data.length,22);l.writeUInt16LE(name.length,26);
 const c=Buffer.alloc(46);c.writeUInt32LE(0x02014b50);c.writeUInt16LE(20,4);c.writeUInt16LE(20,6);c.writeUInt16LE(method,10);c.writeUInt32LE(crc,16);c.writeUInt32LE(compressed.length,20);c.writeUInt32LE(data.length,24);c.writeUInt16LE(name.length,28);
 const offset=l.length+name.length+compressed.length,e=Buffer.alloc(22);e.writeUInt32LE(0x06054b50);e.writeUInt16LE(1,8);e.writeUInt16LE(1,10);e.writeUInt32LE(c.length+name.length,12);e.writeUInt32LE(offset,16);return Buffer.concat([l,name,compressed,c,name,e]);}
test('SHA-256 known vector',async()=>assert.equal(await sha256('abc'),'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'));
test('sample reconciliation and moved relationship',async()=>{const d=demo(),r=await compare(d.source,d.target);assert.deepEqual(r.counts,{'identical':1,'format-only':1,moved:1,modified:2,missing:1,ambiguous:0,added:1});assert.equal(r.score,50);assert.equal(r.exactScore,33.3);assert.equal(r.relationshipScore,100);assert.equal(r.broken.length,0);});
test('identity and order-independent roots',async()=>{const a=[f('b.md','two'),f('a.md','one')];const r=await compare(a,[...a].reverse());assert.equal(r.source.root,r.target.root);assert.equal(r.score,100);});
test('modified and missing never counted as verified',async()=>{const r=await compare([f('a.md','old'),f('b.md','lost')],[f('a.md','new')]);assert.equal(r.score,0);assert.equal(r.counts.modified,1);assert.equal(r.counts.missing,1);});
test('ambiguous identical moves not silently matched',async()=>{const r=await compare([f('a.md','same')],[f('b.md','same'),f('c.md','same')]);assert.equal(r.counts.ambiguous,1);assert.equal(r.counts.added,2);assert.equal(r.score,0);});
test('source relationship lost even with no broken destination links',async()=>{const r=await compare([f('a.md','[b](b.md)'),f('b.md','b')],[f('a.md','No reference'),f('b.md','b')]);assert.equal(r.relationshipScore,0);assert.equal(r.broken.length,0);});
test('broken refs; external and anchors ignored',async()=>{const r=await compare([], [f('a.md','[x](missing.md) [web](https://example.com) [section](#local)')]);assert.equal(r.broken.length,1);assert.equal(r.score,null);});
test('wiki links relative and unique basename',async()=>{const r=await inventory([f('a.md','[[Note|label]]'),f('folder/Note.md','note')]);assert.equal(r[0].links[0].target,'folder/Note.md');assert.equal(r[0].links[0].ok,true);});
test('stored and deflated ZIP with CRC',async()=>{for(const method of [0,8]){const a=await readZip(zip('notes/readme.md','hi',{method}));assert.equal(a[0].path,'notes/readme.md');assert.equal(new TextDecoder().decode(a[0].bytes),'hi');}});
test('reject corrupt and unsafe ZIP',async()=>{await assert.rejects(readZip(zip('a','hi',{badcrc:true})),/integrity/);await assert.rejects(readZip(zip('../evil','hi')),/Unsafe/);await assert.rejects(readZip(Buffer.from('not zip')),/valid ZIP/);});
test('path validation',()=>{for(const p of ['/a','C:/a','../a','x/../../a','a\u0000b'])assert.throws(()=>safePath(p));assert.equal(safePath('a/./b'),'a/b');});
test('root changes with path or bytes',async()=>{const a=await merkle(await inventory([f('a','x')])),b=await merkle(await inventory([f('b','x')])),c=await merkle(await inventory([f('a','y')]));assert.notEqual(a,b);assert.notEqual(a,c);});
