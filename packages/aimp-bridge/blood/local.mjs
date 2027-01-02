import {purePackage} from "../../protocol/blood/pure.mjs";
// Node-only bulk data. The workerd module never processes private materials.
import {declarations,hostSignatures} from "../../protocol/blood/signatures.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";

const root=fileURLToPath(new URL(".",import.meta.url));
const mode=process.argv[2]??"--check";
assert(["--build","--check","--reproduce"].includes(mode));
const compiler="blood 0.0.30 (#76630ce8, store vintage #0a10e4f8)";
const sha=bytes=>createHash("sha256").update(bytes).digest("hex");
const dest=join(root,"local.bytes.json"),lock=join(root,"local.lock.json");
const symbols=[],sources={},upstream={};
const shared=["control_types.blood","documents.blood","records.blood","structure.blood","text.blood"];
for(const f of [...shared,...readdirSync(join(root,"local")).sort()]){
  if(!f.endsWith(".blood"))continue;
  assert(/^[a-z_]+\.blood$/.test(f));
  assert(!(f in sources));
  const source=f==="control_types.blood"?"../../protocol/blood/client":shared.includes(f)?"../../protocol/blood/network":"local";
  const raw=readFileSync(join(root,source,f),"utf8");
  const text=source==="local"?raw:raw.replace(/^@export\("aimp_[a-z_0-9]+"\) (?=pub fn aimp_)/gm,"");
  if(raw!==text)upstream[f]=sha(raw);
  sources[f]=text;
  for(const match of text.matchAll(/^@export\("(aimp_[a-z_0-9]+)"\) pub fn \1\(/gm))symbols.push(match[1]);
}
assert(symbols.includes("aimp_local_version") && new Set(symbols).size===symbols.length);
sources["package.blood"] = purePackage(symbols);
const flags=["build","aimp","--offline","--emit","cdylib","--release","--target","wasm32-unknown-unknown","--wasm-stack-size","131072"];
function compile(){
  const cwd=mkdtempSync(join(tmpdir(),"aimp-materials-"));
  try {
    for(const [file,code] of Object.entries(sources))writeFileSync(join(cwd,file),code);
    const run=(...args)=>execFileSync("blood",["--frozen",...args],{cwd,encoding:"utf8"});
    assert.equal(run("--version").trim(),compiler);
    run("check","--offline");
    run("lint");
    run(...flags,"-o",join(cwd,"out.wasm"));
    return readFileSync(join(cwd,"out.wasm"));
  } finally {rmSync(cwd,{force:true,recursive:true});}
}
const bytes=mode==="--build"||mode==="--reproduce"?compile():Buffer.from(JSON.parse(readFileSync(dest,"utf8")),"base64");
const mod=new WebAssembly.Module(bytes);
assert.deepEqual(WebAssembly.Module.imports(mod),[]);
const declared=declarations(Object.values(sources),symbols.map(s=>s.slice(5)));
const signatureSource=hostSignatures(bytes,symbols,declared);
const signatureFile=join(root,"../src/attachments/local-abi.generated.ts");
if(mode==="--build")writeFileSync(signatureFile,signatureSource);
else assert.equal(readFileSync(signatureFile,"utf8"),signatureSource,"stale Blood local signatures");
const g=new WebAssembly.Instance(mod).exports;
g.__wasm_call_ctors?.();
assert.equal(g.aimp_local_version(),1);
assert.equal(typeof g.blood_alloc,"function");
assert.deepEqual(Object.keys(g).filter(k=>k.startsWith("aimp_")).sort(),symbols.sort());
assert(bytes.length<=512*1024 && g.memory.buffer.byteLength<=1024*1024);
const hashes=Object.fromEntries(Object.entries(sources).map(([file,code])=>[file,sha(code)]));
const plan = g.blood_alloc(4096,16);
const used = g.aimp_scrub_plan(plan,4096);
assert(used>0 && used<=4096);
const scrub = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(new Uint8Array(g.memory.buffer,plan,used)));
assert(scrub.length===8 && scrub.every((r,i)=>r.id===i && !new RegExp(r.hint).test("")));
const outputs=[[lock,{compiler,flags,upstream,sources:hashes,sha256:sha(bytes),scrub}],[dest,bytes.toString("base64")]];
for(const [file,value] of outputs){
  const expected=JSON.stringify(value,null,2)+"\n";
  if(mode==="--build")writeFileSync(file,expected);
  else assert(readFileSync(file,"utf8")===expected,"stale Blood materials module: "+file);
}
console.log("Blood materials:",symbols.length,"exports,",bytes.length,"bytes, no imports,",sha(bytes));
