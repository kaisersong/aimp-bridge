import {purePackage} from "./pure.mjs";
// Each runtime links only its production roots. Public tables and browser
// rules are compiled separately. Ordinary checks never invoke a compiler.
import {endpoints} from "./endpoints.mjs";
import {declarations,hostSignatures} from "./signatures.mjs";
import {bindings} from "./bindings.mjs";
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {createHash} from "node:crypto";
import {readFileSync, readdirSync, mkdtempSync, writeFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";

const dir = fileURLToPath(new URL(".",import.meta.url));
const work = join(dir,"network");
const mode = process.argv[2] ?? "--check";
assert(["--check","--build","--reproduce"].includes(mode));
const compiler = "blood 0.0.30 (#76630ce8, store vintage #0a10e4f8)";
const target = join(dir,"network.wasm");
const projections = join(dir,"../src/signing.generated.json");
const vocabulary = join(dir,"../src/vocabulary.generated.json");
const hash = v => createHash("sha256").update(v).digest("hex");
const companion=join(dir,"client");
const units = folder => readdirSync(folder).filter(f=>f.endsWith(".blood")).sort().map(f=>join(folder,f));
const core=[join(dir,"decisions.blood"),...units(work)];
const local=units(companion);
const input=new Map([...core,...local].map(f=>[f,readFileSync(f,"utf8")]));
const exported=/^@export\("aimp_([a-z_0-9]+)"\) (?=pub fn aimp_\1\()/gm;
const declared=[...input.values()].flatMap(code=>[...code.matchAll(exported)].map(m=>m[1]));
assert.equal(declared.length,new Set(declared).size,"ambiguous guest operation");
const abi=bindings(dir,new Set(declared));
const logical=declarations(input.values(),declared);
function profile(file) {
  const sources={},symbols=[],upstream={};
  const roots=abi[file];
  for(const path of file==="network"?core:input.keys()){
    const name=path.split(/[\\/]/).pop();
    assert(!sources[name] && /^[a-z_]+\.blood$/.test(name),name);
    const text=input.get(path);
    // Strip export attributes only. Keep one implementation, even for
    // operations used by both the network and the local bridge.
    const body=text.replace(exported,(annotation,key)=>{
      if(!roots.has(key))return "";
      symbols.push("aimp_"+key);
      return annotation;
    });
    if(body!==text)upstream[name]=hash(text);
    sources[name]=body;
  }
  assert.deepEqual([...symbols].sort(),[...roots].map(k=>"aimp_"+k).sort(),"unresolved "+file+" ABI");
  assert(symbols.includes("aimp_abi"));
  sources["package.blood"] = purePackage(symbols);
  return {sources,symbols,upstream};
}
const flags = ["build","aimp","--offline","--emit","cdylib","--release","--target","wasm32-unknown-unknown","--wasm-stack-size","131072"];
function compile(sources){
  const temp=mkdtempSync(join(tmpdir(),"aimp-network-build-"));
  try {
    for (const [file,code] of Object.entries(sources))writeFileSync(join(temp,file),code);
    const run=(...args)=>execFileSync("blood",["--frozen",...args],{cwd:temp,encoding:"utf8"});
    assert.equal(run("--version").trim(),compiler);
    run("check","--offline");
    run("lint");
    run(...flags,"-o",join(temp,"network.wasm"));
    return readFileSync(join(temp,"network.wasm"));
  } finally {rmSync(temp,{recursive:true,force:true});}
}
function moduleFor(file){
  const {sources,symbols,upstream}=profile(file);
  const embedded=join(dir,file+".bytes.json");
  const binary=mode!=="--check"?compile(sources):file!=="network"?
    Buffer.from(JSON.parse(readFileSync(embedded,"utf8")),"base64"):readFileSync(target);
  const mod=new WebAssembly.Module(binary);
  assert.deepEqual(WebAssembly.Module.imports(mod),[]);
  const signatureSource=hostSignatures(binary,symbols,logical);
  const obj=new WebAssembly.Instance(mod).exports;
  obj.__wasm_call_ctors?.();
  assert.equal(obj.aimp_abi(),1);
  if(file==="network")assert.equal(obj.aimp_locale(0,0,0,0,0,0),1);
  assert.deepEqual(Object.keys(obj).filter(k=>k.startsWith("aimp_")).sort(),symbols.sort());
  assert(binary.length < 1024*1024 && obj.memory.buffer.byteLength <= 1024*1024);
  const entries={compiler,flags,upstream,
    sources:Object.fromEntries(Object.entries(sources).map(([k,v])=>[k,hash(v)])),
    exports:symbols,length:binary.length,sha256:hash(binary)};
  const files=[
    [join(dir,"../src/"+file+"-abi.generated.ts"),signatureSource],
    [join(dir,file+".lock.json"),JSON.stringify(entries,null,2)+"\n"],
    [embedded,JSON.stringify(binary.toString("base64"))+"\n"],
  ];
  if(file==="network")files.push([target,binary]);
  console.log("Blood "+file+":",symbols.length,"exports,",binary.length,"bytes, no imports,",entries.sha256);
  return {obj,symbols,files};
}
const network=moduleFor("network");
const client=moduleFor("client");
const catalog=moduleFor("catalog");
const {obj}=catalog;
const paths=endpoints(obj,network.obj);
const apiSource="// Generated from Blood and checked against the inbound router. Do not edit.\n"+
  "export const apiPaths = Object.freeze("+JSON.stringify(paths,null,2)+" as const);\n";
// Derive the public constants at build time. CLI metadata and imports
// must not initialize a crypto session or compile the network module.
const schema = Array.from({length:7},(_,kind)=>{
  const out = obj.blood_alloc(256,16);
  const n = obj.aimp_signing_schema(kind,out,256);
  assert(n>0 && n<=256);
  const text = new TextDecoder("utf-8",{fatal:true}).decode(new Uint8Array(obj.memory.buffer,out,n));
  const [domain,fields,extra] = text.split("\n");
  assert(domain?.startsWith("AIMP-RELAY/1/") && fields!==undefined && extra===undefined);
  assert.equal(Boolean(fields),kind<4);
  const keys = fields?fields.split(","):[];
  assert.equal(keys.length,new Set(keys).size);
  return {domain,keys};
});
assert.equal(new Set(schema.map(x=>x.domain)).size,schema.length);
const constants = JSON.stringify(schema,null,2)+"\n";
// Specialize only public, finite vocabulary. Never preclassify an
// arbitrary user string or provide an optimistic default for an unknown act.
function words(kind,decide) {
  const ptr=obj.blood_alloc(512,16);
  const n=obj.aimp_vocabulary(kind,ptr,512);
  assert(n>0 && n<=512);
  const lines=new TextDecoder("utf-8",{fatal:true}).decode(new Uint8Array(obj.memory.buffer,ptr,n)).split("\n");
  const values=Object.create(null);
  for(const [i,line] of lines.entries()) {
    if(!line)continue;
    for(const word of line.split(",")){
      assert(/^[a-z][a-z_0-9]{0,31}$/.test(word) && !Object.hasOwn(values,word));
      const input=new TextEncoder().encode(word);
      const p=obj.blood_alloc(input.length,16);
      new Uint8Array(obj.memory.buffer,p,input.length).set(input);
      const code=decide(p,input.length);
      assert.equal(code,i+1);
      values[word]=code;
    }
  }
  return values;
}
const terms=JSON.stringify({tier:words(0,obj.aimp_tier),speech:words(1,obj.aimp_speech)},null,2)+"\n";
// Reduce finite results all the way to the public wire record. This is
// evaluated at build time from the verified guest, never from Host enums.
function specialize(name, dimensions, args=[]) {
  if (args.length<dimensions.length) {
    const [start,count]=dimensions[args.length];
    return Array.from({length:count},(_,i)=>specialize(name,dimensions,[...args,start+i]));
  }
  const owner=obj;
  const fn=owner["aimp_"+name];
  assert.equal(fn.length,args.length+2);
  const capacity=name==="mcp_registry"?8192:2048;
  const ptr=owner.blood_alloc(capacity,16);
  const len=fn(...args,ptr,capacity);
  assert(len>0 && len<=capacity,name);
  return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(new Uint8Array(owner.memory.buffer,ptr,len)));
}
function canonicalOrder(fields) {
  const binary=Buffer.alloc(fields.reduce((size,k)=>size+4+2*k.length,0));
  let pos=0;
  for(const key of fields){
    pos=binary.writeUInt32BE(2*key.length,pos);
    for(let i=0;i<key.length;i++) pos=binary.writeUInt16BE(key.charCodeAt(i),pos);
  }
  const input=obj.blood_alloc(binary.length,16);
  const out=obj.blood_alloc(4*fields.length,16);
  new Uint8Array(obj.memory.buffer,input,binary.length).set(binary);
  const length=obj.aimp_jcs_order(input,binary.length,out,4*fields.length);
  assert.equal(length,4*fields.length);
  const values=new DataView(obj.memory.buffer,out,length);
  const names=fields.map((_,i)=>fields[values.getUint32(i*4)]);
  assert.equal(new Set(names).size,fields.length);
  assert.deepEqual(names,[...fields].sort());
  return names;
}
const outcomes=join(dir,"../src/outcomes.generated.ts");
const flag=[0,2];
// A metadata import (including --version) must never start either guest.
function limits(name,count){
  const getter=obj["aimp_"+name];
  const rows=Array.from({length:count},(_,i)=>getter(i));
  assert(rows.every(value=>Number.isInteger(value)&&value>0)&&getter(count)===0);
  return rows;
}
const models={
  groupLimits:limits("group_limit",16),
  mailLimits:limits("mail_limit",11),
  commandCatalog:specialize("command_catalog",[]),
  commandFeatures:specialize("command_features",[flag,flag]),
  peerPolicy:specialize("peer_policy",[]),
  peerLayouts:specialize("peer_layout",[[0,4]]),
  waitLimits:specialize("wait_limits",[]),
  turnLimits:specialize("turn_limits",[]),
  desktopProfile:specialize("desktop_profile",[]),
  hostSchedule:specialize("host_schedule",[]),
  publicCatalog:specialize("public_catalog",[]),
  installCatalog:specialize("install_catalog",[]),
  inboxVisible:specialize("inbox_visible",[[0,3],[0,3],flag]),
  mcpRegistry:specialize("mcp_registry",[[0,6],[0,4]]),
  mcpManifest:specialize("mcp_manifest",[]),
  mcpContactSchema:specialize("mcp_contact_schema",[]),
  fileProfile:specialize("file_profile",[]),
  taskCatalog:specialize("task_catalog",[]),
  directApi:specialize("direct_api",[]),
  documentCodes:specialize("document_codes",[]),
  jsonValues:specialize("jcs_value",[[0,3],[0,9],flag]),
  protocolSpec:specialize("protocol_spec",[]),
  approvalSchema:specialize("approval_schema",[]),
  signedPrefixes:specialize("signed_prefixes",[]),
  materialOutcomes:specialize("material_outcome",[[1,3],[0,4],flag,flag]),
  permissionOutcomes:specialize("permission_outcome",[[1,3],[0,4],flag,flag]),
  trustOutcomes:specialize("trust_outcome",[flag,flag,flag,flag]),
  effectOutcomes:specialize("inbound_outcome",[[0,32]]),
  consentOutcomes:specialize("consent_outcomes",[flag]),
  consentLimits:specialize("consent_limits",[]),
};
models.canonicalSets=[
  ...schema.slice(0,4).map(s=>s.keys),
  models.approvalSchema.fields.map(row=>row[0]),
  ...specialize("common_members",[]).map(row=>row.split(",")),
].map(canonicalOrder);
const materialized="// Generated from the Blood catalog module. Do not edit.\n"+
  Object.entries(models).map(([k,value])=>"export const "+k+" = "+JSON.stringify(value)+" as const;\n").join("");
const outputs=[[join(dir,"../src/api.generated.ts"),apiSource],abi.manifest,...network.files,...client.files,...catalog.files,[projections,constants],[vocabulary,terms],[outcomes,materialized]];
for(const [file,data] of outputs){
  if(mode==="--build")writeFileSync(file,data);
  else assert(readFileSync(file).equals(Buffer.from(data)),"stale Blood input or output: "+file);
}
