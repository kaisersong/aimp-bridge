import {purePackage,pureSymbols} from "../blood/pure.mjs";
import {readFileSync} from "node:fs";
import {expect,it} from "vitest";
import {declarations,hostSignatures} from "../blood/signatures.mjs";

const read=p=>readFileSync(new URL("../blood/"+p,import.meta.url));
const data=name=>JSON.parse(read(name).toString("utf8"));

it("requires the physical ABI and stack selected for each build target",()=>{
  const native=read("../../aimp-bridge/blood/bridge.wasm");
  const oracle=Buffer.from(data("oracle.json").wasm,"base64");
  const runtime=read("network.wasm");
  for(const [bytes,profile] of [[oracle,"decisions"],[native,"native"],[runtime,"runtime"]]){
    const [call,layout,otherLayout]=profile==="runtime"?["locale","sss","ssfu"]:["permission","uuuu","ufuu"];
    const roots=["aimp_abi","aimp_"+call];
    const shapes=new Map([["abi",""],[call,layout]]);
    expect(hostSignatures(bytes,roots,shapes,profile)).toContain(JSON.stringify(call)+": "+JSON.stringify(layout));
    for(const other of ["native","decisions","runtime","unspecified"])if(other!==profile)
      expect(()=>hostSignatures(bytes,roots,shapes,other)).toThrow(/unexpected mutable state|unknown ABI profile/);
    // Matching arity does not cover the i32 vs f64 distinction.
    const mismatch=new Map(shapes).set(call,otherLayout);
    expect(()=>hostSignatures(bytes,roots,mismatch,profile)).toThrow("Wasm signature mismatch");
  }
});

it("refuses missing, duplicate, unnamed and non-terminal output bindings",()=>{
  const source=args=>'@export("aimp_sample") pub fn aimp_sample('+args+') -> u32 { 0 }';
  const valid=source("value: [u8], count: u64, now: f64, mut reply: [u8]");
  const list=["sample"];
  expect(declarations([valid],list).get("sample")).toEqual("slf>");
  for(const input of [[],[valid,valid],[source("mut out: [u8], k: u32")],
    [source("mut scalar: u32")],[source("raw: str")],[source("u32")]])
    expect(()=>declarations(input,list)).toThrow();
});

it("keeps local processing, browser specialization and Relay routing in their own production modules",()=>{
  const symbols=mod=>new Set(WebAssembly.Module.exports(new WebAssembly.Module(mod)).map(e=>e.name));
  const network=symbols(read("network.wasm"));
  const client=symbols(Buffer.from(data("client.bytes.json"),"base64"));
  const catalog=symbols(Buffer.from(data("catalog.bytes.json"),"base64"));
  const local=symbols(Buffer.from(data("../../aimp-bridge/blood/local.bytes.json"),"base64"));
  expect(network.has("aimp_route")).toBe(true);
  expect(client.has("aimp_event_keep")).toBe(true);
  expect(local.has("aimp_local_version")).toBe(true);
  expect(catalog.has("aimp_browser_login")).toBe(true);
  for(const entry of [network,client]){
    expect(entry.has("aimp_abi")).toBe(true);
    expect(entry.has("aimp_browser_login")).toBe(false);
    expect(entry.has("aimp_local_version")).toBe(false);
  }
  expect(network.has("aimp_muse_pane")).toBe(false);
  expect(client.has("aimp_route")).toBe(false);
  expect(local.has("aimp_route")).toBe(false);
});

it("declares no ambient capabilities in the compiled and native message cores",()=>{
  for (const manifest of ["package.blood","../../aimp-bridge/blood/core/package.blood"]) {
    const text=read(manifest).toString("utf8");
    expect(pureSymbols(text)).toContain("aimp_abi");
  }
  const text=purePackage(["aimp_abi"]);
  expect(text).toContain("caps: []");
  for (const change of ["","caps: [.Fs]","caps: [] caps: [.Net]","caps: [] deps: []",
      "caps: [] test_caps: [.Clock]",'// caps: []\n    caps: [.Env]']) {
    expect(()=>pureSymbols(text.replace("caps: []",change))).toThrow();
  }
  for(const bad of [[],["aimp_abi","aimp_abi"],["outside"],["aimp_a\""]])
    expect(()=>purePackage(bad)).toThrow();
});
