import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import metadata from "../package.json" with { type: "json" };

it("reports the package version without initializing a Bridge profile", ({ onTestFinished }) => {
  const dir = mkdtempSync(join(tmpdir(), "aimp-version-"));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  const profile = join(dir, "unused");
  for (const flag of ["--version", "-v"]) {
    const version = execFileSync(process.execPath, ["--import", "tsx", "src/cli.ts", flag], {
      env: { ...process.env, HOME: dir, USERPROFILE: dir, AIMP_BRIDGE_DATA_DIR: profile },
      encoding: "utf8",
    });
    expect(version.trim()).toBe(metadata.version);
  }
  expect(existsSync(profile)).toBe(false);
});

it("does not compile a guest on import and selects a guest only for the matching operation",({onTestFinished})=>{
  const dir=mkdtempSync(join(tmpdir(),"aimp-lazy-"));
  onTestFinished(()=>rmSync(dir,{recursive:true,force:true}));
  const counts=execFileSync(process.execPath,["--import","tsx","--input-type=module","-e",`
    const native=WebAssembly.Module;
    const names=[];
    WebAssembly.Module=class extends native {
      constructor(bytes){
        super(bytes);
        const exports=native.exports(this).map(e=>e.name);
        names.push(exports.includes("aimp_local_version")?"files":exports.includes("aimp_host_history")?"client":exports.includes("aimp_route")?"network":"catalog");
      }
    };
    const api=await import("./src/index.ts");
    if(names.length)throw Error("module loaded for metadata");
    api.sanitizeInboundAttachmentFilename("report.txt");
    api.sanitizeInboundAttachmentFilename("report2.txt");
    const {bloodNumber}=await import("@aimp-relay/protocol");
    bloodNumber("address_parts","demo@a.example.test",19);
    bloodNumber("address_parts","demo@b.example.test",19);
    bloodNumber("address_status","demo@a.example.test");
    bloodNumber("address_status","demo@b.example.test");
    const {inspect}=await import("./src/attachments/local.ts");
    inspect("hi",20);
    inspect("there",20);
    process.stdout.write(JSON.stringify(names));
  `],{env:{...process.env,HOME:dir,USERPROFILE:dir,AIMP_BRIDGE_DATA_DIR:join(dir,"unused")},encoding:"utf8"});
  expect(JSON.parse(counts)).toEqual(["client","network","catalog","files"]);
  expect(existsSync(join(dir,"unused"))).toBe(false);
});

it("serves version and capability probes without loading sockets or compiling Wasm",({onTestFinished})=>{
  const dir=mkdtempSync(join(tmpdir(),"aimp-probe-"));
  onTestFinished(()=>rmSync(dir,{recursive:true,force:true}));
  const profile=join(dir,"unused");
  const source=`
    const {createRequire}=await import("node:module");
    const require=createRequire(import.meta.url);
    WebAssembly.Module=class {constructor(){throw Error("unexpected_wasm");}};
    process.argv=[process.execPath,"cli.js",...process.argv.slice(1)];
    await import("./dist/cli.js");
    if(Object.keys(require.cache).some(file=>file.split(String.fromCharCode(92)).join("/").includes("/node_modules/ws/")))throw Error("unexpected_socket_dependency");
  `;
  for(const args of [["--version"],["capabilities"],["capabilities","--json"]]){
    const output=execFileSync(process.execPath,["--input-type=module","-e",source,"--",...args],{
      env:{...process.env,HOME:dir,USERPROFILE:dir,AIMP_BRIDGE_DATA_DIR:profile},encoding:"utf8",stdio:"pipe"
    });
    if(args[0]==="--version")expect(output.trim()).toBe(metadata.version);
    else expect(JSON.parse(output)).toMatchObject({signed_text_replies:true,bilateral_v1:true});
  }
  expect(existsSync(profile)).toBe(false);
});
