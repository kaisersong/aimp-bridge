// Only run when explicitly reproducing Blood. The programs are checked,
// never executed. Every denial has an identical positive compiler control.
import {strict as assert} from "node:assert";
import {spawnSync} from "node:child_process";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {purePackage} from "./pure.mjs";

const pure=purePackage(["aimp_abi"]);
const begin='namespace aimp\n@export("aimp_abi") pub fn aimp_abi() -> u32 { 1 }\n';
function check(manifest,source,blocked){
  const cwd=mkdtempSync(join(tmpdir(),"aimp-cap-"));
  try {
    writeFileSync(join(cwd,"package.blood"),manifest);
    writeFileSync(join(cwd,"main.blood"),begin+source+"\n");
    const r=spawnSync("blood",["--frozen","--no-color","check","--offline"],{cwd,encoding:"utf8",timeout:30000});
    if(r.error)throw r.error;
    assert.equal(r.signal,null);
    const output=r.stdout+r.stderr;
    assert.equal(r.status,blocked?1:0,output);
    if(blocked){
      const errors=output.split("\n").filter(line=>line.includes(" rejected "));
      assert.equal(errors.length,1,output);
      assert(errors[0].includes("rejected service_wiring:") &&
        errors[0].includes("does not declare capability `."+blocked+"`"),output);
    }
  } finally {rmSync(cwd,{recursive:true,force:true});}
}
check(pure,"pub fn main() -> u8 { 0 }");
const services=["Fs","Net","Clock","Random","Stdio","Env"];
for(const service of services){
  const source="pub fn main() -> u8 needs { std.sys."+service+" }"+
    (service==="Fs"?' fails { std.sys.IoError, std.Malformed } {\n    let _ = std.sys.Fs.read_text("fixture")?\n    0\n}':" { 0 }");
  check(pure.replace("caps: []","caps: [."+service+"]"),source);
  check(pure,source,service);
}
console.log("Pure Blood: no-service control and "+services.length+" paired compiler denials passed");
