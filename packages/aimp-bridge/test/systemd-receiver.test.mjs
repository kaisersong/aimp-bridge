import { it, expect } from "vitest";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recoverExternalReceiver } from "../host/systemd-receiver.mjs";

const task = process.platform === "win32" ? it.skip : it;
const hash = s => createHash("sha256").update(s).digest("hex");
const unit = "aimp-native-inbox.service";
const from = "sender@example.aimp.space", receiver = "other@example.aimp.space";
function fixture({onTestFinished}) {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), "aimp-guest-")));
  onTestFinished(() => rmSync(directory, {recursive:true, force:true}));
  const profile = join(directory,"profile");
  mkdirSync(profile);
  mkdirSync(join(directory,"node_modules/aimp-bridge/dist"),{recursive:true});
  const save = (name, text) => writeFileSync(join(directory,name),text,{mode:0o600});
  const config = {directory,profile,receiver,from,pins:{policy:hash("a"),unit:hash("unit"),
    launcher:hash("run"),cli:hash("cli")},dryRun:false};
  function policy(changes={}) {
    save("profile/service.json", JSON.stringify({address:receiver, startup:"external", from:"", dist:"",
      since:"2025-01-01",until:"9999-01-01",revision:"a",...changes}));
  }
  function rules(changes={}) {
    save("profile/automation-rules.json", JSON.stringify({address:receiver,revision:"a",
      rules:[{from,enabled:true,target:"hook",ownerLink:"same-account",...changes}]}));
  }
  policy();rules();
  save(unit,"unit");save("bridge-receive","run");save("node_modules/aimp-bridge/dist/cli.js","cli");
  const current = {Id:unit,LoadState:"not-found",ActiveState:"inactive",SubState:"dead",
    MainPID:"0",FragmentPath:"",NeedDaemonReload:"no",DropInPaths:"",UnitFileState:""};
  const changes=[];
  function control(args) {
    if(args[0]==="show") return Object.entries(current).map(([k,v])=>k+"="+v).join("\n")+"\n";
    changes.push(args);
    if(args[1]==="link") {
      Object.assign(current,{LoadState:"loaded",FragmentPath:join(directory,unit),UnitFileState:"linked-runtime"});
    } else if(args[1]==="start") {
      Object.assign(current,{ActiveState:"active",SubState:"running",MainPID:"700"});
    } else throw Error("unexpected mutation");
    return "";
  }
  return {config,policy,rules,current,changes,control,save,run:()=>recoverExternalReceiver(config,control)};
}

task("repairs only the lost runtime link once per fresh guest", ctx=>{
  const {run,config,changes,current}=fixture(ctx);
  const fresh={...current};
  expect(run()).toBe("requested");
  expect(run()).toBe("running");
  expect(changes).toEqual([["--runtime","link",join(config.directory,unit)],["--no-block","start",unit]]);
  Object.assign(current,fresh);
  expect(run()).toBe("requested");
  expect(run()).toBe("running");
  expect(changes).toHaveLength(4);
});
task("never reactivates an operator stop or a failed unit", ctx=>{
  const {run,current,changes}=fixture(ctx);
  run();
  Object.assign(current,{ActiveState:"inactive",SubState:"dead",MainPID:"0"});
  expect(run()).toBe("managed");
  current.ActiveState="failed";
  expect(run()).toBe("managed");
  expect(changes).toHaveLength(2);
});
task("refuses dry runs, incomplete and unexpected manager state", ctx=>{
  const {current,config,changes,run}=fixture(ctx);
  expect(recoverExternalReceiver({...config,dryRun:true},()=>{throw Error()})).toBe("skipped");
  expect(recoverExternalReceiver({...config,dryRun:undefined},()=>{throw Error()})).toBe("skipped");
  expect(()=>recoverExternalReceiver(config,()=>"")).toThrow();
  const base={...current};
  for(const changed of [{Id:"foreign"},{DropInPaths:"override.conf"},{LoadState:"masked"},
    {NeedDaemonReload:"yes"},{ActiveState:"reloading"},{MainPID:42},{FragmentPath:"/tmp/foreign"},
    {LoadState:"loaded",FragmentPath:config.directory}]) {
    Object.assign(current,base,changed);expect(run).toThrow();
  }
  expect(changes).toEqual([]);
});
task("stays local and fails closed for disabled, replaced, expired and mismatched policy", ctx=>{
  const {run,policy,rules,changes}=fixture(ctx);
  for(const p of [{address:from},{revision:"other"},{startup:"boot"},{since:"9998-01-01"},{disabled:true},
    {dist:"/tmp"},{from},{until:"2001-01-01"}]) {
    policy(p);expect(run).toThrow();
  }
  policy();
  for(const r of [{enabled:false},{from:receiver},{ownerLink:null},{target:"webhook"}]) {
    rules(r);expect(run).toThrow();
  }
  expect(changes).toEqual([]);
});
task("refuses altered, writable and symlinked code", ctx=>{
  const {run,save,changes,config}=fixture(ctx);
  save(unit,"altered");
  expect(run).toThrow();
  save(unit,"unit");
  const launcher=join(config.directory,"bridge-receive");
  chmodSync(launcher,0o666);expect(run).toThrow();
  rmSync(launcher);save("other","run");symlinkSync("other",launcher);
  expect(run).toThrow();
  expect(changes).toEqual([]);
});
task("rechecks consent and the linked unit before starting",ctx=>{
  const {config,policy,control,changes}=fixture(ctx);
  expect(()=>recoverExternalReceiver(config,args=>{
    const result=control(args);
    if(args[1]==="link")policy({disabled:true});
    return result;
  })).toThrow();
  expect(changes).toEqual([["--runtime","link",join(config.directory,unit)]]);
});
