import { it, expect } from "vitest";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { launchPlist, policyFor, policyStillActive, scheduledTask, service } from "../src/service.ts";
import type { AimpBridgeClient } from "../src/client.ts";

const job={node:"/path with spaces/node",cli:"/aimp&local/cli.js",data:"/user's data",label:"space.aimp.bridge.test",startup:"boot" as const};
it("uses an unprivileged identity and separate launchd arguments",()=>{
  const boot=launchPlist(job,"demo","/Users/demo");
  expect(boot).toContain("<key>UserName</key><string>demo</string>");
  expect(boot).toContain("<string>/aimp&amp;local/cli.js</string>");
  expect(boot).toContain("<key>SuccessfulExit</key><false/>");
  expect(boot).toContain("<key>RunAtLoad</key><true/>");
  expect(launchPlist({...job,startup:"login"},"demo","/Users/demo")).not.toContain("UserName");
});
it("runs Node directly with limited rights at startup or interactive login",()=>{
  const boot=scheduledTask(job,"install");
  expect(boot).toContain("-AtStartup");
  expect(boot).toContain("-LogonType S4U -RunLevel Limited");
  expect(boot).toContain("user''s data");
  expect(boot).toContain("-MultipleInstances IgnoreNew");
  expect(boot).toContain("-RestartInterval");
  expect(boot).toContain("-RepetitionInterval (New-TimeSpan -Minutes 1)");
  expect(boot).toContain("-Trigger @($g,$watch)");
  expect(scheduledTask({...job,until:"2030-05-13T14:00:00.000Z"},"install")).toContain("$watch.EndBoundary='2030-05-13T14:00:00Z'");
  expect(boot).not.toMatch(/cmd\.exe|ExecutionPolicy|RunLevel Highest/i);
  const login=scheduledTask({...job,startup:"login"},"install");
  expect(login).toContain("-AtLogOn -User $user");
  expect(login).toContain("-LogonType Interactive");
  expect(scheduledTask(job,"remove")).not.toContain("Start-ScheduledTask");
  expect(scheduledTask(job,"status")).not.toContain("Stop-ScheduledTask");
});
it("omits the watchdog when the finite authorization ends before its first tick",()=>{
  const task=scheduledTask({...job,until:new Date(Date.now()+35_000).toISOString()},"install");
  expect(task).toContain("Start-ScheduledTask");
  expect(task).toContain("-Trigger $triggers");
  expect(task).not.toMatch(/RepetitionInterval|EndBoundary/);
  const longer=scheduledTask({...job,until:new Date(Date.now()+3600_000).toISOString()},"install");
  expect(longer).toContain("$watchStart.ToUniversalTime() -lt");
  expect(longer).toContain("$triggers+=$watch");
});
it("distinguishes a missing Windows task from a scheduler error and verifies removal",()=>{
  const removal=scheduledTask(job,"remove");
  expect(removal).toContain("-ErrorAction Stop");
  expect(removal).toContain("CmdletizationQuery_NotFound");
  expect(removal).toContain("if(Find-AimpTask)");
  expect(scheduledTask(job,"snapshot")).toContain("Export-ScheduledTask");
  expect(scheduledTask(job,"restore")).toContain("-Xml $xml");
});

function installation(cleanup:(fn:()=>void)=>void){
  const dataDir=mkdtempSync(join(tmpdir(),"aimp-service-"));
  cleanup(()=>rmSync(dataDir,{recursive:true,force:true}));
  mkdirSync(join(dataDir,"ai"));writeFileSync(join(dataDir,"ai/agent.js"),"");
  const file=join(dataDir,"service.json");
  const client={store:{dataDir,requireKeyPair:()=>({keyFingerprint:"fixture"}),
    requireConfig:()=>({address:"bot@bob.aimp.space",deviceId:"dev-one",relayUrl:"https://relay.example.test"})}} as unknown as AimpBridgeClient;
  const flags={from:"desk@alice.aimp.space","xiaok-dist":dataDir,until:"revoked"};
  const schedule=vi.fn<NonNullable<Parameters<typeof service>[3]>>((_job,action)=>action==="status"?"Absent":undefined);
  return {file,schedule,invoke:(action:string)=>service(client,action,flags,schedule)};
}

it("disables a running policy even when scheduler removal fails and supports a retry",async({onTestFinished})=>{
  const {invoke,file,schedule}=installation(onTestFinished);
  await invoke("install");
  const revision=readFileSync(file,"utf8");
  expect(policyStillActive(file,revision)).toBe(true);
  schedule.mockImplementationOnce(()=>{
    expect(policyStillActive(file,revision)).toBe(false);
    throw Error("access denied");
  });
  await expect(invoke("remove")).rejects.toThrow("access denied");
  expect(JSON.parse(readFileSync(file,"utf8")).disabled).toBe(true);
  await invoke("run"); // disabled, no access to an actual scheduler or network
  await invoke("remove");
  expect(existsSync(file)).toBe(false);
  expect(policyStillActive(file,revision)).toBe(false);
});
it("restores the previous policy and OS definition after an interrupted upgrade",async({onTestFinished})=>{
  const {invoke,file,schedule}=installation(onTestFinished);
  await invoke("install");
  const previous=readFileSync(file,"utf8");
  schedule.mockImplementation((_job,action,definition)=>{
    if(action==="snapshot")return "old deployment";
    if(action==="install"){
      expect(policyStillActive(file,previous)).toBe(false);
      throw Error("could not start");
    }
    expect(action).toBe("restore");
    expect(definition).toBe("old deployment");
    expect(policyStillActive(file,previous)).toBe(true);
  });
  await expect(invoke("install")).rejects.toThrow("could not start");
  expect(schedule.mock.calls.at(-1)?.[1]).toBe("restore");
  expect(readFileSync(file,"utf8")).toBe(previous);
});
it("cleans up after a first install failure and can remove an orphan without a policy",async({onTestFinished})=>{
  const {invoke,file,schedule}=installation(onTestFinished);
  schedule.mockImplementation((_job,action)=>{
    if(action==="status")return "Absent";
    if(action==="install")throw Error("start failed");
    if(existsSync(file))expect(JSON.parse(readFileSync(file,"utf8")).disabled).toBe(true);
  });
  await expect(invoke("install")).rejects.toThrow("start failed");
  expect(schedule.mock.calls.map(call=>call[1])).toEqual(["status","install","remove"]);
  expect(existsSync(file)).toBe(false);
  await invoke("remove");
  expect(schedule.mock.calls.map(call=>call[1])).toEqual(["status","install","remove","remove"]);
});
it("requires a scoped sender and explicit lifetime, with no proxy credentials",({onTestFinished})=>{
  const dist=mkdtempSync(join(tmpdir(),"aimp-boot-"));
  onTestFinished(()=>rmSync(dist,{recursive:true,force:true}));
  mkdirSync(join(dist,"ai"));writeFileSync(join(dist,"ai/agent.js"),"");
  const self="bot@bob.aimp.space",now=Date.now();
  const flags={from:"desk@alice.aimp.space","xiaok-dist":dist,until:"revoked"};
  expect(policyFor(self,flags,now)).toMatchObject({since:new Date(now).toISOString(),startup:"login",until:"9999-12-31T23:59:59.000Z"});
  for(const extra of [{until:""},{since:"2099-01-01"},{until:"2001-01-01"},{from:self},{from:"*"},{startup:"root"},{"https-proxy":"http://user:secret@host"}]){
    expect(()=>policyFor(self,Object.assign({},flags,extra) as Record<string,string>,now)).toThrow();
  }
});

import { verifyCurrentEmail } from "../src/verify-email.ts";
import { vi } from "vitest";
it("binds a fresh email proof to the original owner and address",async({onTestFinished})=>{
  const creds={handle:"alice",relayUrl:"https://relay.example",ownerToken:"fixture",domain:"example",savedAt:""};
  const me={handle:"alice",email:"alice@example.org"};
  const send=vi.fn().mockResolvedValueOnce(Response.json(me))
    .mockResolvedValueOnce(Response.json({challenge_id:"challenge"}))
    .mockResolvedValueOnce(Response.json({...me,email_verified:true}));
  vi.stubGlobal("fetch",send);
  onTestFinished(()=>{vi.unstubAllGlobals();});
  await expect(verifyCurrentEmail(creds,async()=>"01234567")).resolves.toEqual({handle:"alice",email_verified:true});
  expect(send.mock.calls[2]?.[1]).toMatchObject({method:"PATCH",redirect:"error",body:JSON.stringify({email:me.email,challenge_id:"challenge",email_code:"01234567"})});
  send.mockResolvedValueOnce(Response.json({...me,handle:"bob"}));
  await expect(verifyCurrentEmail(creds,async()=>"01234567")).rejects.toThrow("unavailable");
  expect(send).toHaveBeenCalledTimes(4);
});

import {rules} from "../src/rules.ts";

function installationIdentity(clean:(fn:()=>void)=>void) {
  const dataDir=mkdtempSync(join(tmpdir(),"aimp-bound-receiver-"));
  clean(()=>rmSync(dataDir,{recursive:true,force:true}));
  const cfg={address:"bot@bob.aimp.space",relayUrl:"https://relay.example.test",deviceId:"device-1"};
  const keys={keyFingerprint:"fixture-fp"};
  const client={store:{dataDir,requireConfig:()=>({...cfg}),requireKeyPair:()=>({...keys})}} as unknown as AimpBridgeClient;
  const flags={startup:"external","rules-only":"true",until:"revoked"};
  const file=join(dataDir,"service.json");
  const log=vi.spyOn(console,"log").mockImplementation(()=>{});
  clean(()=>log.mockRestore());
  return {client,flags,cfg,keys,file};
}

for(const fault of ["key","device","endpoint","binding"])it("rejects inherited automation for a replaced "+fault,async({onTestFinished})=>{
  const {client,cfg,keys,file,flags}=installationIdentity(onTestFinished);
  await service(client,"install",flags);
  const original=readFileSync(file,"utf8");
  expect(original).not.toMatch(/fixture-fp|device-1|relay.example.test/);
  if(fault==="key")keys.keyFingerprint="rotated";
  if(fault==="device")cfg.deviceId="other";
  if(fault==="endpoint")cfg.relayUrl="https://elsewhere.example.test";
  if(fault==="binding"){
    const data=JSON.parse(original);
    delete data.receiver;
    writeFileSync(file,JSON.stringify(data));
  }
  await expect(rules(client,["list"],{})).rejects.toThrow("收件服务未授权");
  await expect(service(client,"run",{})).rejects.toThrow("service enrollment changed");
  await service(client,"remove",{});
  expect(existsSync(file)).toBe(false);
});

it("does not overwrite a different service revision during failed installation rollback",async({onTestFinished})=>{
  const {client,file,flags}=installationIdentity(onTestFinished);
  const external=JSON.stringify({disabled:true,revision:"revoked-by-another-writer"});
  const scheduler=vi.fn<NonNullable<Parameters<typeof service>[3]>>((_job,action)=>{
    if(action==="install"){
      writeFileSync(file,external);
      throw Error("could not install");
    }
    return "Absent";
  });
  await expect(service(client,"install",flags,scheduler)).rejects.toThrow(/service policy changed/);
  expect(readFileSync(file,"utf8")).toBe(external);
  expect(scheduler.mock.calls.map(call=>call[1])).toEqual(["install"]);
});

it("serializes scheduler changes separately from inbox access",async({onTestFinished})=>{
  const {client,flags,file}=installationIdentity(onTestFinished);
  const schedule=vi.fn(()=>undefined);
  const changes=await Promise.allSettled([
    service(client,"install",flags,schedule),
    service(client,"install",flags,schedule),
  ]);
  expect(changes[0]?.status).toBe("fulfilled");
  expect(changes[1]).toMatchObject({status:"rejected",reason:expect.objectContaining({message:"service policy busy"})});
  expect(schedule).toHaveBeenCalledTimes(1);
  expect(JSON.parse(readFileSync(file,"utf8")).receiver).toMatch(/^[a-f0-9]{64}$/);
  await service(client,"remove",{},schedule);
});

it("preserves a newer revision while the old scheduler is being removed",async({onTestFinished})=>{
  const {client,flags,file}=installationIdentity(onTestFinished);
  await service(client,"install",flags);
  const replacement=JSON.stringify({disabled:true,revision:"new"});
  await expect(service(client,"remove",{},()=>{
    expect(JSON.parse(readFileSync(file,"utf8")).disabled).toBe(true);
    writeFileSync(file,replacement);
    return "removed";
  })).rejects.toThrow("service policy changed");
  expect(readFileSync(file,"utf8")).toBe(replacement);
});
