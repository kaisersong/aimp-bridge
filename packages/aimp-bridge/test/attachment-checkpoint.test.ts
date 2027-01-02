import {it,expect,onTestFinished,vi} from "vitest";
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {Exchange,newGrid,readView,type Host} from "../src/attachments/session.ts";
import type {Peers} from "../src/attachments/contract.ts";

const peers=Object.fromEntries(["k","a","b"].map((s,i)=>[s,{address:"assistant@"+s+".example.com",
  deviceId:"guest-"+i,publicKeyB64:Buffer.alloc(32,i+1).toString("base64")}])) as Peers;

function prepared(cleanup:(callback:()=>void)=>void){
  const root=mkdtempSync(join(tmpdir(),"aimp-resume-"));
  cleanup(()=>rmSync(root,{recursive:true,force:true}));
  const host={root,changed:vi.fn(),post:vi.fn(),authorize:vi.fn(),live:vi.fn()} as unknown as Host;
  const g=newGrid(peers,["lan","tailscale","r2"],"all",[],"auto");
  const run=Exchange.create(host,g,"k","local",{goal:"verify"});
  const file=join(run.dir,"exchange.json"),raw=readFileSync(file,"utf8");
  run.close();
  return {host,file,raw,g,read:()=>readView(root,g.id),resume:()=>Exchange.resume(host,g.id)};
}

it("resumes a clean journal and keeps a cancelled one terminal without a new submission",async({onTestFinished})=>{
  const {host,read,resume}=prepared(onTestFinished);
  const current=resume();
  expect(current.snapshot()).toEqual(read());
  await current.cancel();
  expect(read().phase).toBe("cancelled");
  const cancelled=resume();
  expect(cancelled.finished).toBe(true);
  await cancelled.advance();
  expect(host.post).not.toHaveBeenCalled();
  expect(host.authorize).not.toHaveBeenCalled();
});

it.each(["unknown","ambiguous","goal","forged","grant","paths","delivery","role"])(
  "refuses a corrupted %s checkpoint before effects or a status projection",(change)=>{
    const {host,read,resume,file,raw,g}=prepared(onTestFinished);
    const job=JSON.parse(raw);
    if(change==="unknown")job.phase="complete";
    if(change==="goal")job.goal="different";
    if(change==="forged")Object.assign(job,{phase:"completed",verified:"b".repeat(64),summary:"unverified"});
    if(change==="grant")job.files.leases={"k-a-r2-csv":{put:"unexpected"}};
    if(change==="paths")job.paths=[{from:"k",to:"a",route:"r2"}];
    if(change==="delivery")job.dispatched["attach_"+g.id+"_k_b_open"]={id:"",nonce:"bad"};
    if(change==="role")job.me="a";
    writeFileSync(file,change==="ambiguous"?raw.replace('"phase":','"ph\\u0061se":"completed","phase":'):JSON.stringify(job));
    expect(read).toThrow();
    expect(resume).toThrow();
    expect(host.post).not.toHaveBeenCalled();
    expect(host.authorize).not.toHaveBeenCalled();
    expect(host.live).not.toHaveBeenCalled();
});

it("passes a damaged journal without replaying it or starving another task",({onTestFinished})=>{
  const {host,file,g}=prepared(onTestFinished);
  const other=newGrid(peers,["r2"],"all");
  Exchange.create(host,other,"k","local",{goal:"unrelated"}).close();
  writeFileSync(file,"{}");
  const result=Exchange.next(host,[g.id,other.id]);
  expect(result.invalid).toBe(1);
  expect(result.current?.id).toBe(other.id);
  expect(readFileSync(file,"utf8")).toBe("{}");
  expect(host.post).not.toHaveBeenCalled();
  expect(host.live).not.toHaveBeenCalled();
  result.current?.close();
});
