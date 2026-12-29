import {it,expect} from "vitest";
import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {hostChallenge,validHostEvent, type HostWakeEvent} from "@aimp-relay/protocol";
import {hostEndpoint,reserveNotification} from "../src/host-wake.ts";
import {checkComposer,probeNodes,notifyMuse,notice,type MuseBinding} from "../src/muse-host.ts";
import {digest} from "../src/reply-store.ts";

const sender="origin@one.aimp.space",recipient="receiver@two.aimp.space";
const event=():HostWakeEvent=>{
  const queued=Date.now()-100;
  return {type:"host.wake",message:"msg_"+queued+"_"+"a".repeat(12),event:"wake_"+"b".repeat(32),sender,recipient,
    queued,issued:queued+20,expires:queued+60_000};
};
const target={pid:400,window_id:500};
const names=["demo-cloud","demo-core"];
const peer=(name:string,id:string)=>({HostName:name,DNSName:name+".example.net",ID:id,UserID:1,
  Online:false,Active:false,LastSeen:new Date(Date.now()-60000).toISOString()});
const mesh={Self:{ID:"host",UserID:1,Online:true},BackendState:"Running",
  Peer:{a:peer(names[0]!,"a"),b:peer(names[1]!,"b")}};
const presence=probeNodes(mesh,names);
const anchors=[sender+" "+recipient,recipient+" "+sender];
const binding:MuseBinding={sender,recipient,nodes:presence.nodes,anchors:anchors.map(digest)};
function view(value=""){
  const elements=[{role:"AXButton",label:"主聊天"},
    ...anchors.map(value=>({role:"AXStaticText",value})),
    {role:"AXTextArea",label:"消息",value,element_token:"composer",enabled:true,element_index:3},
    ...(value?[{role:"AXButton",label:"发送消息",enabled:true,element_token:"submit"}]:[])];
  return {...target,app_name:"Muse",window_title:"Muse",truncated:false,total_element_count:elements.length,
    returned_element_count:elements.length,elements};
}

it("pins an HTTPS origin, signs only the dedicated challenge domain and accepts no arbitrary event bytes",()=>{
  const cfg={sender,recipient,relay:"https://example.test"};
  expect(hostEndpoint(cfg)).toBe("wss://example.test/aimp/v1/host-wakes/"+encodeURIComponent(recipient));
  for(const relay of ["http://example.test","https://secret@example.test","https://example.test/?token","file:///tmp/x"])
    expect(()=>hostEndpoint({...cfg,relay})).toThrow();
  const c="d".repeat(64);
  expect(hostChallenge(recipient,sender,c)).not.toEqual(hostChallenge(sender,recipient,c));
  expect(()=>hostChallenge(recipient,sender,c+"?")).toThrow();
  const e=event();
  expect(validHostEvent(e,recipient,sender)).toBe(true);
  for(const change of [{body:"text"},{type:"message.new"},{message:"x"},{recipient:sender},{event:"wake_!"},
    {issued:e.queued-1},{expires:e.issued},{queued:e.queued-1},{expires:e.queued+121000}])
    expect(validHostEvent({...e,...change},recipient,sender)).toBe(false);
  expect(validHostEvent(e,recipient,sender,e.expires)).toBe(false);
});

it("consumes one event before the provider call, including lost outcomes and process restarts",()=>{
  const dir=mkdtempSync(join(tmpdir(),"aimp-host-"));
  try{
    const e=event();
    expect(reserveNotification(dir,e)).toBe(true);
    expect(reserveNotification(dir,e)).toBe(false);
    expect(reserveNotification(dir,{...e,event:"wake_"+"c".repeat(32)})).toBe(false);
  }finally{rmSync(dir,{recursive:true,force:true});}
});

it("requires both pinned peers offline and refuses ambiguous or stale local presence",()=>{
  expect(presence.offline).toBe(true);
  const replace=(part:object)=>probeNodes({...mesh,Peer:{...mesh.Peer,a:{...mesh.Peer.a,...part}}},names);
  for(const data of [{Online:true},{Active:true},{LastSeen:null},{LastSeen:new Date().toISOString()}])
    expect(replace(data).offline).toBe(false);
  expect(()=>replace({UserID:2})).toThrow();
  expect(()=>probeNodes({...mesh,Self:{...mesh.Self,Online:false}},names)).toThrow();
  expect(()=>probeNodes({...mesh,Peer:{...mesh.Peer,c:mesh.Peer.a}},names)).toThrow();
});

it("requires the bound conversation and an idle composer, never overwrites a draft or changes a window",()=>{
  expect(checkComposer(view(),target,binding)).toBe("composer");
  for(const v of [view("draft"),{...view(),pid:41},{...view(),truncated:true},{...view(),window_title:"Other"}])
    expect(()=>checkComposer(v,target,binding)).toThrow();
  expect(()=>checkComposer(view(),target,{...binding,anchors:["other"]})).toThrow();
  expect(()=>checkComposer(view("unrelated"),target,binding,"expected")).toThrow();
});

it("sends only the constant notice, without executing, fetching or replaying a task",async()=>{
  const e=event(),body=notice(e.event);
  const calls:object[][]=[],states:string[]=[];
  const host={verify:async()=>{},presence:async()=>presence,window:async()=>target,read:async()=>view(),
    steps:async(_t:typeof target,steps:object[])=>{
      calls.push(steps);
      if(calls.length===1)return view(body);
      const result=view();
      result.elements.push({role:"AXStaticText",value:body});
      result.total_element_count++;result.returned_element_count++;
      return result;
    }};
  await notifyMuse(binding,e,s=>states.push(s),host);
  expect(states).toEqual(["offline","committing","visible"]);
  expect(calls).toEqual([[{click:{element_token:"composer"}},{type_text:{text:body,element_token:"composer"}}],
    [{click:{element_token:"submit"}}]]);
  expect(body).not.toContain(sender);
  expect(body).not.toContain(e.message);
  calls.length=0;
  await notifyMuse(binding,e,()=>{},{...host,presence:async()=>({...presence,offline:false})});
  expect(calls).toEqual([]);
  await expect(notifyMuse(binding,e,()=>{},{...host,read:async()=>view("my draft")})).rejects.toThrow();
  expect(calls).toEqual([]);
  let sent=0;
  await expect(notifyMuse(binding,e,()=>{},{...host,steps:async()=>{
    if(++sent===1)return view(body);
    throw Error("timeout");
  }})).rejects.toThrow("timeout");
  expect(sent).toBe(2);
  let polls=0;
  await expect(notifyMuse(binding,e,()=>{},{...host,presence:async()=>({...presence,offline:++polls<3})})).rejects.toThrow("state_changed");
  expect(calls).toHaveLength(1);
});
