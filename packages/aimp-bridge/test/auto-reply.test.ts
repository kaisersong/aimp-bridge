import { expect, it, vi } from "vitest";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { RelayEnvelope } from "@aimp-relay/protocol";
import { AimpBridgeClient, MessageSubmissionError } from "../src/client.ts";
import { BridgeStore } from "../src/store.ts";
import { AutoReply, autoReply } from "../src/auto-reply.ts";

const from="desk@alice.aimp.space", to="bot@bob.aimp.space";
function setup(cleanup:(fn:()=>void)=>void) {
  const dataDir=mkdtempSync(join(tmpdir(),"aimp-turn-"));
  cleanup(()=>rmSync(dataDir,{recursive:true,force:true}));
  const now=Date.now();
  const policy={from,since:now-1000,until:now+60000};
  const e={from,to,sender_key_id:"device-key",sig:"signed",payload_hash:"hash",sent_at:new Date(now).toISOString(),
    expires_at:new Date(now+60000).toISOString(),payload:{act:"propose",id:"evt",thread_id:"thr",aimp:"1.0",source_level:"peer",ts:new Date(now).toISOString(),
      from:"agent://alice.aimp.space/desk",to:["agent://bob.aimp.space/bot"],body:"sum"}} as RelayEnvelope;
  const friend={status:"active",handle:"alice",my_exposed_agents:[{address:to,tier:"L2"}],
    peer_exposed_agents:[{address:from,tier:"L2"}]};
  const cfg={address:to, deviceId:"device",relayUrl:"https://relay.invalid"};
  const inbox:{outer:RelayEnvelope}[]=[];
  const mock={store:{dataDir,requireConfig:()=>cfg,loadInbox:()=>inbox,
      loadPins:()=>({[from]:{keyFingerprint:"device-key",publicKeyB64:"pinned"}})},
    resolveAddress:vi.fn(async()=>({address:from,devices:[{key_fingerprint:"device-key",public_key_b64:"pinned"}]})),
    processInboundEnvelope:vi.fn(),listFriends:vi.fn(async()=>({friends:[friend]})),
    sendMessage:vi.fn(async()=>({id:"reply",status:"waiting"})),
    getPendingMessages:vi.fn(async()=>({messages:[{id:"1",envelope:e,status:"waiting"}]})),
    ackPendingMessages:vi.fn()};
  const turn=vi.fn(async()=>"result");
  const service=(enabled?:()=>boolean)=>new AutoReply(mock as unknown as AimpBridgeClient,policy,turn,enabled);
  const dir=join(dataDir,"auto-reply");
  const file=()=>join(dir,readdirSync(dir).find(n=>n.endsWith(".json"))!);
  const claim=()=>JSON.parse(readFileSync(file(),"utf8"));
  return {service,turn,mock,e,friend,inbox,cfg,file,claim,policy};
}

function clock(cleanup:(fn:()=>void)=>void) {
  vi.useFakeTimers({toFake:["Date"]});
  const logger = vi.spyOn(console,"log").mockImplementation(()=>{});
  cleanup(()=>{vi.useRealTimers();logger.mockRestore();});
  return {
    advance:(ms:number)=>vi.setSystemTime(Date.now()+ms),
    events:()=>logger.mock.calls.map(([s])=>JSON.parse(s)),
  };
}

it("only delivers once across polling, parallel claims and restart; preserves thread",async({onTestFinished})=>{
  const {service,turn,mock}=setup(onTestFinished);
  await Promise.all([service().scan(),service().scan()]);
  await service().scan();
  expect(turn).toHaveBeenCalledTimes(1);
  expect(mock.sendMessage).toHaveBeenCalledTimes(1);
  expect(mock.sendMessage).toHaveBeenCalledWith(from,"result",expect.objectContaining({threadId:"thr",act:"deliver"}));
  expect(mock.ackPendingMessages).toHaveBeenCalledWith(["1"]);
});
it("never wakes on history, other senders, chats, execution requests, unsigned or L1 proposals",async({onTestFinished})=>{
  const {service,e,mock,turn,friend}=setup(onTestFinished);
  for(const act of ["chat","deliver","request"] as const) await service().process({...e,payload:{...e.payload,act}});
  await service().process({...e,sent_at:new Date(0).toISOString()});
  await service().process({...e,from:"other@alice.aimp.space"});
  expect(mock.processInboundEnvelope).not.toHaveBeenCalled();
  mock.processInboundEnvelope.mockRejectedValueOnce(new Error("bad signature"));
  await service().scan();
  friend.my_exposed_agents[0]!.tier="L1";
  await service().scan();
  expect(turn).not.toHaveBeenCalled();
});
it("checks for revocation after generation",async({onTestFinished})=>{
  const {service,turn,friend,mock}=setup(onTestFinished);
  turn.mockImplementation(async()=>{friend.peer_exposed_agents[0]!.tier="L1";return "answer";});
  await service().scan();
  expect(mock.sendMessage).not.toHaveBeenCalled();
});
it("stops polling, model work and delivery as soon as the service policy changes",async({onTestFinished})=>{
  const {service,mock,turn}=setup(onTestFinished);
  let enabled=false;
  const worker=service(()=>enabled);
  await worker.scan();
  expect(mock.getPendingMessages).not.toHaveBeenCalled();
  enabled=true;
  turn.mockImplementation(async()=>{enabled=false;return "completed after stop";});
  await worker.scan();
  await worker.scan();
  expect(mock.getPendingMessages).toHaveBeenCalledTimes(1);
  expect(turn).toHaveBeenCalledTimes(1);
  expect(mock.sendMessage).not.toHaveBeenCalled();
});
it("resumes a lost receipt from the signed local inbox after restart without rerunning the model",async({onTestFinished})=>{
  const {advance,events}=clock(onTestFinished);
  const {service,mock,e,inbox,turn,claim,file}=setup(onTestFinished);
  const privateInput="ghp_"+"x".repeat(30);
  turn.mockResolvedValueOnce("calculated value "+privateInput);
  mock.sendMessage.mockRejectedValueOnce(new Error("timeout"));
  await service().scan();
  await service().scan();
  expect(mock.sendMessage).toHaveBeenCalledTimes(1);
  expect(mock.ackPendingMessages).not.toHaveBeenCalled();
  expect(claim().state).toBe("pending");
  expect(claim().delivery.answer).toContain("calculated value");
  expect(readFileSync(file(),"utf8")).not.toContain(privateInput);
  if (process.platform !== "win32") expect(statSync(file()).mode & 0o777).toBe(0o600);
  inbox.push({outer:e});
  mock.getPendingMessages.mockResolvedValue({messages:[]});
  advance(10_000);
  await Promise.all([service().scan(),service().scan()]);
  expect(turn).toHaveBeenCalledTimes(1);
  expect(mock.sendMessage).toHaveBeenCalledTimes(2);
  expect(mock.sendMessage.mock.calls[1]).toEqual(mock.sendMessage.mock.calls[0]);
  expect(mock.processInboundEnvelope).toHaveBeenCalledTimes(2);
  expect(claim()).toMatchObject({state:"sent",attempt:2,reply:"reply"});
  expect(claim().delivery).toBeUndefined();
  expect(events()).toContainEqual(expect.objectContaining({event:"retry_scheduled",retryInMs:10_000}));
  expect(JSON.stringify(events())).not.toContain("calculated value");
});

it("keeps a finished result if connectivity drops before the second permission check",async({onTestFinished})=>{
  const {advance}=clock(onTestFinished);
  const {service,mock,turn,friend,claim}=setup(onTestFinished);
  mock.listFriends.mockResolvedValueOnce({friends:[friend]}).mockRejectedValueOnce(new Error("offline"));
  await service().scan();
  expect(claim().state).toBe("pending");
  expect(mock.sendMessage).not.toHaveBeenCalled();
  advance(10_000);
  await service().scan();
  expect(mock.sendMessage).toHaveBeenCalledTimes(1);
  expect(turn).toHaveBeenCalledTimes(1);
  expect(mock.ackPendingMessages).toHaveBeenCalledWith(["1"]);
});

it.for(["L1","device","signature","expired","pin"])("rejects an unsafe delivery retry (%s)",async(reason,{onTestFinished})=>{
  const {advance}=clock(onTestFinished);
  const {service,mock,e,turn,friend,cfg,claim}=setup(onTestFinished);
  mock.sendMessage.mockRejectedValueOnce(new Error("offline"));
  await service().scan();
  advance(10_000);
  if(reason==="L1") friend.peer_exposed_agents[0]!.tier="L1";
  if(reason==="device") cfg.deviceId="other";
  if(reason==="signature") e.sig="other";
  if(reason==="expired") e.expires_at=new Date(Date.now()-1).toISOString();
  if(reason==="pin") mock.processInboundEnvelope.mockRejectedValueOnce(new Error("key changed"));
  await service().scan();
  expect(mock.sendMessage).toHaveBeenCalledTimes(1);
  expect(turn).toHaveBeenCalledTimes(1);
  expect(mock.ackPendingMessages).not.toHaveBeenCalled();
  if (["L1","device","expired"].includes(reason)) {
    expect(claim().state).toBe("blocked");
    expect(claim().delivery).toBeUndefined();
  }
});

it.for([403,409,429,503])("only retries transient delivery failures (%s)",async(status,{onTestFinished})=>{
  const {advance}=clock(onTestFinished);
  const {service,mock,turn,claim}=setup(onTestFinished);
  mock.sendMessage.mockRejectedValueOnce(new MessageSubmissionError(status,"failure"));
  await service().scan();
  advance(10_000);
  await service().scan();
  const transient=status===429||status===503;
  expect(mock.sendMessage).toHaveBeenCalledTimes(transient?2:1);
  expect(turn).toHaveBeenCalledTimes(1);
  expect(claim().state).toBe(transient?"sent":status===409?"unconfirmed":"blocked");
  expect(claim().delivery).toBeUndefined();
});

it("recovers an interrupted send only when it has a stable delivery identity",async({onTestFinished})=>{
  const {advance}=clock(onTestFinished);
  const {service,mock,file,claim,turn}=setup(onTestFinished);
  let sending="";
  mock.sendMessage.mockImplementationOnce(async()=>{
    sending=readFileSync(file(),"utf8");
    throw new Error("connection lost");
  });
  await service().scan();
  advance(10_000);
  const old={...claim(),state:"sending",delivery:undefined};
  for(const state of ["running","sending"]){
    writeFileSync(file(),JSON.stringify({...old,state}));
    await service().scan();
  }
  expect(mock.sendMessage).toHaveBeenCalledTimes(1);
  writeFileSync(file(),sending);
  await service().scan();
  expect(mock.sendMessage).toHaveBeenCalledTimes(2);
  expect(mock.sendMessage.mock.calls[1]).toEqual(mock.sendMessage.mock.calls[0]);
  expect(turn).toHaveBeenCalledTimes(1);
});

it("backs off while offline, logs recovery, and retries a lost ACK without a second delivery",async({onTestFinished})=>{
  const {events}=clock(onTestFinished);
  const {service,mock,turn,policy}=setup(onTestFinished);
  policy.until=Date.parse("9999-12-31T23:59:59Z");
  const worker=service();
  for(const delay of [10_000,20_000,40_000,60_000,60_000]){
    mock.getPendingMessages.mockRejectedValueOnce(new Error("offline"));
    expect(await worker.poll()).toBe(delay);
  }
  mock.ackPendingMessages.mockRejectedValueOnce(new Error("lost acknowledgement"));
  expect(await worker.poll()).toBe(10_000);
  await worker.poll();
  expect(events()).toContainEqual(expect.objectContaining({event:"sync_recovered",failures:5}));
  expect(mock.ackPendingMessages).toHaveBeenCalledTimes(2);
  expect(mock.sendMessage).toHaveBeenCalledTimes(1);
  expect(turn).toHaveBeenCalledTimes(1);
});

it("exits cleanly when an installed job restarts after its window",async({onTestFinished})=>{
  const {events}=clock(onTestFinished);
  const {mock}=setup(onTestFinished);
  await autoReply(mock as unknown as AimpBridgeClient,{from,until:new Date(Date.now()-1).toISOString()});
  expect(events()).toContainEqual(expect.objectContaining({event:"expired"}));
  expect(mock.getPendingMessages).not.toHaveBeenCalled();
});

it("signs a fresh envelope with stable nonce, idempotency key and payload across retries",async({onTestFinished})=>{
  const {advance}=clock(onTestFinished);
  const {mock}=setup(onTestFinished);
  const store=new BridgeStore(mock.store.dataDir);
  store.saveConfig({...mock.store.requireConfig(),agentName:"bot",handle:"bob",runtime:"test"});
  const client=new AimpBridgeClient(store);
  await client.initKeyPair();
  const request=vi.spyOn(client,"signedFetch").mockImplementation(async()=>Response.json({id:"msg",status:"waiting"},{status:202}));
  const options={act:"deliver" as const,threadId:"thr",idempotencyKey:"auto_test",
    retryIdentity:{nonce:"a".repeat(32),timestamp:new Date().toISOString()}};
  const first=await client.sendMessage(from,"result",options);
  advance(6*60_000);
  const second=await client.sendMessage(from,"result",options);
  expect(request).toHaveBeenCalledTimes(2);
  expect(second.envelope.sent_at).not.toEqual(first.envelope.sent_at);
  expect(second.envelope.payload_hash).toEqual(first.envelope.payload_hash);
  expect(second.envelope.nonce).toEqual(first.envelope.nonce);
  expect(second.envelope.idempotency_key).toEqual(first.envelope.idempotency_key);
});

it("archives a full page of verified chat without waking or acknowledging held mail",async({onTestFinished})=>{
  const {service,mock,turn,e}=setup(onTestFinished);
  mock.getPendingMessages.mockResolvedValue({messages:Array.from({length:100},(_,i)=>({
    id:String(i),status:i===0?"held_for_review":"waiting",
    envelope:{...e,payload:{...e.payload,act:"chat" as const}},
  }))});
  await service().scan();
  expect(turn).not.toHaveBeenCalled();
  expect(mock.processInboundEnvelope).toHaveBeenCalledTimes(99);
  expect(mock.ackPendingMessages).toHaveBeenCalledWith(Array.from({length:99},(_,i)=>String(i+1)));
});

it("stores an authorized result before ACK without a model turn, including a lost ACK",async({onTestFinished})=>{
  const {service,mock,turn,e,inbox}=setup(onTestFinished);
  const result={...e,id:"1",payload:{...e.payload,act:"deliver" as const}};
  mock.getPendingMessages.mockResolvedValue({messages:[{id:"1",status:"waiting",envelope:result}]});
  mock.processInboundEnvelope.mockImplementation(async()=>{if(!inbox.length)inbox.push({outer:result});});
  mock.ackPendingMessages.mockImplementation(async()=>{expect(inbox).toEqual([{outer:result}]);})
    .mockRejectedValueOnce(new Error("lost ACK"));
  await expect(service().scan()).rejects.toThrow("lost ACK");
  await service().scan();
  expect(mock.ackPendingMessages).toHaveBeenCalledTimes(2);
  expect(mock.ackPendingMessages).toHaveBeenLastCalledWith(["1"]);
  expect(mock.sendMessage).not.toHaveBeenCalled();
  expect(turn).not.toHaveBeenCalled();
});

it("never acknowledges a mismatched, held, unverified, revoked or unstored result",async({onTestFinished})=>{
  const {service,mock,turn,e,inbox,friend}=setup(onTestFinished);
  const result={...e,id:"1",payload:{...e.payload,act:"deliver" as const}};
  mock.getPendingMessages.mockResolvedValue({messages:[
    {id:"other",status:"waiting",envelope:result},
    {id:"1",status:"waiting",envelope:{...result,from:"other@alice.aimp.space"}},
    {id:"1",status:"held_for_review",envelope:result},
  ]});
  await service().scan();
  expect(mock.processInboundEnvelope).not.toHaveBeenCalled();
  mock.getPendingMessages.mockResolvedValue({messages:[{id:"1",status:"waiting",envelope:result}]});
  mock.processInboundEnvelope.mockRejectedValueOnce(new Error("signature"));
  await service().scan();
  inbox.push({outer:{...result,sig:"another"}});
  await service().scan();
  friend.my_exposed_agents[0]!.tier="L1";
  await service().scan();
  expect(mock.processInboundEnvelope).toHaveBeenCalledTimes(2);
  expect(mock.ackPendingMessages).not.toHaveBeenCalled();
  expect(turn).not.toHaveBeenCalled();
});

it("isolates two tracked questions on one thread, but preserves the legacy delivery queue",async({onTestFinished})=>{
  const {service,e,turn,mock}=setup(onTestFinished);
  const make=(n:string)=>({...e,id:"msg_"+n,sig:"sig_"+n,payload_hash:"hash_"+n,
    payload:{...e.payload,id:"evt_r1_"+n.repeat(32),body:n}});
  const first=make("a"),second=make("b");
  mock.getPendingMessages.mockResolvedValue({messages:[first,second].map(envelope=>({id:envelope.id,status:"waiting",envelope}))});
  let finish!:()=>void;
  const gate=new Promise<void>(resolve=>{finish=resolve;});
  turn.mockImplementation(async(...args:unknown[])=>{
    if(args[0]==="a")await gate;
    return "answer "+String(args[0]);
  });
  const worker=service();
  const scan=worker.scan();
  try {
    await vi.waitFor(()=>expect(mock.sendMessage).toHaveBeenCalledTimes(1));
    expect(mock.sendMessage).toHaveBeenCalledWith(from,"answer b",expect.objectContaining({replyTo:second.payload.id,threadId:"thr"}));
  } finally {
    finish();
    await scan;
  }
  await worker.scan();
  expect(mock.sendMessage).toHaveBeenLastCalledWith(from,"answer a",expect.objectContaining({replyTo:first.payload.id,threadId:"thr"}));
  expect(mock.sendMessage).toHaveBeenCalledTimes(2);
  expect(turn).toHaveBeenCalledTimes(2);
});
