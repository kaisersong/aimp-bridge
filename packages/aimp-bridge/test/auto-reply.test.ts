import { createHash } from "node:crypto";
import { expect, it, vi, onTestFinished } from "vitest";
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
  const key=Buffer.alloc(32,7);
  const fingerprint="SHA256:"+createHash("sha256").update(key).digest("base64");
  const e={from,to,sender_key_id:fingerprint,sig:"signed",payload_hash:"hash",sent_at:new Date(now).toISOString(),
    expires_at:new Date(now+60000).toISOString(),payload:{act:"propose",id:"evt",thread_id:"thr",aimp:"1.0",source_level:"peer",ts:new Date(now).toISOString(),
      from:"agent://alice.aimp.space/desk",to:["agent://bob.aimp.space/bot"],body:"sum"}} as RelayEnvelope;
  const friend={status:"active",handle:"alice",my_exposed_agents:[{address:to,tier:"L2"}],
    peer_exposed_agents:[{address:from,tier:"L2"}]};
  const cfg={address:to, deviceId:"device",relayUrl:"https://relay.invalid"};
  const inbox:{outer:RelayEnvelope}[]=[];
  const keyPair={keyFingerprint:"local-key"};
  const mock={pinEnrollment:AimpBridgeClient.prototype.pinEnrollment,
    store:{dataDir,loadKeyPair:()=>keyPair,requireConfig:()=>cfg,loadInbox:()=>inbox,
      loadPins:()=>({[from]:{address:from,keyFingerprint:fingerprint,publicKeyB64:key.toString("base64")}})},
    resolveAddress:vi.fn(async()=>({address:from,devices:[{device_id:"device",key_fingerprint:fingerprint,public_key_b64:key.toString("base64")}]})),
    processInboundEnvelope:vi.fn(),listFriends:vi.fn(async()=>({friends:[friend]})),
    sendMessage:vi.fn(async()=>({id:"reply",status:"waiting"})),
    getPendingMessages:vi.fn(async()=>({messages:[{id:"1",envelope:e,status:"waiting"}]})),
    ackPendingMessages:vi.fn()};
  const turn=vi.fn(async()=>"result");
  const service=(enabled?:()=>boolean)=>new AutoReply(mock as unknown as AimpBridgeClient,policy,turn,enabled);
  const dir=join(dataDir,"auto-reply");
  const file=()=>join(dir,readdirSync(dir).find(n=>n.endsWith(".json"))!);
  const claim=()=>JSON.parse(readFileSync(file(),"utf8"));
  return {service,turn,mock,e,friend,inbox,cfg,file,claim,policy,keyPair};
}

function wireAttempt(call:unknown){
  // The signed inputs survive restart. Each process must supply its own
  // live authority callback, which is deliberately not serialized.
  const [to,text,{checkEnrollment,...wire}]=call as [string,string,{checkEnrollment:()=>boolean}];
  expect(checkEnrollment()).toBe(true);
  return [to,text,wire];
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
  expect(mock.ackPendingMessages).toHaveBeenCalledWith(["1"],undefined,undefined,expect.any(Function));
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
  expect(wireAttempt(mock.sendMessage.mock.calls[1])).toEqual(wireAttempt(mock.sendMessage.mock.calls[0]));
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
  expect(mock.ackPendingMessages).toHaveBeenCalledWith(["1"],undefined,undefined,expect.any(Function));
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
  expect(wireAttempt(mock.sendMessage.mock.calls[1])).toEqual(wireAttempt(mock.sendMessage.mock.calls[0]));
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
  expect(mock.ackPendingMessages).toHaveBeenCalledWith(Array.from({length:99},(_,i)=>String(i+1)),undefined,undefined,expect.any(Function));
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
  expect(mock.ackPendingMessages).toHaveBeenLastCalledWith(["1"],undefined,undefined,expect.any(Function));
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

it.each(["answer","nonce","legacy"])("checks stable retry data after restart (%s)",async(change)=>{
  const {advance}=clock(onTestFinished);
  const {service,mock,turn,file,claim}=setup(onTestFinished);
  mock.sendMessage.mockRejectedValueOnce(new Error("timeout"));
  await service().scan();
  const retry=claim();
  expect(retry.deliveryCheck).toMatch(/^[a-f0-9]{64}$/);
  if(change==="answer")retry.delivery.answer="changed on disk";
  if(change==="nonce")retry.delivery.identity.nonce="f".repeat(32);
  if(change==="legacy")delete retry.deliveryCheck;
  writeFileSync(file(),JSON.stringify(retry));
  advance(10000);
  await service().scan();
  expect(turn).toHaveBeenCalledTimes(1);
  expect(mock.sendMessage).toHaveBeenCalledTimes(change==="legacy"?2:1);
  expect(claim().state).toBe(change==="legacy"?"sent":"blocked");
});

it.each(["duplicate","wrong reference","future identity","unrecognized failure"])(
  "does not resubmit an ambiguous or unrelated legacy claim (%s)",async(change)=>{
    const {advance}=clock(onTestFinished);
    const {service,mock,turn,file,claim,e}=setup(onTestFinished);
    e.payload.id="evt_r1_"+"1".repeat(32);
    mock.sendMessage.mockRejectedValueOnce(new Error("timeout"));
    await service().scan();
    const retry=claim();
    expect(retry.delivery.replyTo).toBe(e.payload.id);
    delete retry.deliveryCheck;
    if(change==="wrong reference")retry.delivery.replyTo="evt_r1_"+"2".repeat(32);
    if(change==="future identity")retry.delivery.identity.timestamp=new Date(Date.now()+30000).toISOString();
    if(change==="unrecognized failure")retry.delivery.failure="success";
    const raw=JSON.stringify(retry);
    writeFileSync(file(),change==="duplicate"?raw.replace("{",'{"st\\u0061te":"blocked",'):raw);
    advance(10000);
    await service().scan();
    expect(turn).toHaveBeenCalledTimes(1);
    expect(mock.sendMessage).toHaveBeenCalledTimes(1);
    expect(mock.ackPendingMessages).not.toHaveBeenCalled();
  });

it.for(["disabled","device","key","expiry"])("does not ACK a batch after losing its receiver (%s)",async(change,{onTestFinished})=>{
  const {advance}=clock(onTestFinished);
  const {service,mock,e,cfg,keyPair,inbox,turn}=setup(onTestFinished);
  let active=true;
  const worker=service(()=>active);
  const reply={...e,id:"1",payload:{...e.payload,act:"deliver" as const,reply_to:"evt_r1_"+"c".repeat(32)}};
  mock.getPendingMessages.mockResolvedValueOnce({messages:[{id:"1",status:"waiting",envelope:reply}]});
  mock.processInboundEnvelope.mockImplementationOnce(async()=>{
    inbox.push({outer:reply});
    if(change==="disabled")active=false;
    if(change==="device")cfg.deviceId="other";
    if(change==="key")keyPair.keyFingerprint="other";
    if(change==="expiry")advance(60000);
  });
  await worker.scan();
  expect(mock.processInboundEnvelope).toHaveBeenCalledTimes(1);
  expect(mock.ackPendingMessages).not.toHaveBeenCalled();
  expect(turn).not.toHaveBeenCalled();
});

it.for(["timeout","unavailable","invalid_result"])("classifies signed task failures before sending (%s)",async(code,{onTestFinished})=>{
  const {service,mock,e,turn}=setup(onTestFinished);
  e.payload.id="evt_r1_"+"d".repeat(32);
  if(code==="invalid_result")turn.mockResolvedValueOnce("bad\u0000result");
  else turn.mockRejectedValueOnce(new Error(code==="timeout"?"xiaok_turn_timeout":"provider"));
  await service().scan();
  expect(mock.sendMessage).toHaveBeenCalledTimes(1);
  expect(mock.sendMessage).toHaveBeenCalledWith(from,expect.any(String),expect.objectContaining({
    replyTo:e.payload.id,failure:code,checkEnrollment:expect.any(Function),
  }));
});

it("carries the service grant up to both signed POST boundaries",async({onTestFinished})=>{
  const {service,mock,cfg}=setup(onTestFinished);
  let running=true;
  await service(()=>running).scan();
  const delivery=vi.mocked(mock.sendMessage).mock.calls[0] as unknown as [string,string,{checkEnrollment:()=>boolean}];
  const ack=vi.mocked(mock.ackPendingMessages).mock.calls[0] as unknown as [string[],unknown,unknown,()=>boolean];
  expect(delivery[2].checkEnrollment()).toBe(true);
  expect(ack[3]()).toBe(true);
  running=false;
  expect(delivery[2].checkEnrollment()).toBe(false);
  expect(ack[3]()).toBe(false);
  running=true;cfg.deviceId="replaced";
  expect(delivery[2].checkEnrollment()).toBe(false);
  expect(ack[3]()).toBe(false);
});
