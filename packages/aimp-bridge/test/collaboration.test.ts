import { TextTurnTimeout, turnTimeoutMs } from "../src/xiaok-turn.ts";
import { expect, it, vi } from "vitest";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomUUID } from "node:crypto";
import { toAimpAgentUri, verifyRelayEnvelope, type RelayEnvelope } from "@aimp-relay/protocol";
import { BridgeStore } from "../src/store.ts";
import { AimpBridgeClient, type FriendDirectory } from "../src/client.ts";
import { AutoReply } from "../src/auto-reply.ts";
import { collab } from "../src/collab-policy.ts";
import { RuleBook } from "../src/rules.ts";
import type { CollaborationTurn } from "../src/collaboration.ts";

import { coordination, alice, bob, prefix, run, thread, body, id, setup } from "./collab-fixture.ts";

async function expectFailure(sent:RelayEnvelope[],client:AimpBridgeClient,slot:"a"|"b",step:string,code:string,attempt:number) {
  const me=client.store.requireConfig().address;
  const notices=sent.filter(m=>m.from===me && body(m).kind==="failure");
  expect(notices).toHaveLength(1);
  const [notice]=notices as [RelayEnvelope];
  expect(notice.to).toBe(coordination);
  expect(notice.payload.thread_id).toBe(thread+slot);
  expect(notice.payload.act).toBe("deliver");
  expect(body(notice)).toStrictEqual({id:run,kind:"failure",slot,step,code,attempt});
  expect((await verifyRelayEnvelope(notice,client.store.requireKeyPair().publicKeyB64)).ok).toBe(true);
}

it("exchanges both drafts and signed reviews, handles reordering and returns each revised result once",async({onTestFinished})=>{
  const {a,b,assign,sent,pending,events}=await setup(onTestFinished);
  await assign("a");
  await Promise.all([a.worker().scan(),a.worker().scan()]);
  expect(a.turn).toHaveBeenCalledTimes(1);
  await b.worker().scan(); // peer draft arrived before b's own assignment
  expect(b.turn).not.toHaveBeenCalled();
  expect(pending.get(bob)).toHaveLength(0);
  await assign("b");
  await b.worker().scan();
  expect(b.turn).toHaveBeenCalledTimes(2);
  const draft=pending.get(alice)!.shift()!;
  expect(body(draft).kind).toBe("draft");
  await a.worker().scan(); // peer review arrived before peer draft
  expect(a.turn).toHaveBeenCalledTimes(1);
  pending.get(alice)!.push(draft);
  await a.worker().scan();
  await b.worker().scan();
  const results=pending.get(coordination)!;
  expect(results).toHaveLength(2);
  for(const [slot,machine,name,other,otherName] of [
    ["a",a,"alice",b,"bob"],["b",b,"bob",a,"alice"],
  ] as const){
    const me=machine.client.store.requireConfig().address;
    const peer=other.client.store.requireConfig().address;
    const emitted=sent.filter(e=>e.from===me);
    expect(emitted.map(e=>body(e).kind)).toEqual(["draft","review","result"]);
    const [first,second,last]=emitted as [RelayEnvelope,RelayEnvelope,RelayEnvelope];
    expect(first.payload.thread_id).toBe(thread+(slot==="a"?"ab":"ba"));
    expect(second.payload.thread_id).toBe(thread+(slot==="a"?"ba":"ab"));
    expect([first.to,second.to,last.to]).toEqual([peer,peer,coordination]);
    expect([first.payload.act,second.payload.act,last.payload.act]).toEqual(["propose","deliver","deliver"]);
    expect(last.payload.thread_id).toBe(thread+slot);
    const peerDraft=sent.find(e=>e.from===peer && body(e).kind==="draft")!;
    const peerReview=sent.find(e=>e.from===peer && body(e).kind==="review")!;
    expect(body(second).ref).toBe(peerDraft.payload_hash);
    expect(body(last)).toEqual({id:run,kind:"result",slot,draft:name+" 的初稿",review:body(peerReview).review,
      revision:name+" 的修订稿，已补充数量。"});
    expect(body(last).review).toContain(otherName);
    expect(machine.turn.mock.calls[1]![0]).toContain(body(peerDraft).draft);
    expect(machine.turn.mock.calls[2]![0]).toContain(body(peerReview).review);
    for (const e of emitted) {
      expect((await verifyRelayEnvelope(e,machine.client.store.requireKeyPair().publicKeyB64)).ok).toBe(true);
      expect(e.payload.body.length).toBeLessThanOrEqual(3800);
    }
    const file=machine.path("result");
    if(process.platform!=="win32") expect(statSync(file).mode&0o777).toBe(0o600);
    expect(JSON.parse(readFileSync(file,"utf8"))).toMatchObject({state:"sent",reply:last.id});
    pending.get(me)!.push(...sent.filter(e=>e.to===me));
    await machine.worker().scan();
    expect(machine.turn).toHaveBeenCalledTimes(3);
  }
  expect(sent).toHaveLength(8);
  expect(events().filter(e=>e.event==="collab_sent")).toHaveLength(6);
  expect(events().filter(e=>e.event==="collab_running")).toHaveLength(6);
  expect(JSON.stringify(events())).not.toContain("累计需求");
});

it("does not cross contexts, threads, signers or payload classes, even via the normal worker",async({onTestFinished})=>{
  const {a,b,assign,pending,leader}=await setup(onTestFinished);
  await assign("a",{},"b");
  await assign("a",{peer:coordination});
  await assign("a",{until:Date.now()-1});
  await assign("a",{command:"extra"});
  await assign("a");
  pending.get(alice)!.at(-1)!.payload.body+=" ";
  await assign("a");
  pending.get(alice)!.at(-1)!.sig="invalid";
  await leader.sendMessage(alice,prefix+"{}",{act:"propose",threadId:"other"});
  await leader.sendMessage(alice,"plain text",{act:"propose",threadId:thread+"a"});
  await a.worker().scan();
  expect(a.turn).not.toHaveBeenCalled();
  await assign("a");
  await a.worker().scan();
  await assign("b",{goal:"different"});
  await b.worker().scan();
  await a.worker().scan();
  expect(a.turn).toHaveBeenCalledTimes(1);
  expect(b.turn).toHaveBeenCalledTimes(1);
  await leader.sendMessage(alice,"ordinary task",{act:"propose",threadId:"ordinary"});
  await a.worker().scan();
  expect(a.turn).toHaveBeenCalledTimes(2);
  expect(a.turn.mock.calls.at(-1)).toEqual(["ordinary task"]);
});

it.for(["revoke","throw","lost response","disabled","short review","mere acknowledgement"])("closes the stage after %s",async(reason,{onTestFinished})=>{
  const {a,b,assign,sent}=await setup(onTestFinished);
  await assign("a");
  const step=reason==="short review" || reason==="mere acknowledgement" ? "review":"draft";
  if(step==="review"){
    await assign("b");
    await b.worker().scan();
    a.turn.mockResolvedValueOnce("first draft").mockResolvedValueOnce(reason==="short review"?"收到":"已收到你的资料和反馈，我们稍后会进一步研究。");
  } else if(reason==="lost response"){
    vi.mocked(a.client.signedFetch).mockRejectedValueOnce(Error("network"));
  } else {
    a.turn.mockImplementationOnce(async()=>{
      if(reason==="throw") throw Error("disabled");
      if(reason==="revoke") a.dir.friends[0]!.owner_link=undefined;
      if(reason==="disabled") await collab(a.client,["disable"],{},async()=>"");
      return "private draft";
    });
  }
  await a.worker().scan();
  await a.worker().scan();
  expect(a.turn).toHaveBeenCalledTimes(step==="draft"?1:2);
  expect(JSON.parse(readFileSync(a.path(step),"utf8")).state).toBe("failed");
  const emitted=sent.filter(e=>e.from===alice);
  if(step==="review" || reason==="throw"){
    await expectFailure(sent,a.client,"a",step,step==="review"?"invalid_output":"model_error",1);
    expect(emitted.map(e=>body(e).kind)).toEqual(step==="review"?["draft","failure"]:["failure"]);
  } else expect(emitted).toHaveLength(0);
});

it.for(["success","timeout","revoked","lost response"])("reclaims only a definite model timeout once with fresh authorization: %s",async(mode,{onTestFinished})=>{
  const {a,assign,sent,events,until}=await setup(onTestFinished);
  await assign("a");
  a.turn.mockRejectedValueOnce(new TextTurnTimeout());
  await a.worker().scan();
  expect(JSON.parse(readFileSync(a.path("draft"),"utf8"))).toMatchObject({state:"failed",stage:"timeout",attempt:1});
  expect(sent.filter(m=>m.from===alice)).toHaveLength(0);
  expect(a.turn.mock.calls[0]![1]).toEqual({id:expect.stringMatching(/^[a-f0-9]{32}$/),step:"draft",attempt:1,until});
  if (mode==="timeout") a.turn.mockRejectedValueOnce(new TextTurnTimeout());
  if (mode==="revoked") a.dir.friends[0]!.owner_link=undefined;
  if (mode==="lost response") vi.mocked(a.client.signedFetch).mockRejectedValueOnce(new Error("network"));
  await Promise.all([a.worker().scan(),a.worker().scan()]);
  await a.worker().scan();
  expect(a.turn).toHaveBeenCalledTimes(mode==="revoked"?1:2);
  expect(sent.filter(m=>m.from===alice)).toHaveLength(mode==="success"||mode==="timeout"?1:0);
  if(mode!=="revoked") expect(a.turn.mock.calls[1]![1]).toEqual({id:expect.stringMatching(/^[a-f0-9]{32}$/),step:"draft",attempt:2,until});
  if(mode==="timeout") {
    await expectFailure(sent,a.client,"a","draft","timeout",2);
    expect(events().filter(e=>e.event==="collab_failure_sent")).toHaveLength(1);
  }
  expect(events().filter(e=>e.event==="collab_sent").map(e=>e.attempt)).toEqual(mode==="success"?[2]:[]);
  if (mode==="lost response") expect(a.client.signedFetch).toHaveBeenCalledTimes(1);
});

it.for(["complete","short","foreign","ambiguous","duplicate"])("restores an older pre-send revision timeout only with matching evidence: %s",async(mode,{onTestFinished})=>{
  const {a,b,assign,sent,events}=await setup(onTestFinished);
  await assign("a");
  await assign("b");
  await a.worker().scan();
  await b.worker().scan();
  a.turn.mockResolvedValueOnce("来自alice的评语：“bob 的初稿”需补充第二阶段的需求数量及其来源。")
    .mockImplementationOnce(async()=>{
      // A previous version left the terminal stage but no notification.
      vi.mocked(a.client.listFriends).mockRejectedValueOnce(Error("offline"));
      throw Error("old model error");
    });
  await a.worker().scan();
  const path=a.path("result");
  const row=JSON.parse(readFileSync(path,"utf8"));
  expect(row).toMatchObject({state:"failed",stage:"model",attempt:1});
  writeFileSync(path,JSON.stringify({...row,stage:"agent"}));
  const trace=events().filter(e=>e.slot==="a" && e.step==="result");
  expect(trace.map(e=>e.event)).toEqual(["collab_running","collab_failed"]);
  const [start,end]=trace;
  end.stage="agent";
  end.at=new Date(Date.parse(start.at)+turnTimeoutMs-(mode==="short"?1:0)).toISOString();
  if (mode==="foreign") end.source="another";
  if (mode==="ambiguous") trace.push({...end,event:"collab_sent"});
  writeFileSync(join(a.client.store.dataDir,"service.jsonl"),trace.map(e=>{
    const raw=JSON.stringify(e);
    return mode==="duplicate" && e===end?'{"stage":"send",'+raw.slice(1):raw;
  }).join("\n"));
  await Promise.all([a.worker().scan(),a.worker().scan()]);
  await a.worker().scan();
  expect(a.turn).toHaveBeenCalledTimes(mode==="complete"?4:3);
  expect(sent.filter(e=>e.from===alice).map(e=>body(e).kind)).toEqual(mode==="complete"?["draft","review","result"]:["draft","review"]);
});

it("reports a failed revision after a transient pre-send outage without running any step again",async({onTestFinished})=>{
  const {a,b,assign,sent,events}=await setup(onTestFinished);
  await assign("a");
  await assign("b");
  await a.worker().scan();
  await b.worker().scan();
  a.turn.mockResolvedValueOnce("来自alice的评语：“bob 的初稿”需补充第二阶段的需求数量及其来源。")
    .mockImplementationOnce(async()=>{
      vi.mocked(a.client.listFriends).mockRejectedValueOnce(Error("temporary connection error"));
      throw Error("private provider detail");
    });
  await a.worker().scan();
  expect(JSON.parse(readFileSync(a.path("result"),"utf8"))).toMatchObject({state:"failed",stage:"model"});
  expect(sent.filter(m=>m.from===alice).map(m=>body(m).kind)).toEqual(["draft","review"]);
  await Promise.all([a.worker().scan(),a.worker().scan()]);
  await a.worker().scan();
  await expectFailure(sent,a.client,"a","result","model_error",1);
  expect(a.turn).toHaveBeenCalledTimes(3);
  expect(events().filter(e=>e.event==="collab_failure_sent")).toHaveLength(1);
  const file=a.path("failure");
  if(process.platform!=="win32") expect(statSync(file).mode&0o777).toBe(0o600);
  expect(JSON.parse(readFileSync(file,"utf8"))).toMatchObject({state:"sent",step:"result",code:"model_error"});
  expect(JSON.stringify([events(),sent,readFileSync(file,"utf8")])).not.toContain("private provider detail");
});

it("reports exhausted peer review retries from slot b on its assignment thread, not the review thread",async({onTestFinished})=>{
  const {a,b,assign,sent}=await setup(onTestFinished);
  await assign("a");
  await assign("b");
  await a.worker().scan();
  b.turn.mockResolvedValueOnce("bob 的初稿").mockRejectedValueOnce(new TextTurnTimeout())
    .mockRejectedValueOnce(new TextTurnTimeout());
  await b.worker().scan();
  expect(sent.filter(m=>body(m).kind==="failure")).toHaveLength(0);
  await b.worker().scan();
  await b.worker().scan();
  await expectFailure(sent,b.client,"b","review","timeout",2);
  expect(b.turn).toHaveBeenCalledTimes(3);
  expect(b.turn.mock.calls[2]![1]).toMatchObject({step:"review",attempt:2});
});

it.for(["revoked","expired","invalid signature","lost failure receipt"])("never bypasses authorization or replays a notice after %s",async(mode,{onTestFinished})=>{
  const {a,assign,sent,events}=await setup(onTestFinished);
  const until=Date.now()+60000;
  await assign("a",{until});
  let cached:RelayEnvelope|undefined;
  if(mode==="invalid signature"){
    const read=a.client.store.loadInbox.bind(a.client.store);
    vi.spyOn(a.client.store,"loadInbox").mockImplementation(()=>read().map(row=>({...row,outer:cached??=row.outer})));
  }
  a.turn.mockImplementationOnce(async()=>{
    if(mode==="revoked")a.dir.friends[1]!.owner_link=undefined;
    if(mode==="expired")vi.spyOn(Date,"now").mockReturnValue(until);
    if(mode==="invalid signature")cached!.sig="invalid";
    if(mode==="lost failure receipt")vi.mocked(a.client.signedFetch).mockRejectedValueOnce(Error("reset"));
    throw Error("provider unavailable");
  });
  try {
    await a.worker().scan();
    await a.worker().scan();
    expect(a.turn).toHaveBeenCalledTimes(1);
    expect(sent.filter(m=>m.from===alice)).toHaveLength(0);
    expect(a.client.signedFetch).toHaveBeenCalledTimes(mode==="lost failure receipt"?1:0);
    if(mode==="lost failure receipt"){
      expect(JSON.parse(readFileSync(a.path("failure"),"utf8"))).toMatchObject({state:"sending"});
      expect(events().filter(e=>e.event==="collab_failure_uncertain")).toHaveLength(1);
    }
  } finally {
    if(mode==="expired")vi.mocked(Date.now).mockRestore();
  }
});

it.for(["missing-reply","bad-attempt","duplicate-field","empty-source","broken-answer"])(
  "never reviews against a damaged sent draft after restart (%s)",async(mode,{onTestFinished})=>{
    const {a,b,assign,sent}=await setup(onTestFinished);
    await assign("a");
    await assign("b");
    await a.worker().scan();
    await b.worker().scan();
    const file=a.path("draft"), saved=JSON.parse(readFileSync(file,"utf8"));
    if(mode==="missing-reply")delete saved.reply;
    if(mode==="bad-attempt")saved.attempt=3;
    if(mode==="empty-source")saved.source="";
    if(mode==="broken-answer")saved.answer="ok\u0000";
    const fields=JSON.stringify(saved);
    writeFileSync(file,mode==="duplicate-field"?'{"state":"running",'+fields.slice(1):fields);
    await a.worker().scan();
    await a.worker().scan();
    expect(a.turn).toHaveBeenCalledTimes(1);
    expect(sent.filter(m=>m.from===alice).map(m=>body(m).kind)).toEqual(["draft"]);
  });

it("sends no assignment data with control characters in a peer-facing draft",async({onTestFinished})=>{
  const {a,assign,sent}=await setup(onTestFinished);
  a.turn.mockResolvedValueOnce("draft\u0000body");
  await assign("a");
  await a.worker().scan();
  expect(sent.filter(m=>m.from===alice).map(m=>body(m).kind)).toEqual(["failure"]);
});
