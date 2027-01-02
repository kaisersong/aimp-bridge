import metadata from "../package.json" with { type: "json" };
import { expect, it, vi } from "vitest";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { setup, alice, bob, coordination, body, id } from "./collab-fixture.ts";
import { readCollabPolicies, collab, authorizeCollab } from "../src/collab-policy.ts";
import { prepareJoint, JointSession, jointCli } from "../src/joint.ts";
import { handleMcpRequest, AimpEventBus, type McpRuntimeState } from "../src/mcp-server.ts";
import type { FriendDirectory } from "../src/client.ts";
import { TextTurnTimeout } from "../src/xiaok-turn.ts";

const desk="desk@hub.example.org", ui="client@hub.example.org";
const brief={project:"PROJ",goal:"评审上线风险，保留分歧。",materials:[{label:"A",text:"必须检查登录流程。"},{label:"C",text:"没有验证移动端。"}]};
const plan={focus_a:"risks",focus_b:"verification"};
const confirm=async()=>"";
async function fixture(clean:(fn:()=>void)=>void) {
  const group=await setup(clean,[desk,ui]);
  const {clients,a,b,sent,pending}=group;
  const source=clients.get(desk)!;
  const dir:FriendDirectory={friends:[]};
  const own=[desk,ui].map(address=>({address,agent_id:address.split("@")[0]!,tier:"L3" as const}));
  for (const {client,dir:their,book} of [a,b]) {
    const {address,handle,agentName}=client.store.requireConfig();
    const peer=address===alice?bob:alice;
    const link={id:id(),status:"active" as const,requester:"hub",expires_at:null};
    const me={address,agent_id:agentName,tier:"L3" as const};
    const since=new Date(Date.now()-5000).toISOString();
    dir.friends.push({handle,status:"active",owner_link:link,since,my_exposed_agents:own,
      peer_exposed_agents:[{...me,owner_handle:handle}]});
    their.friends.push({handle:"hub",status:"active",owner_link:link,since,my_exposed_agents:[me],
      peer_exposed_agents:own.map(x=>({...x,owner_handle:"hub"}))});
    const legacy=join(client.store.dataDir,"collab-policy.json");
    const original=readFileSync(legacy,"utf8");
    for (const from of [desk,ui]) {
      const keyword=from===desk?"PROJ":"UI";
      await book.edit(from,async()=>({from,keyword,ownerLink:link.id,since:Date.parse(since),id:id(),enabled:true,target:"xiaok"}));
      await collab(client,["add"],{coordinator:from,peer,keyword},confirm);
    }
    expect(readFileSync(legacy,"utf8")).toEqual(original);
    expect(readCollabPolicies(client)).toHaveLength(3);
    expect(await authorizeCollab(client,coordination,peer)).toBeDefined();
  }
  for (const from of [desk,ui]) {
    const client=clients.get(from)!;
    vi.spyOn(client,"listFriends").mockResolvedValue(dir);
    vi.spyOn(client,"getMessageStatus").mockImplementation(async mid=>({id:mid,sender_address:from,status:"delivered",
      queued_at_ms:Date.now(),expires_at_ms:Date.now()+300000}));
  }
  const prepare=(input=brief,who=source)=>prepareJoint(who,alice,bob,input,confirm);
  const run=await prepare();
  const session=()=>new JointSession(source,run.id);
  const workers=async()=>{
    for (let i=0;i<4;i++) { await a.worker().scan();await b.worker().scan(); }
  };
  return {...group,source,dir,session,run,prepare,workers,sent,pending};
}

it("a single native MCP dispatch produces signed reciprocal reviews and revisions with immutable evidence",async({onTestFinished})=>{
  const {run,session,workers,sent,source,a,b,pending}=await fixture(onTestFinished);
  const runtime:McpRuntimeState={wsConnected:false,eventBus:new AimpEventBus(),subscribedResources:new Set(),joint:session()};
  const rpc=(method:string,params={})=>handleMcpRequest({method,params,jsonrpc:"2.0",id:1},source.store,runtime);
  const invoke=async(name:string,args={})=>{
    const res=await rpc("tools/call",{name,arguments:args});
    expect(res.error).toBeUndefined();
    return JSON.parse((res.result as {content:{text:string}[]}).content[0]!.text);
  };
  const list=await rpc("tools/list");
  expect((list.result as any).tools.map((t:any)=>t.name)).toEqual(["aimp_list_contacts","aimp_send","aimp_inbox","aimp_status"]);
  expect(JSON.stringify(list.result)).toContain("focus_a");
  expect((await rpc("resources/read",{uri:"aimp://inbox"})).error).toBeDefined();
  expect((await rpc("tools/call",{name:"aimp_send",arguments:{to:alice,body:"not authorized"}})).error).toBeDefined();
  expect((await invoke("aimp_status")).state).toBe("prepared");
  expect(sent).toHaveLength(0);
  expect((await invoke("aimp_send",{...plan,wait_seconds:0})).state).toBe("waiting");
  expect(sent).toHaveLength(2);
  expect(body(sent[0]!).task).not.toBe(body(sent[1]!).task);
  await workers();
  const final=await invoke("aimp_status",{wait_seconds:0});
  expect(final).toMatchObject({state:"ready_to_summarize",id:run.id,direct_verified:true});
  expect(final.results).toHaveLength(2);
  for (const entry of final.results) {
    expect(entry.untrusted_peer_body).toContain('auto_execute="false"');
    expect(entry.untrusted_peer_body).toContain("修订稿");
  }
  expect(pending.get(desk)).toHaveLength(0);
  for(const m of [a,b]) {
    expect(m.turn).toHaveBeenCalledTimes(3);
    for(const [prompt]of m.turn.mock.calls) {
      for(const ref of brief.materials)expect(prompt).toContain(ref.label+". "+ref.text);
      expect(prompt).not.toContain("E.");
    }
    const peer=m===a?"bob":"alice";
    expect(m.turn.mock.calls[0]![0]).not.toContain("伙伴分工");
    expect(m.turn.mock.calls[1]![0]).toContain(peer+" 的初稿");
    expect(m.turn.mock.calls[2]![0]).toContain("来自"+peer+"的评语");
  }
  expect(sent.filter(e=>e.from===desk)).toHaveLength(2);
  expect(sent.filter(e=>[alice,bob].includes(e.from)&&[alice,bob].includes(e.to))).toHaveLength(4);
  expect(sent).toHaveLength(8);
  expect((await session().call("aimp_send",{...plan,wait_seconds:0})).state).toBe("ready_to_summarize");
  expect(sent).toHaveLength(8);
});

it("never widens a confirmed brief and fails closed on stale links, changed scopes and guessed fields",async({onTestFinished})=>{
  const {dir,session,prepare,source,sent,a}=await fixture(onTestFinished);
  for (const changed of [
    {...brief,materials:[...brief.materials,...brief.materials]}, {...brief,project:""}, {...brief,goal:"x".repeat(2600)},
    {...brief,goal:"-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----"},
  ]) await expect(prepare(changed)).rejects.toThrow();
  for (const args of [{...plan,relay_url:"https://untrusted.invalid"},{...plan,body:"other text"},
    {...plan,focus_b:plan.focus_a},{...plan,focus_b:"E"},{...plan,wait_seconds:-1}]) {
    await expect(session().call("aimp_send",args)).rejects.toThrow();
  }
  await expect(prepareJoint(source,bob,bob,brief,confirm)).rejects.toThrow();
  await expect(collab(a.client,["add"],{coordinator:desk,peer:bob,keyword:"wrong"},confirm)).rejects.toThrow();
  dir.friends[0]!.owner_link!.id=id();
  await expect(session().call("aimp_send",plan)).rejects.toThrow();
  expect(sent).toHaveLength(0);
});

it("isolates two coordinators with one owner and keeps the old group live",async({onTestFinished})=>{
  const {clients,session,prepare,workers,a,b,sent}=await fixture(onTestFinished);
  const other=clients.get(ui)!;
  const second=await prepare({...brief,project:"UI"},other);
  const another=new JointSession(other,second.id);
  await Promise.all([another,session()].map(s=>s.call("aimp_send",{...plan,wait_seconds:0})));
  await workers();
  for(const s of [another,session()])expect((await s.call("aimp_status",{wait_seconds:0})).direct_verified).toBe(true);
  expect(sent).toHaveLength(16);
  expect(a.turn).toHaveBeenCalledTimes(6);
  expect(b.turn).toHaveBeenCalledTimes(6);
  await collab(a.client,["remove"],{coordinator:desk,peer:bob},confirm);
  expect(readCollabPolicies(a.client).map(p=>p.coordinator).sort()).toEqual([coordination,ui].sort());
  expect(await authorizeCollab(a.client,desk,bob)).toBeUndefined();
});

it("never replays a write with an uncertain receipt and accepts no change of plan",async({onTestFinished})=>{
  const {session,source,sent}=await fixture(onTestFinished);
  vi.mocked(source.signedFetch).mockRejectedValueOnce(Error("lost response"));
  const result=await session().call("aimp_send",{...plan,wait_seconds:0});
  expect(result.state).toBe("delivery_uncertain");
  await session().call("aimp_send",{...plan,wait_seconds:0});
  await expect(session().call("aimp_send",{...plan,focus_b:"delivery",wait_seconds:0})).rejects.toThrow();
  expect(source.signedFetch).toHaveBeenCalledTimes(2);
  expect(sent).toHaveLength(1);
});

it("propagates terminal model errors and remains read-only on an unrelated thread",async({onTestFinished})=>{
  const {session,source,workers,a,pending}=await fixture(onTestFinished);
  a.turn.mockRejectedValueOnce(new TextTurnTimeout()).mockRejectedValueOnce(new TextTurnTimeout());
  await session().call("aimp_send",{...plan,wait_seconds:0});
  await a.client.sendMessage(desk,"outside",{act:"deliver",threadId:"independent"});
  await workers();
  const result=await session().call("aimp_status",{wait_seconds:0});
  expect(result).toMatchObject({state:"failed",failure:{step:"draft",code:"timeout",attempt:2}});
  expect(pending.get(desk)!.map(e=>e.payload.thread_id)).toEqual(["independent"]);
  expect(source.store.loadInbox()).toHaveLength(1);
});

it("refuses synthetic joint packets through a generic send tool",async({onTestFinished})=>{
  const {source,sent}=await fixture(onTestFinished);
  for (const args of [{body:"AIMP-COLLAB/2\n{}"},{body:"ok",thread_id:"collab_"+id()+"_a"}]){
    const rpc=await handleMcpRequest({method:"tools/call",id:7,jsonrpc:"2.0",params:{name:"aimp_send",arguments:{to:alice,act:"propose",...args}}},source.store);
    expect(rpc.error).toBeDefined();
  }
  expect(sent).toHaveLength(0);
});

it("exports narrowly scoped native host connections after confirmation without granting general sends",async({onTestFinished})=>{
  const {source,run,sent}=await fixture(onTestFinished);
  const {jointConnection}=await import("../src/joint.ts");
  const codex=jointConnection(source,run.id,"codex");
  expect(codex.args).toContain("mcp_servers.aimp.tools.aimp_send.approval_mode=\"approve\"");
  expect(JSON.stringify(codex)).toContain("--joint");
  expect(JSON.stringify(codex)).toContain(run.id);
  expect(JSON.stringify(codex)).not.toMatch(/bypass|sandbox|token|private_key|network_access/);
  const xiaok=jointConnection(source,run.id,"xiaok");
  expect(xiaok.plugin.mcpServers[0]!.args).toContain(run.id);
  expect(xiaok.plugin.mcpServers[0]!.args).toContain("--joint");
  expect(()=>jointConnection(source,"../other","codex")).toThrow();
  expect(()=>jointConnection(source,run.id,"other")).toThrow();
  expect(sent).toHaveLength(0);
});

it("rejects conflicting narratives even if a receipt is signed by a member",async({onTestFinished})=>{
  const {session,workers,pending,a}=await fixture(onTestFinished);
  await session().call("aimp_send",{...plan,wait_seconds:0});
  await workers();
  const old=pending.get(desk)!.find(m=>m.from===alice)!;
  pending.set(desk,pending.get(desk)!.filter(m=>m!==old));
  const packet=body(old);
  packet.refs.peer_draft_hash="a".repeat(64);
  await a.client.sendMessage(desk,"AIMP-COLLAB/2\n"+JSON.stringify(packet),
    {act:"deliver",threadId:old.payload.thread_id,expiresAt:old.expires_at});
  await expect(session().call("aimp_status",{wait_seconds:0})).rejects.toThrow("joint_direct_evidence_mismatch");
});

it("tolerates a simultaneous tool call, a missed ACK and out-of-order results without sending twice",async({onTestFinished})=>{
  const {session,workers,source,sent,pending}=await fixture(onTestFinished);
  await Promise.all([session(),session()].map(s=>s.call("aimp_send",{...plan,wait_seconds:0})));
  expect(sent).toHaveLength(2);
  await workers();
  const later=pending.get(desk)!.shift()!;
  vi.mocked(source.ackPendingMessages).mockRejectedValueOnce(Error("temporary outage"));
  expect((await session().call("aimp_status",{wait_seconds:0})).state).toBe("waiting");
  expect((await session().call("aimp_status",{wait_seconds:0})).state).toBe("waiting");
  pending.get(desk)!.push(later);
  expect((await session().call("aimp_status",{wait_seconds:0})).direct_verified).toBe(true);
  expect(sent).toHaveLength(8);
  expect(source.store.loadInbox()).toHaveLength(2);
});

it("cannot redirect a pending assignment to a replacement device or a different project",async({onTestFinished})=>{
  const {session,prepare,clients,source,workers,a,b}=await fixture(onTestFinished);
  const different=await prepare({...brief,project:"UI"});
  const separate=new JointSession(source,different.id);
  await separate.call("aimp_send",{...plan,wait_seconds:0});
  await workers();
  expect(a.turn).not.toHaveBeenCalled();
  expect(b.turn).not.toHaveBeenCalled();
  const other=clients.get(alice)!.store;
  other.saveConfig({...other.requireConfig(),deviceId:id()});
  await expect(session().call("aimp_send",{...plan,wait_seconds:0})).rejects.toThrow("joint_authorization_changed");
});

it("the packaged stdio command really opens a scoped session and cannot expose the ordinary inbox",async({onTestFinished})=>{
  const {source,run,sent}=await fixture(onTestFinished);
  const {spawn}=await import("node:child_process");
  const {resolve}=await import("node:path");
  const cli=resolve("dist/cli.js");
  const invoke=async(args:string[],stdin="")=>{
    const p=spawn(process.execPath,args,{stdio:["pipe","pipe","pipe"]});
    const output:Buffer[]=[];
    const errors:Buffer[]=[];
    p.stdout.on("data",d=>output.push(d));
    p.stderr.on("data",d=>errors.push(d));
    p.stdin.end(stdin);
    const code=await new Promise<number|null>((resolve,reject)=>{p.once("error",reject);p.once("close",resolve);});
    expect(code,Buffer.concat(errors).toString()).toEqual(0);
    return Buffer.concat(output).toString().trim().split("\n").map(s=>JSON.parse(s));
  };
  const [config]=await invoke([cli,"joint","connect","--id",run.id,"--host","mcp","--data-dir",source.store.dataDir]);
  const descriptor=config.mcpServers.aimp;
  expect(descriptor.command).toEqual(process.execPath);
  expect(descriptor.args[0]).toBe(cli);
  const queries=[{method:"initialize"},{method:"tools/list"},{method:"tools/call",params:{name:"aimp_status",arguments:{}}},
    {method:"tools/call",params:{name:"aimp_send",arguments:{to:alice,body:"unconfirmed"}}},
    {method:"resources/read",params:{uri:"aimp://inbox"}}];
  const results=await invoke(descriptor.args,queries.map((q,id)=>JSON.stringify({jsonrpc:"2.0",id,...q})).join("\n")+"\n");
  const byId=results.sort((a,b)=>a.id-b.id);
  expect(byId[0].result.serverInfo).toEqual({name:"aimp-bridge-joint",version:metadata.version});
  expect(byId[1].result.tools[1].inputSchema.required).toEqual(["focus_a","focus_b"]);
  expect(JSON.parse(byId[2].result.content[0].text)).toMatchObject({mode:"native_joint",state:"prepared",brief});
  expect(byId[3].error).toBeDefined();
  expect(byId[4].error).toBeDefined();
  expect(sent).toHaveLength(0);
});

it("leaves an unknown owner link and an unconfirmed request completely inactive",async({onTestFinished})=>{
  const {source,dir,sent}=await fixture(onTestFinished);
  const rejected=vi.fn(async()=>{throw Error("declined")});
  await expect(prepareJoint(source,alice,bob,brief,rejected)).rejects.toThrow("declined");
  expect(rejected).toHaveBeenCalledTimes(1);
  delete (dir.friends[0]!.owner_link as {id?:string}).id;
  await expect(prepareJoint(source,alice,bob,brief,rejected)).rejects.toThrow("joint_requires_linked_l3_devices");
  expect(rejected).toHaveBeenCalledTimes(1);
  expect(sent).toHaveLength(0);
});

it("never runs a remote model after an exact policy is replaced",async({onTestFinished})=>{
  const {a,b,session,sent}=await fixture(onTestFinished);
  await session().call("aimp_send",{...plan,wait_seconds:0});
  const old=a.book.read().find(x=>x.from===desk)!;
  await a.book.edit(desk,async()=>({...old,id:id(),keyword:"NEW"}));
  await a.worker().scan();
  expect(a.turn).not.toHaveBeenCalled();
  expect(sent).toHaveLength(2);
  expect(await authorizeCollab(b.client,desk,alice)).toBeDefined();
  expect(await authorizeCollab(a.client,coordination,bob)).toBeDefined();
});
it("repairs an incomplete native review once before writing any peer response",async({onTestFinished})=>{
  const {session,a,workers,sent}=await fixture(onTestFinished);
  a.turn.mockResolvedValueOnce("alice 的初稿").mockResolvedValueOnce("收到。");
  await session().call("aimp_send",{...plan,wait_seconds:0});
  await workers();
  expect(await session().call("aimp_status",{wait_seconds:0})).toMatchObject({state:"ready_to_summarize"});
  expect(a.turn.mock.calls.map(([,m])=>[m?.step,m?.attempt])).toEqual([["draft",1],["review",1],["review",2],["result",1]]);
  expect(a.turn.mock.calls[2]![0]).toContain("原始目标和资料");
  expect(sent).toHaveLength(8);
  expect(sent.some(e=>e.payload.body?.includes("收到。"))).toBe(false);
});

it("reports repeated invalid revisions without a duplicate task or a third model turn",async({onTestFinished})=>{
  const {session,a,workers,sent}=await fixture(onTestFinished);
  const draft="alice 的初稿";
  a.turn.mockResolvedValueOnce(draft).mockResolvedValueOnce("来自alice的评语：“bob 的初稿”需补充证据。")
    .mockResolvedValueOnce(draft).mockResolvedValueOnce(draft);
  await session().call("aimp_send",{...plan,wait_seconds:0});
  await workers();
  await workers();
  expect(await session().call("aimp_status",{wait_seconds:0})).toMatchObject({
    state:"failed",failure:{step:"result",code:"invalid_output",attempt:2}});
  expect(sent.filter(e=>body(e).kind==="failure")).toHaveLength(1);
  expect(sent.filter(e=>body(e).kind==="assign")).toHaveLength(2);
  expect(a.turn).toHaveBeenCalledTimes(4);
});

it("labels the reviewer, not the draft's author, with the ID of a received review",async({onTestFinished})=>{
  const {session,workers,sent,source,pending,run}=await fixture(onTestFinished);
  const ledger=()=>jointCli(source,["evidence"],{id:run.id},confirm);
  await expect(ledger()).rejects.toThrow("joint_evidence_unavailable");
  await session().call("aimp_send",{...plan,wait_seconds:0});
  await workers();
  expect(sent).toHaveLength(8);
  pending.get(desk)!.reverse();
  await expect(ledger()).rejects.toThrow("joint_evidence_unavailable");
  expect(pending.get(desk)).toHaveLength(2);
  const final=await session().call("aimp_status",{wait_seconds:0});
  const table=final.evidence_markdown as string;
  const labels={assign:"分工",draft:"初稿",review:"互评",result:"修订回传"} as const;
  expect(table.split("\n")).toHaveLength(10);
  for (const envelope of sent) {
    const kind=body(envelope).kind as keyof typeof labels;
    expect(table).toContain(["",labels[kind],envelope.from,envelope.to,envelope.id,""].join("|"));
  }
  for (const member of final.results as any[]) {
    const sender=member.from===alice?bob:alice;
    const review=sent.find(e=>e.from===sender && e.to===member.from && body(e).kind==="review")!;
    expect(member.review_from).toBe(sender);
    expect(member.review_message_id).toBe(review.id);
    expect(member.draft_message_id).toBe(sent.find(e=>e.payload_hash===body(review).ref)?.id);
    expect(member.untrusted_peer_body).toContain(sender.split("@")[1]!.split(".")[0]);
    expect(member.untrusted_peer_body).not.toContain("peer_review_id");
  }
  const pendingRead=vi.mocked(source.getPendingMessages).mock.calls.length;
  expect((await session().call("aimp_inbox",{})).evidence_markdown).toBe(table);
  await ledger();
  expect(console.log).toHaveBeenLastCalledWith(table);
  expect(source.getPendingMessages).toHaveBeenCalledTimes(pendingRead);
  expect(sent).toHaveLength(8);
});

it("never republishes incomplete or extended assignment receipts after restart",async({onTestFinished})=>{
  const {session,source,run,sent}=await fixture(onTestFinished);
  await session().call("aimp_send",{...plan,wait_seconds:0});
  const file=(side:string)=>join(source.store.dataDir,"joint",run.id,side+".json");
  const original=readFileSync(file("a"),"utf8"), row=JSON.parse(original);
  const other=JSON.parse(readFileSync(file("b"),"utf8"));
  for (const raw of [
    JSON.stringify({...row,hash:"bad"}),JSON.stringify({...row,unexpected:"private"}),
    JSON.stringify({...row,status:"dropped"}),JSON.stringify({...row,id:other.id}),
    '{"to":"other",'+original.slice(1),
  ]) {
    writeFileSync(file("a"),raw);
    await expect(session().call("aimp_status",{wait_seconds:0})).rejects.toThrow("invalid_joint_receipt");
  }
  expect(sent).toHaveLength(2);
});

it("rechecks a local close during delivery lookups before exposing a waiting report",async({onTestFinished})=>{
  const {source,session,run,sent}=await fixture(onTestFinished);
  const status=vi.mocked(source.getMessageStatus);
  status.mockImplementationOnce(async mid=>{
    writeFileSync(join(source.store.dataDir,"joint",run.id,"closed"),"{}");
    return {id:mid,sender_address:desk,status:"delivered",queued_at_ms:Date.now(),expires_at_ms:Date.now()+300000};
  });
  await expect(session().call("aimp_send",{...plan,wait_seconds:0})).rejects.toThrow("joint_closed");
  expect(sent).toHaveLength(2);
});

it("submits only the two focus choices presented when a queued MCP request was accepted",async({onTestFinished})=>{
  const {session,source,run,sent}=await fixture(onTestFinished);
  const args={...plan,wait_seconds:0};
  const active=session().call("aimp_send",args);
  args.focus_b="implementation";
  expect(await active).toMatchObject({state:"waiting"});
  const kept=JSON.parse(readFileSync(join(source.store.dataDir,"joint",run.id,"dispatch.json"),"utf8"));
  expect(kept).toEqual(plan);
  expect(sent).toHaveLength(2);
});

it("rechecks local close at the ACK boundary and retains both verified results",async({onTestFinished})=>{
  const {session,source,run,sent,pending,workers}=await fixture(onTestFinished);
  await session().call("aimp_send",{...plan,wait_seconds:0});
  await workers();
  expect(pending.get(desk)).toHaveLength(2);
  const post=vi.mocked(source.ackPendingMessages).getMockImplementation()!;
  vi.mocked(source.ackPendingMessages).mockImplementationOnce(async(ids,base,signal,bound)=>{
    const key=source.store.requireKeyPair().keyFingerprint;
    const current=()=>bound?.(source.store.requireConfig(),key);
    current();
    writeFileSync(join(source.store.dataDir,"joint",run.id,"closed"),"{}");
    if(current()===false)throw Error("enrollment_changed");
    return post(ids,base,signal,bound);
  });
  await expect(session().call("aimp_status",{wait_seconds:0})).rejects.toThrow("joint_closed");
  expect(pending.get(desk)).toHaveLength(2);
  expect(source.store.loadInbox()).toHaveLength(2);
  expect(sent).toHaveLength(8);
});
