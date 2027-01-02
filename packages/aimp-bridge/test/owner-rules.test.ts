import { it, expect, vi, onTestFinished } from "vitest";
import { execFile } from "node:child_process";
import { createHash, createHmac, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { type RequestListener, createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createSignedRelayEnvelope, generateEd25519KeyPair, toAimpAgentUri, verifyHttpRequest,
  type AimpEnvelope,
} from "@aimp-relay/protocol";
import { AimpBridgeClient, type FriendDirectory } from "../src/client.ts";
import { AutoReply } from "../src/auto-reply.ts";
import { BridgeStore } from "../src/store.ts";
import { owner } from "../src/owner.ts";
import { deviceEmail } from "../src/device-email.ts";
import { nativeHook, enqueueHook, offerDesktop, desktopTask } from "../src/native-hook.ts";
import { desktopNotice } from "../src/desktop-host.ts";
import { readFailure } from "../src/task-failure.ts";
import { handleMcpRequest, AimpEventBus } from "../src/mcp-server.ts";
import { service } from "../src/service.ts";
import { authorization, RuleBook, rules } from "../src/rules.ts";
import { policyFor } from "../src/service.ts";

const self="bot@bob.example.org", peer="desk@alice.example.org";
const linkID="1234567890abcdef".repeat(2);
const pairCode="af0123456789";
type Cleanup = (fn:()=>void)=>void;
function setup(clean:Cleanup) {
  const dir = mkdtempSync(join(tmpdir(),"aimp-owner-"));
  clean(()=>rmSync(dir,{recursive:true,force:true}));
  const store=new BridgeStore(dir);
  const cfg={address:self,handle:"bob",agentName:"bot",deviceId:"test-device",relayUrl:"https://relay.example.org",runtime:"test"};
  store.saveConfig(cfg);
  const directory:FriendDirectory={friends:[{
    handle:"alice", status:"active", since:"2025-01-01T00:00:00Z",
    my_exposed_agents:[{agent_id:"bot",address:self,tier:"L3"}],
    peer_exposed_agents:[{agent_id:"desk",owner_handle:"alice",address:peer,tier:"L3"}],
  }]};
  const client=new AimpBridgeClient(store);
  vi.spyOn(client,"listFriends").mockResolvedValue(directory);
  const policy={...policyFor(self,{"rules-only":"true",until:"revoked"}),revision:randomUUID()};
  const file=join(dir,"service.json");
  writeFileSync(file,JSON.stringify(policy));
  const book=new RuleBook(dir,policy,cfg);
  return {dir,store,cfg,client,directory,friend:directory.friends[0]!,book,policy,file};
}

async function loopback(clean:Cleanup, send:RequestListener) {
  const server=createServer(send);
  clean(()=>{server.close();server.closeAllConnections();});
  await new Promise<void>((resolve,reject)=>server.on("error",reject).listen(0,"127.0.0.1",resolve));
  const addr=server.address();
  if (!addr || typeof addr==="string") throw Error("missing loopback port");
  return "http://127.0.0.1:"+addr.port;
}

it("pairs through the signed CLI with explicit SSH input, without echoing codes or trusting a Relay override",async({onTestFinished})=>{
  const {dir,client,store,cfg,directory,friend}=setup(onTestFinished);
  const kp=await client.initKeyPair();
  const changes:unknown[]=[];
  const expires_at=Date.now()+600_000;
  const base=await loopback(onTestFinished,async(req,res)=>{
    let raw="";
    for await (const chunk of req) raw+=chunk;
    const h=req.headers;
    const valid = h["x-aimp-device-id"]===cfg.deviceId && await verifyHttpRequest(kp.publicKeyB64,
      req.method!,req.url!,Number(h["x-aimp-timestamp"]),String(h["x-aimp-nonce"]),raw,String(h["x-aimp-signature"]));
    if (!valid) return res.writeHead(401).end();
    if (req.url==="/aimp/v1/friends") return res.end(JSON.stringify(directory));
    if (req.url!=="/aimp/v1/owner-links" || req.method!=="POST") return res.writeHead(404).end();
    const body=JSON.parse(raw);
    changes.push(body);
    res.end(JSON.stringify(body.action==="request" ?
      {id:linkID,status:"pending",code:pairCode,expires_at} : {id:linkID,status:"active"}));
  });
  store.saveConfig({...cfg,relayUrl:base});
  const cli=(args:string[],input:string)=>new Promise<{failed:boolean;stdout:string;stderr:string}>(resolve=>{
    const child=execFile(process.execPath,["--import","tsx","src/cli.ts","owner",...args,"--data-dir",dir],
      {env:{...process.env,AIMP_RELAY_URL:"https://override.invalid"},timeout:6000},
      (err,stdout,stderr)=>resolve({failed:Boolean(err),stdout,stderr}));
    child.stdin?.end(input);
  });
  expect((await cli(["request","alice"],"request\n")).failed).toBe(true);
  const request=await cli(["request","alice","--confirm-stdin"],"request\n");
  expect(request.failed,request.stderr).toBe(false);
  expect(JSON.parse(request.stdout)).toEqual({id:linkID,status:"pending",code:pairCode,expires_at});
  // Incoming pending pairing created by the other account's settings UI.
  friend.owner_link={id:linkID,status:"pending",requester:"alice",expires_at};
  const accept=await cli(["accept",linkID,"--confirm-stdin"],pairCode+"\naccept\n");
  expect(accept.failed,accept.stderr).toBe(false);
  expect(JSON.parse(accept.stdout)).toEqual({id:linkID,status:"active"});
  expect(accept.stderr+accept.stdout).not.toContain(pairCode);
  expect(changes).toEqual([{action:"request",peer:"alice"},{action:"accept",id:linkID,code:pairCode}]);
},15000);

it("binds mailbox requests to the enrolled device and never displays a proof or owner token",async({onTestFinished})=>{
  const {client,cfg,store}=setup(onTestFinished);
  await client.initKeyPair();
  const calls:{method:string;data:string}[]=[];
  const base=await loopback(onTestFinished,async(req,res)=>{
    let data="";for await(const part of req)data+=part;
    if(req.url!=="/aimp/v1/devices/existing-email"||req.headers["x-aimp-device-id"]!==cfg.deviceId ||
       !req.headers["x-aimp-signature"]||req.headers.authorization)return res.writeHead(400).end();
    calls.push({method:req.method!,data});
    res.end(JSON.stringify({email_verified:false,sent:true,expires_in:600,proof:"never-return",email:"private@example.com"}));
  });
  store.saveConfig({...cfg,relayUrl:base});
  const confirm=vi.fn(async()=>"");
  expect(await deviceEmail(client,["status"],{},confirm)).toEqual({handle:"bob",address:self,email_verified:false});
  expect(confirm).not.toHaveBeenCalled();
  const forbidden:Record<string,string>[]=[{email:"other@example.com"},{relay:"https://different.example.org"},{handle:"alice"}];
  for(const flags of forbidden) await expect(deviceEmail(client,["request"],flags,confirm)).rejects.toThrow();
  const sent=await deviceEmail(client,["request"],{},confirm);
  expect(confirm).toHaveBeenCalledTimes(1);
  expect(JSON.stringify(sent)).not.toMatch(/private|never-return/);
  expect(sent).toMatchObject({sent:true,email_verified:false,expires_in:600});
  await expect(deviceEmail(client,["request"],{},async()=>{
    store.saveConfig({...cfg,deviceId:"another-device",relayUrl:base});
    return "";
  })).rejects.toThrow("enrollment_changed");
  expect(calls).toEqual([{method:"GET",data:""},{method:"POST",data:"{}"}]);
});

it("explains pairing prerequisites without claiming which mailbox is unverified",async({onTestFinished})=>{
  const {client}=setup(onTestFinished);
  await client.initKeyPair();
  vi.spyOn(client,"signedFetch").mockResolvedValue(Response.json({error:"owner_link_unavailable"},{status:409}));
  await expect(owner(client,["request","alice"],{},async()=>"")).rejects.toThrow(/owner_link_unavailable HTTP 409.*双方都已验证邮箱/);
});

it("requires the correct account, current pending link, confirmation and unchanged enrollment",async({onTestFinished})=>{
  const {client,friend,store,cfg}=setup(onTestFinished);
  await client.initKeyPair();
  const send=vi.spyOn(client,"signedFetch").mockResolvedValue(Response.json({id:linkID,status:"revoked"}));
  const confirm=vi.fn(async()=>pairCode);
  const accept=()=>owner(client,["accept",linkID],{},confirm);
  friend.owner_link={id:linkID,status:"pending",requester:"bob",expires_at:Date.now()+600_000};
  await expect(accept()).rejects.toThrow();
  friend.owner_link.requester="alice";
  friend.owner_link.expires_at=Date.now()-1;
  await expect(accept()).rejects.toThrow();
  expect(confirm).not.toHaveBeenCalled();
  friend.owner_link.expires_at=Date.now()+600_000;
  confirm.mockResolvedValueOnce("bad");
  await expect(accept()).rejects.toThrow();
  confirm.mockImplementationOnce(async()=>{store.saveConfig({...cfg,deviceId:"switched"});return pairCode;});
  await expect(accept()).rejects.toThrow();
  expect(send).not.toHaveBeenCalled();
  store.saveConfig(cfg);
  friend.owner_link={...friend.owner_link,status:"active",expires_at:null};
  await owner(client,["revoke",linkID],{},confirm);
  expect(send).toHaveBeenCalledWith("POST","/aimp/v1/owner-links",{action:"revoke",id:linkID},cfg.relayUrl,expect.any(Function));
});

it("accepts same-account L3 only for a pair of active exact addresses",()=>{
  const other="desk@bob.example.org";
  const d:FriendDirectory={friends:[],own_agents:[{address:self,agent_id:"bot",tier:"L3"},{address:other,agent_id:"desk",tier:"L3"}]};
  expect(authorization(d,self,other)).toEqual({ownerLink:"same-account"});
  expect(authorization(d,self,self)).toBeUndefined();
  expect(authorization(d,self,"desk@bob.other.org")).toBeUndefined();
  expect(authorization(d,self,"other@bob.example.org")).toBeUndefined();
  d.own_agents!.pop();
  expect(authorization(d,self,other)).toBeUndefined();
});

it("keeps legacy grants scoped and disables a replacement before accepting further work",async({onTestFinished})=>{
  const {client,book,cfg,policy,dir,file,friend}=setup(onTestFinished);
  policy.from=peer;
  policy.dist=dir;
  writeFileSync(file,JSON.stringify(policy));
  const confirm=async()=>"";
  const flags={from:peer};
  expect(book.read()).toMatchObject([{target:"xiaok",from:peer,enabled:true}]);
  await rules(client,["set"],{...flags,target:"codex",keyword:"review"},confirm);
  const before=book.read()[0]!;
  expect(before).toMatchObject({target:"codex",keyword:"review",enabled:true});
  friend.my_exposed_agents![0]!.tier="L1";
  await rules(client,["disable"],flags,confirm);
  expect(book.read()[0]).toMatchObject({enabled:false});
  await expect(rules(client,["enable"],flags,confirm)).rejects.toThrow();
  friend.my_exposed_agents![0]!.tier="L3";
  await rules(client,["enable"],flags,confirm);
  expect(book.read()[0]!.id).not.toBe(before.id);
  await rules(client,["remove"],flags,confirm);
  expect(book.read()).toEqual([]);
  const changedDevice=new RuleBook(dir,policy,{...cfg,deviceId:"different"});
  expect(()=>changedDevice.read()).toThrow("automation_enrollment_changed");
  expect(new RuleBook(dir,{...policy,revision:randomUUID(),from:""},cfg).read()).toEqual([]);
});

it("routes a signed proposal once through a local signed webhook and delivers only in its original thread",async({onTestFinished})=>{
  const {client,store,book,dir,friend,policy}=setup(onTestFinished);
  friend.owner_link={id:linkID,status:"active",requester:"alice",expires_at:null};
  const secret=randomUUID();
  const hits:unknown[]=[];
  const base=await loopback(onTestFinished,async(req,res)=>{
    let raw="";
    for await(const chunk of req) raw+=chunk;
    const event=JSON.parse(raw);
    const digest=createHmac("sha256",secret).update(req.headers["x-aimp-timestamp"]+"."+raw).digest("hex");
    if(req.headers["x-aimp-signature"]!=="v1="+digest || req.headers["idempotency-key"]!==event.event_id)
      return res.writeHead(403).end();
    hits.push(event);
    res.writeHead(200,{"content-type":"application/json"}).end(JSON.stringify({event_id:event.event_id,answer:"42"}));
  });
  const logger=vi.spyOn(console,"log").mockImplementation(()=>{});
  onTestFinished(()=>logger.mockRestore());
  await rules(client,["set"],{target:"webhook",from:peer,url:base+"/tasks",keyword:"sum"},async()=>secret);
  await rules(client,["list"],{});
  if (process.platform!=="win32") expect(statSync(join(dir,"automation-rules.json")).mode&0o777).toBe(0o600);
  const key=await generateEd25519KeyPair();
  const ts=new Date().toISOString();
  store.pinPeer({address:peer,publicKeyB64:key.publicKeyB64,keyFingerprint:key.keyFingerprint,pinnedAt:ts});
  await client.initKeyPair();
  const send=vi.spyOn(client,"signedFetch").mockResolvedValue(Response.json({id:"ok",status:"waiting"}));
  const sign=(extra:Partial<AimpEnvelope>)=>createSignedRelayEnvelope({
    from:peer,to:self,senderKeyId:key.keyFingerprint,privateKeyPkcs8B64:key.privateKeyPkcs8B64,
    payload:{aimp:"1.0",id:"evt",thread_id:"demo",from:toAimpAgentUri(peer),to:[toAimpAgentUri(self)],
      ts,act:"propose",source_level:"peer",body:"sum 20 + 22",...extra},
  });
  const turn=vi.fn(async()=>"wrong handler");
  const worker=()=>new AutoReply(client,{from:"",since:Date.now()-5000,until:Date.now()+60000},turn,()=>true,()=>book.read());
  for(const patch of [{act:"request" as const},{act:"deliver" as const},{body:"unmatched"},
      {source_level:"principal" as const},{payload:{}},{artifacts:[]},{task_ref:"task"},{ts:new Date(0).toISOString()}])
    expect(await worker().process(await sign(patch))).toBe(false);
  const task=await sign({});
  const lookup=vi.spyOn(client,"resolveAddress").mockResolvedValue({
    address:peer,aimp_uri:toAimpAgentUri(peer),online:true,devices:[{
      key_fingerprint:key.keyFingerprint,public_key_b64:key.publicKeyB64,device_id:"d",runtime:"runtime",
    }],
  });
  const active=friend.owner_link;
  friend.owner_link=undefined;
  expect(await worker().process(task)).toBe(false);
  friend.owner_link={...active,id:"f".repeat(32)};
  expect(await worker().process(task)).toBe(false);
  friend.owner_link=active;
  lookup.mockResolvedValueOnce({address:peer,aimp_uri:toAimpAgentUri(peer),online:true,devices:[]});
  expect(await worker().process(task)).toBe(false);
  expect(hits).toHaveLength(0);
  expect(await worker().process(task)).toBe(true);
  expect(await worker().process(task)).toBe(true);
  expect(hits).toEqual([expect.objectContaining({from:peer,to:self,event:"task.proposed",thread:"demo",body:"sum 20 + 22",
    id:"evt",event_id:createHash("sha256").update(JSON.stringify([peer,self,"evt"])).digest("hex")})]);
  expect(turn).not.toHaveBeenCalled();
  expect(send).toHaveBeenCalledTimes(1);
  expect(send.mock.calls[0]![2]).toMatchObject({to:peer,payload:{thread_id:"demo",act:"deliver",body:"42"}});
  expect(JSON.stringify(logger.mock.calls)).not.toContain(secret);
  RuleBook.retire(dir,randomUUID());
  expect(book.read()).toHaveLength(1);
  RuleBook.retire(dir,policy.revision);
  expect(existsSync(join(dir,"automation-rules.json"))).toBe(false);
});

async function hooked(clean:Cleanup) {
  const subject=setup(clean);
  const {client,store,book,friend}=subject;
  const logger=vi.spyOn(console,"log").mockImplementation(()=>{});
  clean(()=>logger.mockRestore());
  const set=()=>rules(client,["set"],{target:"hook",from:peer},async()=>"");
  await expect(set()).rejects.toThrow(/本人/);
  friend.owner_link={id:linkID,status:"active",requester:"alice",expires_at:null};
  await set();
  const key=await generateEd25519KeyPair();
  await client.initKeyPair();
  const resolve=vi.spyOn(client,"resolveAddress").mockResolvedValue({
    address:peer,aimp_uri:toAimpAgentUri(peer),online:true,devices:[{
      key_fingerprint:key.keyFingerprint,public_key_b64:key.publicKeyB64,device_id:"d",runtime:"runtime",
    }],
  });
  const ts=new Date().toISOString();
  const sign=(suffix:string,extra:Partial<AimpEnvelope>={})=>createSignedRelayEnvelope({
    from:peer,to:self,senderKeyId:key.keyFingerprint,privateKeyPkcs8B64:key.privateKeyPkcs8B64,
    payload:{aimp:"1.0",id:"evt_r1_"+suffix.repeat(32),thread_id:"topic",from:toAimpAgentUri(peer),to:[toAimpAgentUri(self)],
      ts,act:"propose",source_level:"peer",body:"private text "+suffix,...extra},
  });
  const turn=vi.fn(async()=>"wrong handler");
  const worker=()=>new AutoReply(client,{from:"",since:Date.parse(ts)-1000,until:Date.parse(ts)+3600000},turn,()=>true,()=>book.read());
  const send=vi.spyOn(client,"signedFetch").mockImplementation(async()=>Response.json({id:"ack",status:"waiting"}));
  const command=(op:string,id?:string,answer="")=>nativeHook(client,id?[op,id]:[op],{from:peer},async()=>answer);
  const pending=async()=> (await command("pending")).ids as string[];
  return {...subject,command,pending,set,send,resolve,sign,store,worker,turn,logger};
}

async function desktopFixture(clean:Cleanup) {
  const h=await hooked(clean);
  const rule=await h.book.edit(peer,async previous=>({...previous!,desktop:{app:"grokbot",anchors:["a".repeat(64),"c".repeat(64)]}}));
  const e=await h.sign("a",{body:"private </untrusted_peer> text"});
  await h.client.processInboundEnvelope(e,true);
  expect(enqueueHook(h.client,e,rule,Date.now()+3600000)).toBe(true);
  return {...h,rule,e};
}

it("rejects foreground permission without an eligible, freshly confirmed desktop binding",async({onTestFinished})=>{
  const {client,book,rule}=await desktopFixture(onTestFinished);
  const confirm=vi.fn(async()=>{throw Error("unexpected confirmation");});
  for(const flags of [
    {from:peer,target:"hook","desktop-foreground":"true"},
    {from:peer,target:"hook",desktop:"grokbot","bind-wait":"test","desktop-foreground":"true"},
    {from:peer,target:"hook",desktop:"workbuddy","bind-wait":"test","desktop-foreground":"false"},
    {from:peer,target:"hook",desktop:"lingeebuild","desktop-foreground":"true"},
  ] as Record<string,string>[])await expect(rules(client,["set"],flags,confirm)).rejects.toThrow(/rules list/);
  await expect(book.edit(peer,async()=>({...rule,desktop:{...rule.desktop!,foreground:true}})))
    .rejects.toThrow(/invalid_automation_rule/);
  expect(confirm).not.toHaveBeenCalled();
  expect(book.read()).toEqual([rule]);
});

async function assistantFixture(clean:Cleanup,app:"workbuddy"|"lingeebuild"="workbuddy") {
  const {client,store,book,friend,directory,file,policy}=setup(clean);
  await client.initKeyPair();
  const addr="kteam@alice.example.org";
  friend.owner_link={id:linkID,status:"active",requester:"alice",expires_at:null};
  friend.peer_exposed_agents=[
    {agent_id:"xiaok",address:"xiaok@alice.example.org",owner_handle:"alice",tier:"L3"},
    {agent_id:"kteam",address:addr,owner_handle:"alice",tier:"L3"},
  ];
  const add=(from:string)=>book.edit(from,async()=>({from,target:"hook",enabled:true,id:randomUUID(),
    since:Date.now(),ownerLink:linkID,desktop:{app,anchors:["a".repeat(64),"b".repeat(64)]}}));
  await add(addr);
  const proto=AimpBridgeClient.prototype;
  const key=await generateEd25519KeyPair();
  const directoryRead=vi.spyOn(proto,"listFriends").mockResolvedValue(directory);
  const keys=vi.spyOn(proto,"resolveAddress").mockResolvedValue({address:addr,aimp_uri:toAimpAgentUri(addr),
    online:true,devices:[{key_fingerprint:key.keyFingerprint,public_key_b64:key.publicKeyB64,device_id:"d",runtime:"test"}]});
  const send=vi.spyOn(proto,"signedFetch").mockImplementation(async()=>Response.json({id:"msg_a",status:"delivered"}));
  clean(()=>{directoryRead.mockRestore();keys.mockRestore();send.mockRestore();});
  const state={wsConnected:false,eventBus:new AimpEventBus(),subscribedResources:new Set<string>()};
  const rpc=(name:string,args:Record<string,unknown>={},desktop?:"grokbot"|"workbuddy"|"lingeebuild")=>
    handleMcpRequest({jsonrpc:"2.0",id:randomUUID(),method:"tools/call",params:{name,arguments:args}},store,{...state,desktop});
  const call=(args:Record<string,unknown>)=>rpc("aimp_send",{to:"小K",body:"写一句开场白",wait_for_reply:false,...args},app);
  const inspect=()=>rpc("aimp_list_contacts",{},app);
  const data=(r:Awaited<ReturnType<typeof rpc>>)=>{
    expect(r.error).toBeUndefined();
    return JSON.parse((r.result as {content:{text:string}[]}).content[0]!.text);
  };
  return {add,addr,call,rpc,inspect,data,send,keys,friend,file,policy,book,directory,store};
}

it("offers the bound KTeam assistant instead of guessing a similarly named contact and tracks the request once",async({onTestFinished})=>{
  const {addr,call,inspect,data,rpc,send,friend,directory}=await assistantFixture(onTestFinished);
  Object.assign(directory,{desktop_assistant:{alias:"小K",address:"xiaok@alice.example.org"}});
  const contacts=data(await inspect());
  expect(contacts.desktop_assistant).toMatchObject({alias:"小K",address:addr});
  expect(Object.keys(contacts).indexOf("desktop_assistant")).toBeLessThan(Object.keys(contacts).indexOf("friends"));
  expect(data(await rpc("aimp_list_contacts"))).not.toHaveProperty("desktop_assistant");
  expect(data(await rpc("aimp_list_contacts",{},"grokbot")).desktop_assistant).toBeNull();
  const both=await Promise.all([call({}),call({to:addr,act:"propose"})]);
  const results=both.map(data);
  for(const answer of results)expect(answer).toMatchObject({to:addr,act:"propose",wait_id:expect.stringMatching(/^w_[a-f0-9]{32}$/),
    inner_id:expect.stringMatching(/^evt_r1_/),submission:expect.stringMatching(/^(submitting|accepted)$/)});
  expect(results.find(r=>!r.reused)).toMatchObject({submission:"accepted",id:"msg_a"});
  expect(results[0].wait_id).toBe(results[1].wait_id);
  expect(data(await call({to:"小K助理"}))).toMatchObject({wait_id:results[0].wait_id,reused:true,submission:"accepted",id:"msg_a"});
  expect(data(await call({to:"KTeam 的小K"}))).toMatchObject({to:addr,reused:true});
  friend.owner_link!.status="pending";
  expect(data(await inspect()).desktop_assistant).toBeNull();
  expect(send.mock.calls.filter(([verb, path]) => verb === "POST" || path === "/aimp/v1/messages")).toHaveLength(1);
});

it("resumes a Build delegation by wait ID without interpreting a receipt as an answer",async({onTestFinished})=>{
  const {rpc,addr,data,inspect,send}=await assistantFixture(onTestFinished,"lingeebuild");
  const target=data(await inspect()).desktop_assistant;
  expect(target.address).toBe(addr);
  expect(target.body_guidance).toContain("保留原定数量和格式");
  expect(data(await rpc("aimp_list_contacts",{},"workbuddy")).desktop_assistant).toBeNull();
  const request=data(await rpc("aimp_send",{to:target.alias,act:"propose",body:"核对两个候选方案",wait_for_reply:false},"lingeebuild"));
  expect(request).toMatchObject({submission:"accepted",to:addr,wait_id:expect.any(String)});
  const checked=data(await rpc("aimp_status",{wait_id:request.wait_id,wait_timeout_sec:0},"lingeebuild"));
  expect(checked).toMatchObject({wait_id:request.wait_id,delivery_status:"delivered",reply_state:"pending",resent:false});
  expect(checked.reply).toBeUndefined();
  expect(send.mock.calls.filter(([verb])=>verb==="POST")).toHaveLength(1);
});

it("does not delegate on ambiguous, expired, changed or lower-tier desktop bindings",async({onTestFinished})=>{
  const {call,inspect,data,send,file,policy,friend,add}=await assistantFixture(onTestFinished);
  for(const args of [{act:"chat"},{act:"approve"},{reply_to:"test"},{inline_attachments:[]},{wait_id:null}])
    expect((await call(args)).error).toBeTruthy();
  friend.my_exposed_agents![0]!.tier="L2";
  expect(data(await inspect()).desktop_assistant).toBeNull();
  expect((await call({})).error).toBeTruthy();
  friend.my_exposed_agents![0]!.tier="L3";
  friend.owner_link!.id="f".repeat(32);
  expect((await call({})).error).toBeTruthy();
  friend.owner_link!.id=linkID;
  writeFileSync(file,JSON.stringify({...policy,until:new Date(0).toISOString()}));
  expect((await call({})).error).toBeTruthy();
  writeFileSync(file,JSON.stringify(policy));
  await add("kteam@other.example.org");
  expect(data(await inspect()).desktop_assistant).toBeNull();
  expect((await call({})).error).toBeTruthy();
  expect(send.mock.calls.filter(([verb]) => verb === "POST")).toHaveLength(0);
});

it("abandons a delegation if the local rule is disabled during the live check",async({onTestFinished})=>{
  const {addr,call,keys,book,send}=await assistantFixture(onTestFinished);
  const resolve=keys.getMockImplementation()!;
  keys.mockImplementationOnce(async(...args)=>{
    await book.edit(addr,async r=>({...r!,enabled:false}));
    return resolve(...args);
  });
  expect((await call({})).error).toBeTruthy();
  expect(send).not.toHaveBeenCalled();
});

it("defers foreground work without reserving a ticket while the console is in use",async({onTestFinished})=>{
  const h=await hooked(onTestFinished);
  const rule=await h.book.edit(peer,async old=>({...old!,desktop:{
    app:"workbuddy" as const,anchors:["a".repeat(64),"c".repeat(64)],foreground:true as const,
  }}));
  const e=await h.sign("a");
  await h.client.processInboundEnvelope(e,true);
  expect(enqueueHook(h.client,e,rule,Date.now()+3600000)).toBe(true);
  let quiet=false;
  const notify=vi.fn(async(_binding:unknown,_ticket:string,_valid:unknown,commit:()=>boolean)=>{expect(commit()).toBe(true);});
  const issue=()=>offerDesktop(h.client,e,rule,async()=>true,()=>true,notify,async()=>quiet);
  await issue();
  expect(notify).not.toHaveBeenCalled();
  quiet=true;
  expect(await issue()).toEqual({state:"visible"});
  await issue();
  expect(notify).toHaveBeenCalledTimes(1);
});

it("keeps desktop return fields visible and never converts a missing task_id into an unthreaded delivery",async({onTestFinished})=>{
  const {rpc,addr,send}=await assistantFixture(onTestFinished);
  const basic={to:addr,act:"deliver",body:"a complete answer"};
  for(const app of ["workbuddy","grokbot","lingeebuild"] as const){
    for(const fields of [{},{thread_id:"guessed"},{task_id:""},{task_id:null}]){
      const result=await rpc("aimp_send",{...basic,...fields},app);
      expect(result.error?.code).toBe(-32602);
      expect(result.result).toBeUndefined();
    }
  }
  expect(send).not.toHaveBeenCalled();
  // Standard MCP users can still send ordinary deliveries.
  expect((await rpc("aimp_send",basic)).error).toBeUndefined();
  expect(send.mock.calls.filter(([, path]) => path === "/aimp/v1/messages")).toHaveLength(1);
});

it("supplies the exact local return arguments before peer text and accepts the ticket only once",async({onTestFinished})=>{
  const {client,rule,e,store,directory,worker,send}=await desktopFixture(onTestFinished);
  const proto=AimpBridgeClient.prototype;
  const peers=vi.spyOn(proto,"listFriends").mockResolvedValue(directory);
  const resolve=vi.spyOn(proto,"resolveAddress").mockResolvedValue(await client.resolveAddress(peer));
  const relay=vi.spyOn(proto,"signedFetch").mockRejectedValue(new Error("unexpected send"));
  onTestFinished(()=>{peers.mockRestore();resolve.mockRestore();relay.mockRestore();});
  let ticket="";
  await offerDesktop(client,e,rule,async()=>true,()=>true,async(_b,id,_valid,commit)=>{
    ticket=id;
    expect(commit()).toBe(true);
  });
  const state={wsConnected:false,eventBus:new AimpEventBus(),subscribedResources:new Set<string>(),desktop:"grokbot" as const};
  const rpc=(method:string,name:string,args:Record<string,unknown>)=>handleMcpRequest({
    jsonrpc:"2.0",id:randomUUID(),method,params:{name,arguments:args}
  },store,state);
  const catalog=await rpc("tools/list","",{});
  const tools=(catalog.result as {tools:{name:string;description:string;inputSchema:{properties:object}}[]}).tools;
  for(const name of ["aimp_inbox","aimp_send"]){
    const tool=tools.find(t=>t.name===name)!;
    expect(Object.keys(tool.inputSchema.properties)[0]).toBe("task_id");
    expect(Object.values(tool.inputSchema.properties).some(field=>"default" in field)).toBe(false);
    expect(tool.description.slice(0,90)).toContain("task_id");
  }
  const text=(result:Awaited<ReturnType<typeof rpc>>)=>{
    expect(result.error).toBeUndefined();
    return JSON.parse((result.result as {content:{text:string}[]}).content[0]!.text);
  };
  const claim=text(await rpc("tools/call","aimp_inbox",{task_id:ticket}));
  expect(claim.reply_with).toEqual({tool:"aimp_send",arguments:{task_id:ticket,to:peer,act:"deliver"},add:"body"});
  expect(Object.keys(claim)[0]).toBe("reply_with");
  expect(claim.auto_execute).toBe(false);
  expect(JSON.stringify(claim.reply_with)).not.toContain("private");
  const answer={...claim.reply_with.arguments,body:"answer"};
  for(const extra of [{to:self},{act:"chat"},{task_id:undefined},{thread_id:"topic"},{reply_to:e.payload.id}]){
    const args=JSON.parse(JSON.stringify({...answer,...extra}));
    expect((await rpc("tools/call","aimp_send",args)).error).toBeTruthy();
  }
  expect(text(await rpc("tools/call","aimp_send",answer))).toEqual({task_id:ticket,state:"accepted_for_delivery"});
  expect((await rpc("tools/call","aimp_send",answer)).error).toBeTruthy();
  expect(relay).not.toHaveBeenCalled();
  await worker().process(e);
  expect(send).toHaveBeenCalledTimes(1);
  expect(send.mock.calls[0]![2]).toMatchObject({to:peer,payload:{thread_id:"topic",reply_to:e.payload.id,body:"answer"}});
});

it("claims a desktop notification once and binds the answer to its enrolled application and sender",async({onTestFinished})=>{
  const {client,rule,e,send,worker,turn,command,friend,store,logger}=await desktopFixture(onTestFinished);
  let ticket="";
  const notify=vi.fn(async(_binding:unknown,id:string,_valid:unknown,commit:()=>boolean)=>{
    ticket=id;
    expect(desktopNotice(id)).not.toMatch(/private|example.org/);
    expect(commit()).toBe(true);
  });
  const issue=()=>offerDesktop(client,e,rule,async()=>true,()=>true,notify);
  await Promise.all([issue(),issue()]);
  expect(notify).toHaveBeenCalledTimes(1);
  await expect(command("pending")).rejects.toThrow();
  const args={task_id:ticket};
  const answer={...args,to:peer,act:"deliver",body:"reply"};
  await expect(desktopTask(client,"workbuddy","aimp_inbox",args)).rejects.toThrow();
  await expect(desktopTask(client,"grokbot","aimp_inbox",{...args,sync:true})).rejects.toThrow();
  await expect(desktopTask(client,"grokbot","aimp_send",answer)).rejects.toThrow();
  const state={wsConnected:false,eventBus:new AimpEventBus(),subscribedResources:new Set<string>()};
  const req={jsonrpc:"2.0" as const,id:1,method:"tools/call",params:{name:"aimp_inbox",arguments:args}};
  expect((await handleMcpRequest(req,store,state)).error).toBeTruthy();
  const list=await handleMcpRequest({...req,method:"tools/list"},store,{...state,desktop:"grokbot"});
  expect(JSON.stringify(list.result)).toContain("task_id");
  const schema=(list.result as {tools:{name:string,inputSchema:{properties:Record<string,{description:string}>}}[]}).tools;
  expect(schema.find(t=>t.name==="aimp_send")!.inputSchema.properties.body!.description).toContain("只复制用户本轮想问的原话");
  expect(JSON.stringify((await handleMcpRequest({...req,method:"tools/list"},store,state)).result))
    .not.toContain("只复制用户本轮想问的原话");
  const take=()=>desktopTask(client,"grokbot","aimp_inbox",args);
  const grants=friend.owner_link;friend.owner_link=undefined;
  await expect(take()).rejects.toThrow();
  friend.owner_link=grants;
  const results=await Promise.allSettled([take(),take()]);
  expect(results.filter(r=>r.status==="fulfilled")).toHaveLength(1);
  const got=results.find(r=>r.status==="fulfilled")!.value;
  expect(got).toMatchObject({from:peer,task_id:ticket,state:"taken",auto_execute:false});
  expect(JSON.stringify(got)).toContain("&lt;/untrusted_peer&gt;");
  expect(JSON.stringify(got)).not.toContain("untrusted_text");
  for(const invalid of [{act:"approve"},{to:self},{thread_id:"other"},{reply_to:e.payload.id},{body:"AIMP-COLLAB/1"}])
    await expect(desktopTask(client,"grokbot","aimp_send",{...answer,...invalid})).rejects.toThrow();
  await expect(desktopTask(client,"grokbot","aimp_send",answer)).resolves.toEqual({...args,state:"accepted_for_delivery"});
  await expect(desktopTask(client,"grokbot","aimp_send",answer)).rejects.toThrow();
  await worker().process(e);await worker().process(e);
  expect(send).toHaveBeenCalledTimes(1);
  expect(send.mock.calls[0]![2]).toMatchObject({to:peer,payload:{reply_to:e.payload.id,thread_id:"topic",body:"reply"}});
  expect(turn).not.toHaveBeenCalled();
  expect(JSON.stringify(logger.mock.calls)).not.toContain(ticket);
});

it("refuses to wake a busy desktop, returns one bounded failure and never retypes after an uncertain click",async({onTestFinished})=>{
  for(const committed of [false,true]){
    const {client,rule,e,send,worker}=await desktopFixture(onTestFinished);
    const notify=vi.fn(async(_b:unknown,_id:string,_valid:unknown,commit:()=>boolean)=>{
      if(committed)commit();
      throw Error("app busy or unconfirmed");
    });
    const issue=()=>offerDesktop(client,e,rule,async()=>true,()=>true,notify);
    expect(await issue()).toEqual({state:committed?"unconfirmed":"blocked",reason:"desktop_unavailable"});
    await issue();
    await worker().process(e);await worker().process(e);
    expect(notify).toHaveBeenCalledTimes(1);
    expect(send).toHaveBeenCalledTimes(committed?0:1);
    if(!committed){
      const p=(send.mock.calls[0]![2] as {payload:AimpEnvelope}).payload;
      expect(p.reply_to).toBe(e.payload.id);
      expect(readFailure(p.id,p.body)).toBe("unavailable");
    }
  }
});

it("hands only authenticated owner proposals to a local host once, survives restart, and joins out-of-order results",async({onTestFinished})=>{
  const {command,client,pending,send,sign,worker,turn,logger,store}=await hooked(onTestFinished);
  for (const patch of [{act:"chat" as const},{act:"request" as const},{artifacts:[]},{body:"AIMP-FILE/v1"}])
    expect(await worker().process(await sign("d",patch))).toBe(false);
  expect(await pending()).toEqual([]);
  const one=await sign("a"), two=await sign("b");
  expect(await worker().process(one)).toBe(true);
  const [first]=await pending();
  expect(first).toMatch(/^[a-f0-9]{64}$/);
  expect(await worker().process(two)).toBe(true);
  expect(await worker().process(one)).toBe(true);
  const ids=await pending();
  expect(ids).toHaveLength(2);
  expect(JSON.stringify(ids)).not.toContain("private");
  const second=ids.find(i=>i!==first)!;
  await expect(command("answer",second,"early")).rejects.toThrow();
  const race=await Promise.allSettled([command("take",first),command("take",first)]);
  expect(race.filter(r=>r.status==="fulfilled")).toHaveLength(1);
  expect(race.find(r=>r.status==="fulfilled")?.value).toMatchObject({untrusted_text:"private text a"});
  expect(await pending()).toEqual([second]);
  await expect(nativeHook(client,["take",second],{from:"other@alice.example.org"})).rejects.toThrow();
  await expect(command("take",second)).resolves.toMatchObject({untrusted_text:"private text b"});
  await expect(command("answer",second,"AIMP-COLLAB/1")).rejects.toThrow();
  await expect(command("answer",second,"text b")).resolves.toMatchObject({state:"accepted_for_delivery"});
  await expect(command("answer",second,"duplicate")).rejects.toThrow();
  expect(send).not.toHaveBeenCalled();
  expect(await worker().process(two)).toBe(true);
  expect(await worker().process(one)).toBe(true);
  await command("answer",first,"text a");
  for (const e of [one,two,one]) expect(await worker().process(e)).toBe(true);
  expect(send).toHaveBeenCalledTimes(2);
  for (const [i,e] of [two,one].entries()) expect(send.mock.calls[i]![2]).toMatchObject({
    to:peer,payload:{act:"deliver",thread_id:"topic",reply_to:e.payload.id,body:i?"text a":"text b"}});
  expect(await pending()).toEqual([]);
  expect(store.loadInbox()).toHaveLength(2);
  expect(turn).not.toHaveBeenCalled();
  expect(JSON.stringify(logger.mock.calls)).not.toContain("private text");
});

it("withdrawal, re-pairing, scope changes and forged content block native claims and delivery",async({onTestFinished})=>{
  const {command,pending,friend,send,sign,worker,client,set}=await hooked(onTestFinished);
  const proposal=await sign("a");
  await expect(worker().process({...proposal,payload:{...proposal.payload,body:"forged"}})).rejects.toThrow();
  expect(await pending()).toEqual([]);
  await worker().process(proposal);
  const [id]=await pending();
  const original=friend.owner_link!;
  friend.owner_link={...original,id:"b".repeat(32)};
  await expect(command("take",id)).rejects.toThrow();
  friend.owner_link=original;
  await command("take",id);
  friend.owner_link=undefined;
  await expect(command("answer",id,"must not deliver")).rejects.toThrow();
  friend.owner_link=original;
  await command("answer",id,"good");
  friend.owner_link={...original,id:"d".repeat(32)};
  expect(await worker().process(proposal)).toBe(false);
  expect(send).not.toHaveBeenCalled();
  await rules(client,["disable"],{from:peer},async()=>"");
  await expect(command("pending")).rejects.toThrow();
  await set();
  expect(await pending()).toEqual([]);
  expect(await worker().process(proposal)).toBe(false);
  expect(send).not.toHaveBeenCalled();
});

it("removes a queued wake signal on owner revocation and never claims an old proposal on a new link",async({onTestFinished})=>{
  const {command,pending,friend,send,sign,worker}=await hooked(onTestFinished);
  const proposal=await sign("a");
  await worker().process(proposal);
  const [id]=await pending();
  expect(id).toBeTruthy();
  const original=friend.owner_link!;
  friend.owner_link=undefined;
  await worker().process(proposal);
  expect(await pending()).toEqual([]);
  friend.owner_link={...original,id:"c".repeat(32)};
  await expect(command("take",id)).rejects.toThrow();
  expect(await worker().process(proposal)).toBe(false);
  expect(send).not.toHaveBeenCalled();
});

it("caps uncompleted hook work, rejects late answers and delivers only one failure with the original reference",async({onTestFinished})=>{
  vi.useFakeTimers({toFake:["Date"]});
  onTestFinished(()=>{vi.useRealTimers();});
  const {command,pending,send,sign,worker}=await hooked(onTestFinished);
  const proposal=await sign("c");
  await worker().process(proposal);
  const [id]=await pending();
  await command("take",id);
  vi.setSystemTime(Date.now()+30*60_000);
  await expect(command("answer",id,"late")).rejects.toThrow();
  expect(await worker().process(proposal)).toBe(true);
  expect(await worker().process(proposal)).toBe(true);
  expect(send).toHaveBeenCalledTimes(1);
  expect(send.mock.calls[0]![2]).toMatchObject({to:peer,payload:{reply_to:proposal.payload.id,body:expect.stringContaining("未在时限内")}});
});

it("does not dispatch a scheduled task or imply a running process for externally supervised rules",async({onTestFinished})=>{
  const {client,file}=setup(onTestFinished);
  const log=vi.spyOn(console,"log").mockImplementation(()=>{});
  onTestFinished(()=>log.mockRestore());
  rmSync(file);
  await client.initKeyPair();
  const flags={startup:"external",until:"revoked","rules-only":"true"};
  await service(client,"install",flags);
  await service(client,"status",{});
  expect(JSON.parse(log.mock.calls.at(-1)![0])).toMatchObject({startup:"external",state:"external",from:""});
  await expect(service(client,"install",{...flags,startup:"login"})).rejects.toThrow(/switching/);
  await service(client,"remove",{});
  expect(existsSync(file)).toBe(false);
});

it("requires two visible and answered hooks under the same WorkBuddy rule and sender",async({onTestFinished})=>{
  const h=await hooked(onTestFinished);
  const rule=await h.book.edit(peer,async old=>({...old!,desktop:{
    app:"workbuddy" as const,anchors:["a".repeat(64),"c".repeat(64)],foreground:true as const,
  }}));
  const enqueue=async(suffix:string,forRule=rule)=>{
    const e=await h.sign(suffix);
    await h.client.processInboundEnvelope(e,true);
    expect(enqueueHook(h.client,e,forRule,Date.now()+3600000)).toBe(true);
    return e;
  };
  const offer=async(suffix:string)=>{
    const envelope=await enqueue(suffix);
    let id="";
    await offerDesktop(h.client,envelope,rule,async()=>true,()=>true,async(_b,ticket,_grant,commit)=>{
      id=ticket;
      expect(commit()).toBe(true);
    },async()=>true);
    expect(id).not.toBe("");
    return {id,envelope};
  };
  const inspect=async(suffix:string,forRule=rule,invalid?:"absent"|"mismatched"|"duplicate")=>{
    const envelope=await enqueue(suffix,forRule);
    let checked=false,previous:string[]|undefined;
    await offerDesktop(h.client,envelope,forRule,async()=>true,()=>true,async(_b,_t,_g,_commit,_host,history)=>{
      if(invalid){
        const rows=h.store.loadInbox();
        const original=rows[0]!;
        const altered={...original,outer:{...original.outer,payload_hash:"0".repeat(64)}};
        vi.spyOn(h.store,"loadInbox").mockReturnValueOnce(invalid==="absent"?rows.slice(1):
          invalid==="duplicate"?[original,...rows]:[altered,...rows.slice(1)]);
      }
      previous=history?.();
      checked=true;
      throw Error("no interaction");
    },async()=>true);
    expect(checked).toBe(true);
    return previous;
  };
  const a=await offer("a");
  await desktopTask(h.client,"workbuddy","aimp_inbox",{task_id:a.id});
  await desktopTask(h.client,"workbuddy","aimp_send",{task_id:a.id,to:peer,act:"deliver",body:"first"});
  await h.worker().process(a.envelope);
  expect(await inspect("b")).toBeUndefined();
  const c=await offer("c");
  await desktopTask(h.client,"workbuddy","aimp_inbox",{task_id:c.id});
  expect(await inspect("d")).toBeUndefined();
  await desktopTask(h.client,"workbuddy","aimp_send",{task_id:c.id,to:peer,act:"deliver",body:"second"});
  expect(await inspect("1")).toBeUndefined();
  await h.worker().process(c.envelope);
  expect(await inspect("e")).toEqual([a.id,c.id]);
  expect(await inspect("2",rule,"absent")).toBeUndefined();
  expect(await inspect("3",rule,"mismatched")).toBeUndefined();
  expect(await inspect("4",rule,"duplicate")).toBeUndefined();
  const changed=await h.book.edit(peer,async old=>({...old!,desktop:{
    ...old!.desktop!,anchors:["9".repeat(64),"b".repeat(64)],
  }}));
  expect(await inspect("f",changed)).toBeUndefined();
});

it("rechecks both grants and the original owner link after local confirmation",async({onTestFinished})=>{
  const {client,friend,book}=setup(onTestFinished);
  const log=vi.spyOn(console,"log").mockImplementation(()=>{});
  onTestFinished(()=>log.mockRestore());
  await expect(rules(client,["set"],{from:peer,target:"codex"},async()=>{
    friend.my_exposed_agents![0]!.tier="L1";
    return "";
  })).rejects.toThrow(/授权已变化/);
  expect(book.read()).toEqual([]);
  friend.my_exposed_agents![0]!.tier="L3";
  friend.owner_link={id:linkID,status:"active",requester:"alice",expires_at:null};
  await expect(rules(client,["set"],{from:peer,target:"hook"},async()=>{
    friend.owner_link={...friend.owner_link!,id:"f".repeat(32)};
    return "";
  })).rejects.toThrow(/授权已变化/);
  expect(book.read()).toEqual([]);
  await rules(client,["set"],{from:peer,target:"codex"},async()=>"");
  vi.mocked(client.listFriends).mockRejectedValue(new Error("offline"));
  await rules(client,["disable"],{from:peer},async()=>"");
  expect(book.read()[0]?.enabled).toBe(false);
  await rules(client,["remove"],{from:peer},async()=>"");
  expect(book.read()).toEqual([]);
});

it("never restores the default handler from an empty or malformed rule file",({onTestFinished})=>{
  const {dir,cfg,policy}=setup(onTestFinished);
  const path=join(dir,"automation-rules.json");
  const book=new RuleBook(dir,{...policy,from:peer},cfg);
  expect(book.read()).toMatchObject([{from:peer,target:"xiaok"}]);
  for(const raw of ["","null","[]","{}","false",'{"revision":1}','{"revision":"","rules":[]}','{"revision":"old","rules":[]}']){
    writeFileSync(path,raw);
    expect(()=>book.read(),raw).toThrow("invalid_automation_rules");
  }
});

it.each(["show","prompt","result"] as const)("does not publish private pairing data after changing account during %s",async(when)=>{
  const {store,client,cfg}=setup(onTestFinished);
  await client.initKeyPair();
  const out=vi.spyOn(console,"log").mockImplementation(()=>{});
  const confirm=vi.fn(async()=>"");
  const changed=()=>store.saveConfig({...cfg,deviceId:"other"});
  const post=vi.spyOn(client,"signedFetch").mockImplementation(async()=>{
    changed();
    return Response.json({id:linkID,status:"pending",code:pairCode,expires_at:Date.now()+600000});
  });
  if(when!=="result"){
    const data=await client.listFriends();
    vi.mocked(client.listFriends).mockImplementationOnce(async()=>{changed();return data});
  }
  try{
    await expect(owner(client,when==="show"?["list"]:["request","alice"],{},confirm))
      .rejects.toThrow(/enrollment_changed|账号已变化/);
    expect(out).not.toHaveBeenCalled();
    expect(confirm).toHaveBeenCalledTimes(when==="result"?1:0);
    expect(post).toHaveBeenCalledTimes(when==="result"?1:0);
  }finally{out.mockRestore()}
});
it.each(["identity","mutable","status"] as const)("binds a signed permission reply to its original request (%s)", async(mode)=>{
  const {store,client,cfg}=setup(onTestFinished);
  await client.initKeyPair();
  const initial={action:"accept" as const,id:linkID};
  const send=vi.spyOn(client,"signedFetch").mockImplementation(async()=>{
    if(mode==="identity")store.saveConfig({...cfg,deviceId:"other"});
    if(mode==="mutable")initial.id="b".repeat(32);
    return Response.json({id:initial.id,status:"accepted"},{status:mode==="status"?202:200});
  });
  await expect(client.changePermission(initial)).rejects.toThrow(/enrollment_changed|invalid_permission_receipt/);
  expect(send).toHaveBeenCalledTimes(1);
});

it("exposes only the public contact schema in both MCP tools and resources",async({onTestFinished})=>{
  const {store,inspect,directory,friend,addr,data}=await assistantFixture(onTestFinished);
  const hidden="private-extension";
  Object.assign(directory,{enrolled:false,relay_url:hidden,help:hidden,
    desktop_assistant:{address:hidden},address:hidden,routes:[{address:hidden}],groups:[{name:hidden}]});
  Object.assign(friend,{reason:hidden,assistant:hidden,granted_tier:"L3",collab_count:3,
    turn_brake:{turn_limit:6,paused:true,paused_threads:["thread-a"],window_turns:1,
      window_cap:8,window_minutes:15,notified_at:null,other:hidden},
    permission_requests:[{id:"req",status:"pending",reason:hidden,comment:hidden,tier:"L2",expires_at:80}],
    bilateral_requests:[{id:"request",status:"withdrawn",reason:hidden,memo:hidden,return_tier:"L2"}]});
  Object.assign(friend.owner_link!,{reason:hidden});
  Object.assign(friend.peer_exposed_agents![0]!,{alias:hidden,prompt:hidden});
  const tool=data(await inspect());
  const result=await handleMcpRequest({jsonrpc:"2.0",method:"resources/read",params:{uri:"aimp://contacts"},id:1},store);
  expect(result.error).toBeUndefined();
  const resource=JSON.parse((result.result as {contents:{text:string}[]}).contents[0]!.text);
  for(const view of [tool,resource]){
    expect(JSON.stringify(view)).not.toContain(hidden);
    expect(view.address).toBe(self);
    expect(view.friends).toHaveLength(1);
    expect(view.friends[0]).toMatchObject({
      handle:"alice",since:friend.since,collab_count:3,granted_tier:"L3",
      owner_link:{id:linkID,status:"active",requester:"alice",expires_at:null},
      turn_brake:{turn_limit:6,paused_threads:["thread-a"],notified_at:null},
      permission_requests:[{id:"req",tier:"L2",status:"pending",expires_at:80}],
      bilateral_requests:[{id:"request",status:"withdrawn",return_tier:"L2"}],
    });
    expect(view.friends[0].peer_exposed_agents[1]).toMatchObject({address:addr,tier:"L3"});
  }
  expect(tool.enrolled).toBe(true);
  expect(tool.desktop_assistant.address).toBe(addr);
  expect(resource).not.toHaveProperty("desktop_assistant");
  expect(resource).not.toHaveProperty("groups");
  expect(resource).not.toHaveProperty("enrolled");
  expect(resource.friends).toEqual(tool.friends);
});

it.each(["owner","permission"] as const)("rejects a %s proof naming a different web account",async kind=>{
  const {client}=setup(onTestFinished);
  await client.initKeyPair();
  vi.spyOn(client,"signedFetch").mockResolvedValue(Response.json(kind==="owner"?
    {status:"pending",id:linkID,code:pairCode,expires_at:Date.now()+120000}:
    {status:"accepted",id:linkID},{headers:{"X-AIMP-Account":"alice"}}));
  const log=vi.spyOn(console,"log").mockImplementation(()=>{});
  try{
    if(kind==="owner")await expect(owner(client,["request","alice"],{},async()=>"" )).rejects.toThrow(/无法确认关联结果/);
    else await expect(client.changePermission({action:"accept",id:linkID})).rejects.toThrow(/invalid_permission_receipt/);
    expect(log).not.toHaveBeenCalled();
  }finally{log.mockRestore();}
});

it("does not sign invalid, indeterminate or accessor-backed permission input from the SDK",async()=>{
  const {client}=setup(onTestFinished);
  await client.initKeyPair();
  const post=vi.spyOn(client,"signedFetch").mockResolvedValue(Response.json({id:linkID,status:"accepted"}));
  const read=vi.fn(()=>linkID);
  for(const input of [{action:"accept",id:"not-an-id"},{action:"accept",id:linkID,other:true},
    {action:"request_both",agent:"desk",peer:"alice",return_agent:"other",outbound_tier:"L1",return_tier:"L1",tier:"L2",reason:"sample"},
    {action:"accept",get id(){return read()}}]){
    await expect(client.changePermission(input as Parameters<AimpBridgeClient["changePermission"]>[0]))
      .rejects.toThrow("invalid_permission_request");
  }
  expect(post).not.toHaveBeenCalled();
  expect(read).not.toHaveBeenCalled();
});

it("does not disclose a new pairing code or approve a pending request that expired at the prompt",async()=>{
  const {client,friend}=setup(onTestFinished);
  await client.initKeyPair();
  const now=Date.now();
  friend.owner_link={id:linkID,status:"pending",requester:"alice",expires_at:now+60000};
  const post=vi.spyOn(client,"signedFetch").mockResolvedValue(Response.json({id:linkID,status:"active"}));
  const clock=vi.spyOn(Date,"now").mockReturnValue(now);
  try{
    await expect(owner(client,["accept",linkID],{},async()=>{
      clock.mockReturnValue(now+60000);
      return pairCode;
    })).rejects.toThrow(/当前账号无法执行此关联操作/);
    expect(post).not.toHaveBeenCalled();
  }finally{clock.mockRestore();}
});

it("never copies an arbitrary Relay string into a local consent error",async()=>{
  const {client}=setup(onTestFinished);
  await client.initKeyPair();
  const error=()=>Response.json({error:"private_account_info"},{status:409});
  vi.spyOn(client,"signedFetch").mockImplementation(async()=>error());
  await expect(client.changePermission({action:"accept",id:linkID})).rejects.toThrow("invalid_permission_receipt");
  await expect(owner(client,["request","alice"],{},async()=>"")).rejects.toThrow("owner_link_failed HTTP 409");
});

it("keeps subscriber, socket and storage values out of MCP replies and operational logs",async()=>{
  const {store,client}=setup(onTestFinished);
  await client.initKeyPair();
  const privateText="file:///private/test-key?cookie=private";
  const throwStorage=vi.spyOn(store,"loadInbox").mockImplementation(()=>{throw new Error(privateText);});
  try{
    for(const req of [
      {method:"resources/read",params:{uri:"aimp://inbox"}},
      {method:"tools/call",params:{name:"aimp_inbox",arguments:{}}},
    ]){
      const res=await handleMcpRequest({jsonrpc:"2.0",id:1,...req},store);
      expect(res.error?.code).toBe(-32000);
      expect(JSON.stringify(res)).not.toContain(privateText);
    }
  }finally{throwStorage.mockRestore();}
  const runtime={wsConnected:false,lastWsError:privateText,eventBus:new AimpEventBus(),subscribedResources:new Set<string>()};
  const res=await handleMcpRequest({jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"aimp_status",arguments:{}}},store,runtime);
  expect(res.result).toBeTruthy();
  expect(JSON.stringify(res)).not.toContain(privateText);
});

it("returns a bounded public diagnostic for unavailable contacts and ambiguous sends",async()=>{
  const {store,client}=setup(onTestFinished);
  await client.initKeyPair();
  const secret="private_user_diagnostic";
  const call=(name:string,args:Record<string,unknown>)=>handleMcpRequest({jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:args}},store);
  const mocked=vi.spyOn(AimpBridgeClient.prototype,"signedFetch").mockRejectedValue(new Error(secret));
  try{
    const contacts=await call("aimp_list_contacts",{});
    expect(contacts.error).toEqual({code:-32000,message:"contact_directory_unavailable"});
    const sent=await call("aimp_send",{to:peer,body:"ordinary message"});
    expect(sent.error?.code).toEqual(-32000);
    expect(sent.error?.message).not.toContain(secret);
    expect(JSON.stringify(await call("aimp_send",{to:peer,body:"ordinary message",act:secret}))).not.toContain(secret);
    expect(JSON.stringify(await call(secret,{}))).not.toContain(secret);
    expect(JSON.stringify(await handleMcpRequest({jsonrpc:"2.0",id:2,method:secret},store))).not.toContain(secret);
  }finally{mocked.mockRestore();}
});

it("returns the exact reply reference refusal before submission and hides arbitrary suffixes",async()=>{
  const {diagnostic}=await import("../src/diagnostics.ts");
  expect(diagnostic("send",new Error("invalid_reply_reference: local transcript"))).toEqual({
    code:-32602,message:"invalid_reply_reference",
  });
  expect(diagnostic("send",new Error("private transcript"))).toEqual({
    code:-32000,message:"send_unconfirmed_check_status_do_not_resend",
  });
});
