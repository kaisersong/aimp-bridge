import { it, expect, vi } from "vitest";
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
import { nativeHook } from "../src/native-hook.ts";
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
  vi.spyOn(client,"signedFetch").mockResolvedValue(Response.json({error:"owner_link_unavailable"},{status:409}));
  await expect(owner(client,["request","alice"],{},async()=>"")).rejects.toThrow(/owner_link_unavailable HTTP 409.*双方都已验证邮箱/);
});

it("requires the correct account, current pending link, confirmation and unchanged enrollment",async({onTestFinished})=>{
  const {client,friend,store,cfg}=setup(onTestFinished);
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
  expect(send).toHaveBeenCalledWith("POST","/aimp/v1/owner-links",{action:"revoke",id:linkID},cfg.relayUrl);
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
  const flags={startup:"external",until:"revoked","rules-only":"true"};
  await service(client,"install",flags);
  await service(client,"status",{});
  expect(JSON.parse(log.mock.calls.at(-1)![0])).toMatchObject({startup:"external",state:"external",from:""});
  await expect(service(client,"install",{...flags,startup:"login"})).rejects.toThrow(/switching/);
  await service(client,"remove",{});
  expect(existsSync(file)).toBe(false);
});
