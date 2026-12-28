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
