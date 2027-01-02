import { expect, it, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { execFile } from "node:child_process";
import {
  createSignedRelayEnvelope, generateEd25519KeyPair, parseFederatedAddress,
  toAimpAgentUri, verifyHttpRequest, type AimpEnvelope,
} from "@aimp-relay/protocol";
import { AimpBridgeClient, type FriendDirectory } from "../src/client.ts";
import { BridgeStore } from "../src/store.ts";
import { attachmentCommand } from "../src/attachment-service.ts";
import { RuleBook } from "../src/rules.ts";
import { authorizeCollab, collab, readCollabPolicy } from "../src/collab-policy.ts";

const coordinator="desk@anne.example.org", peer="analyst@bob.example.org", self="reviewer@cathy.example.org";
type Cleanup = (fn:()=>void)=>void;
const confirm=async()=>"";
async function setup(clean:Cleanup, relayUrl="https://relay.example.org") {
  const dir=mkdtempSync(join(tmpdir(),"aimp-collab-test-"));
  const store=new BridgeStore(dir);
  const cfg={address:self,handle:"cathy",agentName:"reviewer",deviceId:"receiver",relayUrl,runtime:"test"};
  const logger=vi.spyOn(console,"log").mockImplementation(()=>{});
  clean(()=>{logger.mockRestore();rmSync(dir,{recursive:true,force:true});});
  store.saveConfig(cfg);
  const client=new AimpBridgeClient(store);
  const ownKey=await client.initKeyPair();
  const since=Date.now()-10000;
  const service={address:self,revision:randomUUID(),since:new Date(since).toISOString(),until:new Date(since+600000).toISOString(),
    dist:dir,from:"",startup:"login" as const};
  const file=join(dir,"service.json");
  writeFileSync(file,JSON.stringify(service));
  const book=new RuleBook(dir,service,cfg);
  const directory:FriendDirectory={friends:[]};
  const records=new Map<string,Awaited<ReturnType<AimpBridgeClient["resolveAddress"]>>>();
  const keys=new Map<string,Awaited<ReturnType<typeof generateEd25519KeyPair>>>();
  for (const address of [coordinator,peer]) {
    const {agentName,handle}=parseFederatedAddress(address);
    const ownerLink=randomUUID().replaceAll("-","");
    await book.edit(address,async()=>({from:address,enabled:true,target:"xiaok",ownerLink,since,id:randomUUID()}));
    directory.friends.push({handle,status:"active",since:new Date(since).toISOString(),
      owner_link:{status:"active",id:ownerLink,requester:handle,expires_at:null},
      my_exposed_agents:[{agent_id:"reviewer",address:self,tier:"L3"}],
      peer_exposed_agents:[{agent_id:agentName,address,owner_handle:handle,tier:"L3"}]});
    const kp=await generateEd25519KeyPair();
    keys.set(address,kp);
    records.set(address,{address,aimp_uri:toAimpAgentUri(address),online:false,devices:[{
      device_id:randomUUID(),public_key_b64:kp.publicKeyB64,key_fingerprint:kp.keyFingerprint,runtime:"test",
    }]});
  }
  const list=vi.spyOn(client,"listFriends").mockResolvedValue(directory);
  const lookup=vi.spyOn(client,"resolveAddress").mockImplementation(async address=>records.get(address)!);
  const send=vi.spyOn(client,"sendMessage");
  const enable=()=>collab(client,["enable"],{coordinator,peer},confirm);
  const sign=(address=coordinator,extra:Partial<AimpEnvelope>={})=>{
    const kp=keys.get(address)!;
    return createSignedRelayEnvelope({from:address,to:self,senderKeyId:kp.keyFingerprint,privateKeyPkcs8B64:kp.privateKeyPkcs8B64,
      payload:{aimp:"1.0",act:"propose",source_level:"peer",from:toAimpAgentUri(address),to:[toAimpAgentUri(self)],
        id:"evt_"+randomUUID(),thread_id:"thread",ts:new Date().toISOString(),body:"example",...extra}});
  };
  return {dir,client,store,cfg,directory,records,book,enable,sign,ownKey,lookup,list,send,service,file};
}

it("is off by default and only accepts new signed, persisted group mail",async({onTestFinished})=>{
  const {client,store,dir,enable,sign,send,list}=await setup(onTestFinished);
  expect(readCollabPolicy(client)).toBeUndefined();
  expect(await authorizeCollab(client,coordinator,peer)).toBeUndefined();
  expect(list).not.toHaveBeenCalled();
  const past=await sign();
  await new Promise(resolve=>setTimeout(resolve,5));
  await enable();
  const policy=readCollabPolicy(client)!;
  expect(policy).toMatchObject({coordinator,peer,target:"xiaok"});
  expect(policy.id).toMatch(/^[a-f0-9]{32}$/);
  const file=join(dir,"collab-policy.json");
  if (process.platform!=="win32") expect(statSync(file).mode&0o777).toBe(0o600);
  expect(readFileSync(file,"utf8")).not.toContain(store.requireKeyPair().privateKeyPkcs8B64);
  expect(await authorizeCollab(client,peer,coordinator)).toBeUndefined();
  expect(await authorizeCollab(client,coordinator,peer,past)).toBeUndefined();
  const valid=await sign();
  for (const bad of [await sign(peer,{act:"request"}),await sign(peer,{source_level:"principal"}),
      await sign(peer,{payload:{}}),await sign(coordinator,{ts:new Date(0).toISOString()}),
      {...valid,payload:{...valid.payload,body:"tampered"}},{...valid,from:peer},{...valid,to:peer}]) {
    expect(await authorizeCollab(client,coordinator,peer,bad)).toBeUndefined();
  }
  expect(store.loadInbox()).toHaveLength(0);
  expect(store.loadPins()).toEqual({});
  expect(await authorizeCollab(client,coordinator,peer,valid)).toEqual(policy);
  expect(await authorizeCollab(client,coordinator,peer,valid)).toEqual(policy);
  expect(store.loadInbox()).toHaveLength(1);
  expect(await authorizeCollab(client,coordinator,peer,await sign(peer,{id:valid.payload.id}))).toBeUndefined();
  expect(await authorizeCollab(client,coordinator,peer,await sign(peer,{act:"deliver"}))).toEqual(policy);
  expect(store.loadInbox()).toHaveLength(2);
  await enable();
  expect(readCollabPolicy(client)?.id).not.toEqual(policy.id);
  expect(send).not.toHaveBeenCalled();
});

it("requires distinct exact addresses and two enabled unfiltered linked xiaok rules",async({onTestFinished})=>{
  const {client,directory,book,enable}=await setup(onTestFinished);
  const spy=vi.fn(confirm);
  for (const address of [coordinator,self,"other@bob.example.org","analyst@bob.other.org"]) {
    await expect(collab(client,["enable"],{coordinator,peer:address},spy)).rejects.toThrow();
  }
  expect(spy).not.toHaveBeenCalled();
  const friend=directory.friends[1]!;
  const active=friend.owner_link!;
  delete friend.owner_link;
  await expect(enable()).rejects.toThrow();
  friend.owner_link={...active,status:"pending",expires_at:Date.now()+10000};
  await expect(enable()).rejects.toThrow();
  friend.owner_link=active;
  const rule=book.read().find(r=>r.from===peer)!;
  for(const patch of [{enabled:false},{keyword:"select"},{target:"codex" as const},{ownerLink:undefined},{ownerLink:"same-account"}]) {
    await book.edit(peer,async()=>({...rule,...patch}));
    await expect(enable()).rejects.toThrow();
  }
  expect(readCollabPolicy(client)).toBeUndefined();
});

it("rechecks every direction, current pairing, signing device and rule generation",async({onTestFinished})=>{
  const {client,directory,records,book,enable}=await setup(onTestFinished);
  await enable();
  const check=()=>authorizeCollab(client,coordinator,peer);
  expect(await check()).toBeTruthy();
  for(const friend of directory.friends) {
    for (const acl of [friend.my_exposed_agents![0]!,friend.peer_exposed_agents![0]!]) {
      acl.tier="L2";
      expect(await check()).toBeUndefined();
      acl.tier="L3";
    }
    const old=friend.owner_link!.id;
    friend.owner_link!.id="f".repeat(32);
    expect(await check()).toBeUndefined();
    friend.owner_link!.id=old;
  }
  const devices=records.get(peer)!.devices;
  const device=devices.pop()!;
  expect(await check()).toBeUndefined();
  devices.push({...device,device_id:"replacement"});
  expect(await check()).toBeUndefined();
  devices[0]=device;
  expect(await check()).toBeTruthy();
  await book.edit(coordinator,async prior=>({...prior!,id:randomUUID()}));
  expect(readCollabPolicy(client)).toBeUndefined();
  expect(await check()).toBeUndefined();
});

it("fails closed if enrollment or service changes while authorizing, and can disable offline",async({onTestFinished})=>{
  const {client,store,cfg,file,service,enable,list}=await setup(onTestFinished);
  await expect(collab(client,["enable"],{coordinator,peer},async()=>{
    store.saveConfig({...cfg,deviceId:"swapped"});
    return "";
  })).rejects.toThrow();
  store.saveConfig(cfg);
  await enable();
  const held=readCollabPolicy(client)!;
  writeFileSync(file,JSON.stringify({...service,disabled:true}));
  expect(readCollabPolicy(client)).toBeUndefined();
  writeFileSync(file,JSON.stringify(service));
  expect(readCollabPolicy(client)).toEqual(held);
  list.mockImplementationOnce(async()=>{await collab(client,["disable"],{},confirm);return {friends:[]};});
  expect(await authorizeCollab(client,coordinator,peer)).toBeUndefined();
  expect(readCollabPolicy(client)).toBeUndefined();
});

it("CLI requires local confirmation and uses only the enrolled Relay",async({onTestFinished})=>{
  const server=createServer();
  onTestFinished(()=>{server.close();server.closeAllConnections();});
  await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
  const address=server.address();
  if (!address || typeof address==="string") throw Error();
  const relay="http://127.0.0.1:"+address.port;
  const {directory,dir,records,ownKey}=await setup(onTestFinished,relay);
  server.on("request",async(req,res)=>{
    const path=req.url!;
    if(req.method!=="GET")return res.writeHead(405).end();
    if(path==="/aimp/v1/friends"){
      const h=req.headers;
      if(!await verifyHttpRequest(ownKey.publicKeyB64,"GET",path,Number(h["x-aimp-timestamp"]),
          String(h["x-aimp-nonce"]),"",String(h["x-aimp-signature"]))) return res.writeHead(401).end();
      return res.end(JSON.stringify(directory));
    }
    const device=records.get(decodeURIComponent(path.split("/").at(-1)!));
    return device ? res.end(JSON.stringify(device)) : res.writeHead(404).end();
  });
  function cli(input:string,args:string[]){
    return new Promise<{failed:boolean;stdout:string;stderr:string}>(resolve=>{
      const child=execFile(process.execPath,["--import","tsx","src/cli.ts","collab",...args,"--data-dir",dir],
        {timeout:6000,env:{...process.env,AIMP_RELAY_URL:relay}},(err,stdout,stderr)=>resolve({failed:!!err,stdout,stderr}));
      child.stdin?.end(input);
    });
  }
  const enable=["enable","--coordinator",coordinator,"--peer",peer];
  expect((await cli("enable\n",enable)).failed).toBe(true);
  const ready=[...enable,"--confirm-stdin","true"];
  expect((await cli("enable\n",[...ready,"--peer",peer])).failed).toBe(true);
  expect((await cli("no\n",ready)).failed).toBe(true);
  const result=await cli("enable\n",ready);
  expect(result.failed,result.stderr).toBe(false);
  expect(JSON.parse(result.stdout)).toMatchObject({enabled:true,coordinator,peer,target:"xiaok"});
  expect(JSON.parse((await cli("",["status"])).stdout)).toMatchObject({enabled:true,state:"active"});
  expect(JSON.parse((await cli("disable\n",["disable","--confirm-stdin","true"])).stdout)).toMatchObject({enabled:false});
},20000);

it("file processing requires its own approval and becomes stale after a peer link or policy changes",async({onTestFinished})=>{
  const {client,enable,dir,directory,send}=await setup(onTestFinished);
  const approve=vi.fn(confirm);
  const opts={coordinator,peer,routes:"lan,tailscale,r2"};
  const auth=join(dir,"attachment-inbox","authorization.json");
  const state=async()=>{
    await attachmentCommand(client,["status"],{},approve);
    return JSON.parse(String(vi.mocked(console.log).mock.calls.at(-1)?.[0])).state;
  };
  await expect(attachmentCommand(client,["enable"],opts,approve)).rejects.toThrow();
  await enable();
  expect(await state()).toBe("disabled");
  for(const routes of ["","*","lan,lan","R2","local"]){
    await expect(attachmentCommand(client,["enable"],{...opts,routes},approve)).rejects.toThrow();
  }
  expect(approve).not.toHaveBeenCalled();
  await attachmentCommand(client,["enable"],opts,approve);
  expect(approve).toHaveBeenCalledTimes(1);
  expect(await state()).toBe("active");
  expect(JSON.parse(readFileSync(auth,"utf8")).routes).toEqual(["lan","tailscale","r2"]);
  const first=readCollabPolicy(client);
  const edge=directory.friends[0]!.my_exposed_agents![0]!;
  edge.tier="L1";
  expect(await state()).toBe("stale");
  edge.tier="L3";
  await enable();
  expect(readCollabPolicy(client)?.id).not.toBe(first!.id);
  expect(await state()).toBe("stale");
  const policy=readCollabPolicy(client);
  await attachmentCommand(client,["disable"],{},approve);
  expect(readCollabPolicy(client)).toEqual(policy);
  expect(await state()).toBe("disabled");
  expect(send).not.toHaveBeenCalled();
});

it("does not transfer file permission across a revocation during approval",async({onTestFinished})=>{
  const {client,directory,enable}=await setup(onTestFinished);
  await enable();
  const change=async()=>{delete directory.friends[0]!.owner_link;return "";};
  await expect(attachmentCommand(client,["enable"],{coordinator,peer,routes:"lan"},change)).rejects.toThrow();
  await attachmentCommand(client,["status"],{},confirm);
  expect(JSON.parse(String(vi.mocked(console.log).mock.calls.at(-1)?.[0])).state).toBe("disabled");
});

it.for(["unknown-field","lost-participants","forged-device-hash","wrong-keyword"])(
  "keeps damaged grants out of offline status and live use (%s)",async(mode,{onTestFinished})=>{
    const {dir,client,enable,list}=await setup(onTestFinished);
    await enable();
    list.mockClear();
    const file=join(dir,"collab-policy.json");
    const grant=JSON.parse(readFileSync(file,"utf8"));
    if(mode==="unknown-field")grant.extra=true;
    if(mode==="lost-participants")delete grant.participants;
    if(mode==="forged-device-hash")grant.participants=grant.id;
    if(mode==="wrong-keyword")grant.keyword=null;
    writeFileSync(file,JSON.stringify(grant));
    expect(readCollabPolicy(client)).toBeUndefined();
    expect(await authorizeCollab(client,coordinator,peer)).toBeUndefined();
    expect(list).not.toHaveBeenCalled();
  });

it("rejects a grant replaced under the same identifier during the directory read",async({onTestFinished})=>{
  const {dir,client,enable,list,directory}=await setup(onTestFinished);
  await enable();
  const file=join(dir,"collab-policy.json");
  list.mockImplementationOnce(async()=>{
    const grant=JSON.parse(readFileSync(file,"utf8"));
    writeFileSync(file,JSON.stringify({...grant,participants:"0".repeat(64)}));
    return directory;
  });
  expect(await authorizeCollab(client,coordinator,peer)).toBeUndefined();
});

it("reserves one evidence ID across both senders even when the second delivery lands during verification",async({onTestFinished})=>{
  const {client,enable,sign,store}=await setup(onTestFinished);
  await enable();
  const a=await sign(), b=await sign(peer,{id:a.payload.id});
  const receive=client.processInboundEnvelope.bind(client);
  vi.spyOn(client,"processInboundEnvelope").mockImplementationOnce(async(...args)=>{
    await receive(b,true);
    return receive(...args);
  });
  expect(await authorizeCollab(client,coordinator,peer,a)).toBeUndefined();
  expect(store.loadInbox().map(m=>m.fromAddress)).toEqual([peer]);
  expect(Object.keys(store.loadPins())).toEqual([peer]);
  expect(await authorizeCollab(client,coordinator,peer,b)).toBeTruthy();
  expect(await authorizeCollab(client,coordinator,peer,a)).toBeUndefined();
});

it("keeps the signed request fixed while looking up the collaboration directory",async({onTestFinished})=>{
  const {client,enable,sign,store,list,directory}=await setup(onTestFinished);
  await enable();
  const a=await sign(), b=await sign(peer);
  list.mockImplementationOnce(async()=>{Object.assign(a,b);return directory;});
  expect(await authorizeCollab(client,coordinator,peer,a)).toBeUndefined();
  expect(store.loadInbox()).toEqual([]);
  expect(store.loadPins()).toEqual({});
});

it("does not authorize a caller's changed payload after the original was persisted",async({onTestFinished})=>{
  const {client,enable,sign,store}=await setup(onTestFinished);
  await enable();
  const a=await sign();
  const receive=client.processInboundEnvelope.bind(client);
  vi.spyOn(client,"processInboundEnvelope").mockImplementationOnce(async(...args)=>{
    const result=await receive(...args);
    a.payload.body="different body";
    return result;
  });
  expect(await authorizeCollab(client,coordinator,peer,a)).toBeUndefined();
  expect(store.loadInbox().map(m=>m.inner.body)).toEqual(["example"]);
});

it("rejects stale grants at the end of the policy window even when the message is still live",async({onTestFinished})=>{
  const {client,enable,sign}=await setup(onTestFinished);
  await enable();
  const {inCollabScope}=await import("../src/collab-policy.ts");
  const policy=readCollabPolicy(client)!;
  const a=await sign();
  const until=Date.parse(a.sent_at)+1;
  expect(inCollabScope(a,{...policy,until},self,until-1)).toBe(true);
  expect(inCollabScope(a,{...policy,until},self,until)).toBe(false);
});

it("admits one of two simultaneous signed deliveries with a shared evidence ID",async({onTestFinished})=>{
  const {client,enable,sign,store}=await setup(onTestFinished);
  await enable();
  const a=await sign(), b=await sign(peer,{id:a.payload.id});
  const grants=await Promise.all([a,b].map(e=>authorizeCollab(client,coordinator,peer,e)));
  expect(grants.filter(Boolean)).toHaveLength(1);
  const winner=grants[0]?a:b;
  expect(store.loadInbox().map(m=>m.outer.sig)).toEqual([winner.sig]);
  expect(await authorizeCollab(client,coordinator,peer,winner)).toBeTruthy();
  expect(store.loadInbox()).toHaveLength(1);
});

it("does not act on either proof if ordinary mail for the other sender arrived after commit",async({onTestFinished})=>{
  const {client,enable,sign,store}=await setup(onTestFinished);
  await enable();
  const a=await sign(), b=await sign(peer,{id:a.payload.id});
  const receive=client.processInboundEnvelope.bind(client);
  vi.spyOn(client,"processInboundEnvelope").mockImplementationOnce(async(...args)=>{
    const first=await receive(...args);
    await receive(b,true);
    return first;
  });
  expect(await authorizeCollab(client,coordinator,peer,a)).toBeUndefined();
  expect(store.loadInbox()).toHaveLength(2);
  expect(await authorizeCollab(client,coordinator,peer,b)).toBeUndefined();
});
