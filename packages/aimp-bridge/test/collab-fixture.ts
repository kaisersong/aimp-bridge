import { expect, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomUUID } from "node:crypto";
import { toAimpAgentUri, type RelayEnvelope } from "@aimp-relay/protocol";
import { BridgeStore } from "../src/store.ts";
import { AimpBridgeClient, type FriendDirectory } from "../src/client.ts";
import { AutoReply } from "../src/auto-reply.ts";
import { collab } from "../src/collab-policy.ts";
import { RuleBook } from "../src/rules.ts";
import type { CollaborationTurn } from "../src/collaboration.ts";

const coordination="lead@owner.example.org";
const alice="desk@alice.example.org";
const bob="desk@bob.example.org";
const prefix="AIMP-COLLAB/1\n";
const run="a1234567".repeat(4);
const thread="collab_"+run+"_";
const body=(env:RelayEnvelope)=>JSON.parse(env.payload.body.slice(prefix.length));
const id=()=>randomUUID().replaceAll("-","");
type Cleanup=(fn:()=>void)=>void;

// Use actual signed envelopes, enrollment stores, directory grants, rule books,
// local pins, and restarted receivers. Only the network and Agent are fixtures.
export async function setup(clean:Cleanup,extra:string[]=[]) {
  const root=mkdtempSync(join(tmpdir(),"aimp-group-"));
  clean(()=>rmSync(root,{recursive:true,force:true}));
  const out=vi.spyOn(console,"log").mockImplementation(()=>{});
  clean(()=>out.mockRestore());
  const addresses=[coordination,alice,bob,...extra];
  const clients=new Map<string,AimpBridgeClient>();
  const sent:RelayEnvelope[]=[];
  const pending=new Map<string,RelayEnvelope[]>();
  for (const address of addresses) {
    const store=new BridgeStore(join(root,address));
    store.saveConfig({address,agentName:address.split("@")[0]!,handle:address.split("@")[1]!.split(".")[0]!,
      deviceId:id(),relayUrl:"https://relay.example.org",runtime:"test"});
    const client=new AimpBridgeClient(store);
    clients.set(address,client);
    pending.set(address,[]);
    await client.initKeyPair();
    vi.spyOn(client,"signedFetch").mockImplementation(async(method,path,payload)=>{
      expect(method).toBe("POST");
      expect(path).toBe("/aimp/v1/messages");
      const env=payload as RelayEnvelope;
      const mid="msg_"+Date.now()+"_"+id();
      const stamped={...env,id:mid};
      sent.push(stamped);
      pending.get(stamped.to)!.push(stamped);
      return Response.json({id:mid,status:"waiting",effective_tier:"L3"},{status:202});
    });
    vi.spyOn(client,"resolveAddress").mockImplementation(async target=>{
      const store=clients.get(target)!.store;
      const key=store.requireKeyPair();
      return {address:target,aimp_uri:toAimpAgentUri(target),online:true,devices:[{
        device_id:store.requireConfig().deviceId,key_fingerprint:key.keyFingerprint,public_key_b64:key.publicKeyB64,runtime:"test",
      }]};
    });
    vi.spyOn(client,"getPendingMessages").mockImplementation(async()=>({
      messages:pending.get(address)!.map(e=>({envelope:e,id:e.id!,status:"waiting" as const})),
    }));
    vi.spyOn(client,"ackPendingMessages").mockImplementation(async ids=>{
      pending.set(address,pending.get(address)!.filter(e=>!ids.includes(e.id!)));
      return {acked:ids.length};
    });
  }
  async function receiver(address:string,partner:string) {
    const client=clients.get(address)!;
    const {store}=client;
    const cfg=store.requireConfig();
    const policy={address,revision:id(),from:"",since:new Date(Date.now()-30000).toISOString(),
      until:new Date(Date.now()+3600000).toISOString(),startup:"login" as const,dist:root};
    writeFileSync(join(store.dataDir,"service.json"),JSON.stringify(policy));
    const book=new RuleBook(store.dataDir,policy,cfg);
    const dir:FriendDirectory={friends:[]};
    for(const from of [coordination,partner]){
      const other=clients.get(from)!.store.requireConfig();
      const handle=other.handle, ownerLink=id();
      dir.friends.push({handle,status:"active",since:"2025-01-01T00:00:00Z",
        my_exposed_agents:[{agent_id:cfg.agentName,address,tier:"L3"}],
        peer_exposed_agents:[{agent_id:other.agentName,address:from,owner_handle:handle,tier:"L3"}],
        owner_link:{id:ownerLink,status:"active",requester:handle,expires_at:null},
      });
      await book.edit(from,async()=>({from,ownerLink,since:Date.now()-10000,id:id(),enabled:true,target:"xiaok"}));
    }
    vi.spyOn(client,"listFriends").mockResolvedValue(dir);
    await collab(client,["enable"],{coordinator:coordination,peer:partner},async()=>"");
    const turn=vi.fn<CollaborationTurn>(async(prompt:string)=>{
      if(prompt.includes("评审伙伴"))return "来自"+cfg.handle+"的评语：“"+(address===alice?"bob":"alice")+" 的初稿”需补充第二阶段的需求数量及其来源。";
      if(prompt.includes("根据伙伴"))return cfg.handle+" 的修订稿，已补充数量。";
      return cfg.handle+" 的初稿";
    });
    const worker=()=>new AutoReply(client,{from:"",since:Date.parse(policy.since),until:Date.parse(policy.until)},
      turn,()=>true,()=>book.read());
    return {client,turn,dir,book,worker,path:(step:string)=>join(store.dataDir,"collaboration",run+"."+step+".json")};
  }
  const a=await receiver(alice,bob), b=await receiver(bob,alice);
  const until=Date.now()+1800000;
  function assign(slot:"a"|"b",extras:object={},suffix:string=slot) {
    const obj={id:run,kind:"assign",slot,peer:slot==="a"?bob:alice,goal:"计算累计需求",task:"负责"+slot,until,...extras};
    return clients.get(coordination)!.sendMessage(slot==="a"?alice:bob,prefix+JSON.stringify(obj),{act:"propose",threadId:thread+suffix});
  }
  const events=()=>out.mock.calls.map(([s])=>JSON.parse(String(s)));
  return {a,b,assign,sent,pending,events,clients,leader:clients.get(coordination)!,until};
}

export { coordination, alice, bob, prefix, run, thread, body, id };
