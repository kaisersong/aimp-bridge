import { readFileSync } from "node:fs";
import { it, expect } from "vitest";
import type { FriendDirectory } from "../src/client.ts";
import { checkedPlan, verifiedModule } from "./bridge-oracle.ts";
import { projectDirectory, projectGrant, projectContacts } from "../src/blood-engine.ts";
import { proposalRoute } from "../src/preflight.ts";
import { portableRoute } from "./preflight-reference.ts";

const self = "desk@alpha.aimp.example";
const peer = "reviewer@beta.aimp.example";
const now = 1_900_000_000_000;
const row = (address: string,tier: string) => ({
  address,tier,agent_id:address.split("@")[0],owner_handle:address.split("@")[1]!.split(".")[0],
});
const encode = (data: unknown, requested = "L2", to = peer) =>
  Buffer.from(JSON.stringify({self,peer:to,requested,now,data}));

it("matches complete preflight objects across exposure, link, request, and owner states", () => {
  const levels = ["","L1","L2","L3"];
  let count=0;
  for (const outward of levels) for (const back of levels) for (const id of ["","a".repeat(32),"malformed"]) {
    for (const enabled of [false,true]) for (const pending of [false,true]) for (const tier of ["L2","L3"] as const) {
      const data = {bilateral_v1:enabled,friends:[{
        handle:"beta",status:"active",since:"2026-01-01",
        ...(id?{owner_link:{status:"active",id}}:{}),
        peer_exposed_agents:outward?[row(peer,outward)]:[],
        my_exposed_agents:back?[row(self,back)]:[],
        ...(pending?{permission_requests:[{agent_id:"desk",owner_handle:"alpha",reason:"private",status:"pending",expires_at:8e12}]}:{}),
      }]} as unknown as FriendDirectory;
      const plan=projectDirectory(encode(data,tier));
      expect(plan).toStrictEqual(portableRoute(data,self,peer,tier,now));
      expect(plan).toStrictEqual(proposalRoute(data,self,peer,tier));
      expect(JSON.stringify(plan)).not.toContain("private");
      count++;
    }
  }
  expect(count).toBe(384);
  const other="next@alpha.aimp.example";
  const same = {friends:[],own_agents:[row(self,"L3"),row(other,"L3")]} as unknown as FriendDirectory;
  expect(projectDirectory(encode(same,"L2",other))).toStrictEqual(portableRoute(same,self,other,undefined,now));
});

it("rejects malformed frames, corrupted modules and disagreements without authorizing", () => {
  for (const frame of [Buffer.alloc(0),Buffer.alloc(1048577),Buffer.from([123,0xff,125]),
    Buffer.from('{"self":1,"se\\u006cf":2}'),Buffer.from('{"a":1}{"b":2}'),
    Buffer.from('{"a":'+'['.repeat(34)+'0'+']'.repeat(34)+'}')]) {
    expect(()=>projectDirectory(frame)).toThrow();
  }
  const binary=readFileSync(new URL("../blood/bridge.wasm",import.meta.url));
  binary[0]=1;
  expect(()=>verifiedModule(binary)).toThrow(/integrity/);
  expect(()=>checkedPlan({friends:[]},self,peer,"L2",now,{proposal_round_trip:true})).toThrow(/mismatch/);
  expect(projectDirectory(encode({friends:[]}))).toMatchObject({proposal_round_trip:false,outbound:"unavailable"});
});

it("uses the same directory facts for chat, proposal, links, the list and the smaller native subset",()=>{
  const directory=(out:string,back:string,id?:string)=>({friends:[{
    handle:"beta",since:"",status:"active",
    ...(id?{owner_link:{id,status:"active"}}:{}),peer_exposed_agents:[row(peer,out)],my_exposed_agents:[row(self,back)]
  }]}) as unknown as FriendDirectory;
  const binary=readFileSync(new URL("../blood/bridge.wasm",import.meta.url));
  const subset=verifiedModule(binary);
  for(const out of ["L1","L2","L3"])for(const back of ["L1","L2","L3"])for(const link of ["","f".repeat(32),"invalid"]){
    const data=directory(out,back,link);
    const expected=link ? (out==="L3" && back==="L3" && link.length===32 ? "link:"+link : undefined) : "peer";
    expect(projectGrant(data,self,peer,false)).toBe(expected);
    expect(projectGrant(data,self,peer,true)).toBe(out==="L1" || back==="L1" ? undefined : expected);
    const contact=projectContacts(data,self);
    expect(contact.own).toBe(false);
    expect(contact.rows[0]?.[0]).toBe(peer);
    const frame=encode(data);
    const vm=new WebAssembly.Instance(subset).exports as unknown as {
      memory: WebAssembly.Memory; __wasm_call_ctors(): void; blood_alloc(n:number,align:number):number;
      aimp_plan(p:number,n:number,out:number,cap:number):number;
    };
    vm.__wasm_call_ctors();
    const ptr=vm.blood_alloc(frame.length,16),dst=vm.blood_alloc(4096,16);
    new Uint8Array(vm.memory.buffer,ptr,frame.length).set(frame);
    const bytes=vm.aimp_plan(ptr,frame.length,dst,4096);
    const actual=JSON.parse(new TextDecoder().decode(new Uint8Array(vm.memory.buffer,dst,bytes)));
    expect(actual).toStrictEqual(projectDirectory(frame));
    expect(contact.rows[0]?.[2]).toStrictEqual(actual);
  }
  const repeated=directory("L3","L3","f".repeat(32));
  repeated.friends.push({...repeated.friends[0]!,handle:"BETA"});
  expect(projectGrant(repeated,self,peer,false)).toBeUndefined();
  expect(projectContacts(repeated,self).rows).toEqual([[peer,0,{outbound:"unknown",next:"check_enrollment",proposal_round_trip:false}]]);
  const alias=directory("L3","L3");
  alias.friends[0]!.peer_exposed_agents![0]!.address=peer.toUpperCase();
  expect(projectGrant(alias,self,peer,true)).toBeUndefined();
  const conflicting=directory("L2","L2");
  conflicting.own_agents=[{agent_id:"desk",address:self,tier:"L3"},{agent_id:"next",address:"next@alpha.aimp.example",tier:"L3"},
    {agent_id:"next",address:"other@alpha.aimp.example",tier:"L3"}];
  expect(projectGrant(conflicting,self,"next@alpha.aimp.example",true)).toBeUndefined();
});

it("projects many contacts once without a 4096-byte result truncation or secret text",()=>{
  const data={friends:Array.from({length:80},(_,index)=>{
    const handle="peer"+index,address="desk@"+handle+".aimp.example";
    return {handle,status:"active",since:"private",peer_exposed_agents:[row(address,"L2")],my_exposed_agents:[row(self,"L2")]};
  })} as unknown as FriendDirectory;
  const {rows}=projectContacts(data,self);
  expect(rows.length).toBe(80);
  expect(rows[79]?.[0]).toBe("desk@peer79.aimp.example");
  expect(JSON.stringify(rows)).not.toContain("private");
});
