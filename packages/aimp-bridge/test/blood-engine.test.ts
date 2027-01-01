import { readFileSync } from "node:fs";
import { it, expect } from "vitest";
import type { FriendDirectory } from "../src/client.ts";
import { checkedPlan, projectDirectory, verifiedModule } from "../src/blood-engine.ts";
import { proposalRoute } from "../src/preflight.ts";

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
      expect(plan).toStrictEqual(proposalRoute(data,self,peer,tier));
      expect(JSON.stringify(plan)).not.toContain("private");
      count++;
    }
  }
  expect(count).toBe(384);
  const other="next@alpha.aimp.example";
  const same = {friends:[],own_agents:[row(self,"L3"),row(other,"L3")]} as unknown as FriendDirectory;
  expect(projectDirectory(encode(same,"L2",other))).toStrictEqual(proposalRoute(same,self,other));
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
