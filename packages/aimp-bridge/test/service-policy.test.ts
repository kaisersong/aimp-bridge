import {it,expect} from "vitest";
import {bloodNumber,bloodReal} from "@aimp-relay/protocol";
import {authorization} from "../src/rules.ts";
import type {FriendDirectory} from "../src/client.ts";

it("checks both directions on legacy directories and never guesses between duplicate peer rows",()=>{
  const self="receiver@bravo.aimp.example",from="sender@alpha.aimp.example";
  const id="c".repeat(32);
  const check=(friends:unknown[])=>authorization({friends} as FriendDirectory,self,from);
  for(const inbound of ["L1","L2","L3"])for(const outbound of ["L1","L2","L3"]){
    const peer={address:from,tier:outbound};
    const row={status:"active",handle:"alpha",my_exposed_agents:[{address:self,tier:inbound}],peer_exposed_agents:[peer]};
    expect(check([row])).toEqual(inbound==="L1" || outbound==="L1"?undefined:{});
    expect(check([{...row,owner_link:{status:"active",id}}])).toEqual(inbound==="L3"&&outbound==="L3"?{ownerLink:id}:undefined);
    expect(check([row,row])).toBeUndefined();
    expect(check([{...row,peer_exposed_agents:[peer,{...peer,tier:"L1"}]}])).toBeUndefined();
  }
});

it("allows retry only for the original, nonexpired, stable answer claim",()=>{
  const now=1_900_000_000_000;
  const job={current:true,nonce:"a".repeat(32),units:1,attempt:2,retryAt:now,deadline:now+2000};
  const run=(state:string,updates={},same=true)=>bloodNumber("service_resume",
    JSON.stringify({same,state,delivery:{...job,...updates}}),bloodReal(now),bloodReal(now-30),bloodReal(now+12000),bloodReal(now+8000));
  expect(run("sent")).toBe(1);
  expect(run("sent",{},false)).toBe(0);
  for(const state of ["blocked","unconfirmed","running"])expect(run(state)).toBe(0);
  for(const state of ["pending","sending"]){
    expect(run(state)).toBe(2);
    expect(run(state,{retryAt:now+1})).toBe(4);
    for(const update of [{current:false},{nonce:""},{units:0},{units:4001},{deadline:now},{attempt:-1},{retryAt:null}]){
      expect(run(state,update)).toBe(3);
    }
  }
  expect([1,2,3,4,88].map(n=>bloodNumber("service_retry",n))).toEqual([10000,20000,40000,60000,60000]);
  expect([408,425,429,500,409,400,403].map(n=>bloodNumber("service_submission",n))).toEqual([1,1,1,1,2,3,3]);
});

it("keeps joint deadlines, unavailable sync and participant failures distinct",()=>{
  const now=2_000_000_000_000;
  const step=(available:number,a:string,b:string,left=0,ttl=8000)=>
    bloodNumber("joint_progress",available,a,b,bloodReal(now),bloodReal(now+ttl),bloodReal(now+left));
  expect(step(0,"","")).toBe(5);
  expect(step(1,"result","")).toBe(1);
  expect(step(1,"","result",5000)).toBe(3510);
  expect(step(1,"result","",45)).toBe(55);
  expect(step(1,"result","result")).toBe(2);
  expect(step(1,"result","failure")).toBe(4);
  expect(step(1,"failure","result")).toBe(3);
  expect(step(1,"result","result",0,0)).toBe(6);
  expect(step(1,"result","other")).toBe(0);
  expect(step(0,"result","")).toBe(0);
});
