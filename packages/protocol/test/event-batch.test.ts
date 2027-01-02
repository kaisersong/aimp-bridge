import { it,expect } from "vitest";
import { bloodReal,bloodText } from "../src/network-core.ts";

const maximum=Number.MAX_SAFE_INTEGER;
function allocate(values:unknown[],high:number,previous:number){
  const raw=bloodText("event_batch",12288,JSON.stringify(values),bloodReal(high),bloodReal(previous));
  return raw==="!" ? null : JSON.parse(raw);
}

it("allocates in encounter order beyond both checkpoints and preserves old IDs in any order",()=>{
  expect(allocate([5,null,2,null,9],12,18)).toEqual({ids:[5,19,2,20,9],write:[1,3],checkpoint:20});
  expect(allocate([5,null,2,null,9],18,12)).toEqual({ids:[5,19,2,20,9],write:[1,3],checkpoint:20});
  expect(allocate([9,2,5],0,0)).toEqual({ids:[9,2,5],write:[],checkpoint:0});
  expect(allocate([null],0,0)).toEqual({ids:[1],write:[0],checkpoint:1});
});

it("rejects corrupt sequence numbers and impossible batches before any write",()=>{
  for(const rows of [[],[0],[1,1],[-1],[0.5],[true],["1"],[{}],[[]],[maximum+1],new Array(513).fill(null)]){
    expect(allocate(rows,0,0)).toBeNull();
  }
  expect(allocate([6,null],5,12)).toBeNull();
  expect(allocate([null,6],5,12)).toBeNull();
  for(const high of [-1,0.5,NaN,Infinity,maximum+1]){
    expect(allocate([null],high,0)).toBeNull();
    expect(allocate([null],0,high)).toBeNull();
  }
});

it("keeps the last possible 512 allocations exact and refuses a single event beyond them",()=>{
  const input=new Array(512).fill(null);
  const plan=allocate(input,maximum-512,0);
  expect(plan?.checkpoint).toBe(maximum);
  expect(plan?.ids).toEqual(Array.from({length:512},(_,i)=>maximum-511+i));
  expect(plan?.write).toEqual(input.map((_,i)=>i));
  expect(allocate(plan.ids,0,0)).toEqual({ids:plan.ids,write:[],checkpoint:0});
  expect(allocate(input,0,maximum-511)).toBeNull();
});
