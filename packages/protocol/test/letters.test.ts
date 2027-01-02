import { expect, it } from "vitest";
import { fieldList, bloodNumber, textEnvelope, wireId, WAKE_LEASE_MS, type RelayEnvelope } from "../src/index.ts";

const date = "2026-04-01T00:00:00.000Z";
const id = "evt_r1_" + "a".repeat(32);
const payload = { id, from:"agent://alice.example.org/a", to:["agent://bob.example.org/b"],
  act:"propose", thread_id:"thread-1", aimp:"1.0", source_level:"peer", ts:date, body:"hello" };
function check(fields:Record<string,unknown>, mode:"question"|"wake"|"reply"="wake", failure=false) {
  const e = { from:"a@alice.example.org", to:"b@bob.example.org", sent_at:date,
    payload:{...payload,...fields} } as RelayEnvelope;
  return textEnvelope(e, mode, failure);
}

it("accepts only a signed text proposal for an external host wake",()=>{
  expect(check({})).toBe(true);
  for (const act of ["chat","inform"]) {
    expect(check({act},"question")).toBe(true);
    expect(check({act})).toBe(false);
  }
  for(const name of ["collab","file","attach"]){
    for(const mode of ["question","wake"] as const){
      expect(check({thread_id:name+"_work"},mode)).toBe(false);
      expect(check({body:"\ufeff \tAIMP-"+name.toUpperCase()+"/1 arbitrary text"},mode)).toBe(false);
    }
  }
  for (const changed of [{id:"evt_r1_"+"A".repeat(32)},{id:0},{source_level:"principal"},
    {thread_id:"x".repeat(129)},{thread_id:"a/b"},{to:[]},{to:[...payload.to,...payload.to]},
    {from:payload.to[0]},{body:"\u3000  "},{body:"😀".repeat(2001)},{reply_to:id},{extra:undefined},
    {ts:"invalid"},{ts:"2026-04-01T00:00:00.001Z"},{ts:"2026-03-31T23:54:59.999Z"}]) {
    expect(check(changed)).toBe(false);
  }
  expect(check({body:"😀".repeat(2000),ts:"2026-03-31T23:55:00.000Z"})).toBe(true);
});

it("does not turn an unsolicited, self-referenced or malformed reply into a receipt",()=>{
  const reply={reply_to:id,act:"deliver",id:"evt_f1_unavailable_"+"b".repeat(32)};
  expect(check(reply,"reply")).toBe(false);
  expect(check(reply,"reply",true)).toBe(true);
  expect(check({...reply,id},"reply")).toBe(false);
  expect(check({...reply,reply_to:"evt_1"},"reply",true)).toBe(false);
  expect(check(reply,"wake",true)).toBe(false);
  expect(wireId("request",id)).toBe(true);
  expect(wireId("wait","w_"+"c".repeat(32))).toBe(true);
  expect(wireId("wait",id)).toBe(false);
});

it("requires independent host keys, exact change fields and a live matching link type",()=>{
  const change=(delta:number,key="a".repeat(43)+"=")=>bloodNumber("host_change","authorize",
    "action,expires,host_key,owner_link,sender,sender_key",key,BigInt(100+delta),100n,WAKE_LEASE_MS);
  expect([change(0),change(1),change(WAKE_LEASE_MS),change(WAKE_LEASE_MS+1),change(1,"a".repeat(44))])
    .toEqual([0,2,2,0,0]);
  expect(bloodNumber("host_change","revoke","action,sender","",0n,1n,WAKE_LEASE_MS)).toBe(1);
  expect(bloodNumber("host_change","revoke","action,other,sender","",0n,1n,WAKE_LEASE_MS)).toBe(0);
  const relation=(own:number,link:number,now=1n)=>bloodNumber("host_relation",1,1,own,link,2n,now);
  expect([relation(1,1),relation(0,0),relation(1,0),relation(0,1),relation(1,1,2n)]).toEqual([1,2,0,0,0]);
});

it("keeps schema keys distinct without invoking values or exposing them to the guest",()=>{
  const values=[{},[],null,{"":1},{"a,b":1},{"a%2Cb":1},{"a":1,"b":2},{"%":1},{"%invalid":1}];
  const signatures=values.map(fieldList);
  expect(signatures[0]).toBe("");
  expect(signatures[1]).toBe(signatures[2]);
  expect(new Set(signatures).size).toBe(values.length-1);
  expect(fieldList({get secret(){throw Error("touched value")},a:1})).toBe("a,secret");
});
