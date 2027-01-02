import {it,expect} from "vitest";
import {bloodNumber,bloodReal,bloodText} from "../src/network-core.ts";

it("authorizes only the original inviter and an unexpired, single-use invitation",()=>{
  const change=(act:string,state:string,issuer=0,end=5)=>bloodNumber("friend_transition",act,state,issuer,bloodReal(end),bloodReal(5));
  expect([change("accept","pending"),change("accept","accepted"),change("accept","pending",0,4),change("accept","pending",1)]).toEqual([1,3,4,5]);
  expect([change("confirm","pending_inviter_confirm",1),change("confirm","active"),change("confirm","removed"),
    change("confirm","pending_inviter_confirm")]).toEqual([1,2,3,6]);
  expect(change("agents","pending_inviter_confirm")).toBe(1);
  expect(change("permissions","pending_inviter_confirm")).toBe(0);
});

it("deduplicates initial grants, rejects upgrades and reports the position of the first inactive agent",()=>{
  const allow=(...entries:unknown[])=>bloodText("friend_acl",512,JSON.stringify({entries,owned:["desk","helper"]}));
  const desk={id:"desk",tier:"L1"};
  expect(allow(desk,desk,{...desk,id:"helper"})).toBe('["desk","helper"]');
  expect(allow(desk,{id:"away",tier:"L1"})).toBe("unknown_or_inactive_agent:1");
  expect(allow(null)).toBe("invalid_allowed_agent_entry");
  expect(allow({...desk,tier:"L2"})).toBe("permission_request_required");
  expect(allow({...desk,tier:null})).toBe("invalid_permission_tier");
  expect(bloodNumber("friend_tier","L1",new Uint8Array([1,3]))).toBe(3);
  expect(bloodNumber("friend_tier","L1",new Uint8Array([1]))).toBe(1);
  expect(bloodNumber("friend_tier","",new Uint8Array())).toBe(2);
});

it("projects both directions without promoting pending links or other accounts",()=>{
  const view=(side:number,status:string,link:string,exists=1)=>bloodNumber("contact_view",side,status,link,exists,1,2);
  expect(view(1,"active","pending")).toBe(1 | (2<<2) | (1<<4) | 64 | 128 | 256);
  expect(view(2,"active","active")).toBe(2 | (3<<2) | (3<<4) | 64 | 256);
  expect(view(2,"pending_inviter_confirm","active")).toBe(2 | (1<<2) | (2<<4));
  expect(view(2,"active","active",0)).toBe(2 | (1<<2) | (2<<4) | 64 | 128);
  for (const side of [0,3]) expect(view(side,"active","active")).toBe(0);
  expect(view(1,"removed","active")).toBe(0);
  expect(bloodNumber("contact_view",1,"active","",0,9,0)).toBe(1 | (1<<2) | (1<<4) | 64 | 128);
});

it("limits inventory pages to whole agents and separates unknown state from offline",()=>{
  const page=(n:number)=>bloodNumber("agent_page",bloodReal(n));
  for (const n of [0,1,21,Number.MAX_SAFE_INTEGER]) expect(page(n)).toBe(20);
  for (const n of [-1,0.5,NaN,Infinity,Number.MAX_SAFE_INTEGER+1]) expect(page(n)).toBe(0);
  const show=(n:number,count:number,known=1)=>bloodNumber("agent_presence",known,n,count);
  expect([show(1,0,0),show(1,0),show(2,1),show(2,2),show(2,3)]).toEqual([0,1,2,2,0]);
  const paused=(n:number,count:number)=>bloodNumber("turn_paused",n,count);
  expect([paused(0,14),paused(0,15),paused(1,0)]).toEqual([0,1,1]);
});

it("orders the same pair in either direction and narrows an explicit legacy reduction",()=>{
  const names=["a","aa","a-b","a0","b1","z","x".repeat(63)];
  for (const a of names) for (const b of names) {
    const order=bloodNumber("friend_order",a,b);
    expect(order).toBe(a===b ? 0 : a<b ? 1 : 2);
    const pair:[string,string]=[a,b];
    expect(bloodNumber("friend_side",a,...pair.sort())).toBe(order);
    expect(bloodNumber("friend_side","other",a,b)).toBe(0);
  }
  const lower=(tier:string,specified:number,agent:string)=>bloodNumber("friend_lower",tier,specified,agent);
  expect([lower("L1",0,""),lower("L1",1,""),lower("L1",1,"desk"),lower("L1",0,"desk"),
    lower("L2",0,""),lower("L3",1,"desk"),lower("L1",1,"?")]).toEqual([1,0,2,0,3,3,0]);
  expect(["active","pending_inviter_confirm","removed","missing"].map(state=>
    bloodNumber("friend_transition","remove",state,0,bloodReal(0),bloodReal(0)))).toEqual([1,1,0,0]);
  expect(["owner","directed","bilateral","bad"].map(mode=>bloodNumber("friend_window",mode)))
    .toEqual([600000,86400000,86400000,0]);
});

it("does not accept a second inviter, a pre-revocation link or an ambiguous confirmation",()=>{
  const link=(status:string,issued:number,changed=10)=>bloodNumber("friend_connect",Number(!!status),status,
    bloodReal(issued),bloodReal(changed));
  expect(link("",0)).toBe(1);
  expect(link("removed",11)).toBe(2);
  for(const status of ["active","pending_inviter_confirm"])expect(link(status,11)).toBe(3);
  for(const status of ["blocked","pending"]){
    expect(link(status,11)).toBe(0);
  }
  for(const n of [NaN,0,9,10])expect(link("removed",n)).toBe(0);
  expect(link("removed",20,NaN)).toBe(0);
  const lookup=(handle:string,address:string)=>bloodText("friend_target",64,handle,address,"example.test");
  expect(lookup("","")).toBe("!");
  expect(lookup(" Desk ","")).toBe("desk");
  expect(lookup("","agent@desk.example.test")).toBe("desk");
  expect(lookup("desk","AGENT@DESK.EXAMPLE.TEST")).toBe("desk");
  for(const address of ["agent@other.example.test","agent@desk.elsewhere.test","missing-domain"]){
    expect(lookup("desk",address)).toBe("?");
  }
});
it("distinguishes omitted, replaced, patched and explicitly empty permissions",()=>{
  for(const [kind,steps] of [["accept",2],["confirm",1],["PUT",1],["PATCH",1]] as const){
    const select=(n:number)=>bloodNumber("friend_batch",kind,steps,Number(n>=0),Math.max(0,n));
    expect(select(-1)).toBe(kind==="PUT" || kind==="PATCH"?0:8);
    expect(select(0)).toBe(kind==="PATCH"?8:2);
    expect(select(2)).toBe(kind==="PATCH"?5:7);
    expect(bloodNumber("friend_batch",kind,0,1,2)).toBe(0);
    for(const changes of [0,1])for(const inserted of [0,1,2])for(const granted of [0,1,2])
      expect(bloodNumber("friend_applied",select(2),changes,2,inserted,granted))
        .toBe(Number(changes===1 && inserted===2 && granted===2));
  }
});

it("restricts invitation receipts and expiry to the original active pair",()=>{
  const read=(actor:string,status="accepted",pair="active",peer="bob",until=10)=>
    bloodNumber("invite_view",status,pair,actor,"alice",peer,bloodReal(until),bloodReal(10),bloodReal(0),0);
  expect(read("alice","pending","","")).toBe(2);
  expect(read("bob","pending","","")).toBe(0);
  expect(read("bob","pending","active","bob")).toBe(0);
  for(const pair of ["pending_inviter_confirm","active"]){
    expect(read("alice","accepted",pair)).toBe(3);
    expect(read("bob","accepted",pair)).toBe(4);
    expect(read("charlie","accepted",pair)).toBe(0);
  }
  expect(read("charlie","accepted","active","bob",1)).toBe(0);
  expect(read("alice","accepted","active","bob",9)).toBe(1);
  expect(read("bob","accepted","active","bob",NaN)).toBe(0);
  for(const pair of ["","removed","revoked"])expect(read("alice","accepted",pair)).toBe(0);
  for(const peer of ["","alice","bob/"])expect(read("alice","accepted","active",peer)).toBe(0);
});

it("elevates only an existing exposure on a current owner link",()=>{
  for(const role of [1,2]) for(const active of [0,1]) for(const link of ["","active","pending","invalid"]){
    const view=bloodNumber("contact_view",role,active?"active":"pending_inviter_confirm",link,1,3,3);
    for(const tier of [1,2,3])expect(bloodNumber("contact_grant",view,tier))
      .toBe(active && link==="active"?3:tier);
  }
});

it("binds invitation status to one epoch without sharing any bearer token",()=>{
  expect(bloodText("invite_format",64)).toEqual("frd_:48:0123456789abcdef");
  const read=(issued:number,competing:number,until=10)=>
    bloodNumber("invite_view","accepted","active","alice","alice","bob",
      bloodReal(until),bloodReal(10),bloodReal(issued),competing);
  expect(read(1,0)).toBe(3);
  for(const n of [1,2])for(const until of [9,10])expect(read(1,n,until)).toBe(0);
  for(const value of [-1,1.5,11,NaN,Infinity])expect(read(value,0)).toBe(0);
  for(const value of [-1,1.5,NaN,Infinity])expect(bloodNumber("invite_time",bloodReal(value),bloodReal(1))).toBe(0);
});
