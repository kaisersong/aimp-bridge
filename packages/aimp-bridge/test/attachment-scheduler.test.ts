import {expect,it} from "vitest";
import {bloodNumber,bloodReal} from "@aimp-relay/protocol";

it("the live local policy binds both peers and the original time window",()=>{
  const policy={id:"a".repeat(32),coordinator:"agent@a.example",peer:"agent@b.example",since:3,until:200};
  const rule={...policy,group:policy.id,id:"f".repeat(32),since:5,routes:["lan","r2"]};
  const live=(change={},parent={},at=100)=>bloodNumber("exchange_rule",JSON.stringify({
    rule:{...rule,...change},policy:{...policy,...parent}}),bloodReal(at));
  expect(live()).toBe(1);
  expect(live({}, {}, 5)).toBe(1);
  expect(live({}, {}, 200)).toBe(0);
  for(const change of [{peer:policy.coordinator},{routes:[]},{routes:["r2","r2"]},{routes:["lan","other"]},
    {id:"bad"},{unknown:1},{until:201},{since:2},{since:150},{group:"b".repeat(32)}]){
    expect(live(change)).toBe(0);
  }
  expect(live({}, {keyword:"selected"})).toBe(0);
  expect(live({}, {id:rule.id})).toBe(0);
  expect(live({}, {coordinator:"other"})).toBe(0);
});

it("negotiation can narrow an authorized route set but cannot widen its deadline or membership",()=>{
  const check=(role:string,left:number,right:number,mode:number,requested:number,allowed:number,until=200)=>
    bloodNumber("exchange_binding",role,1,1,left,right,bloodReal(10),bloodReal(11),bloodReal(until),bloodReal(200),mode,requested,allowed);
  for(let r=0;r<=7;r++)for(let a=0;a<=7;a++){
    const all=Number(r>0&&(r&a)===r),any=Number((r&a)!==0);
    expect(check("a",0,1,0,r,a)).toBe(all);
    expect(check("b",1,0,1,r,a)).toBe(any);
    expect(check("k",1,1,1,r,a)).toBe(0);
    expect(check("a",1,0,1,r,a)).toBe(0);
    expect(check("b",0,1,0,r,a)).toBe(0);
    expect(check("a",0,1,1,r,a,201)).toBe(0);
  }
});

it("a lost write is never resent and replay must preserve the original authenticated content",()=>{
  const action=(...args:[number,number,number,number,number])=>bloodNumber("exchange_control",...args);
  expect(action(0,0,0,0,0)).toBe(2);
  expect(action(0,1,0,0,0)).toBe(0);
  expect(action(0,1,0,1,0)).toBe(1);
  expect(action(1,1,0,0,0)).toBe(2);
  expect(action(1,2,0,1,1)).toBe(2);
  expect(action(1,1,0,1,0)).toBe(0);
  expect(action(1,2,1,0,0)).toBe(0);
  const leases=(tickets:string[],shape:Record<string,string>)=>bloodNumber("exchange_grants",JSON.stringify({tickets,leases:shape}));
  const keys="ackGet,ackPut,get,put";
  expect(leases(["a-k-r2-csv"],{"a-k-r2-csv":keys})).toBe(1);
  expect(leases(["a-k-r2-csv"],{"a-k-r2-csv":"get,put"})).toBe(0);
  expect(leases(["a-k-r2-csv"],{"b-k-r2-csv":keys})).toBe(0);
  expect(leases(["x","x"],{x:keys,y:keys})).toBe(0);
  expect(leases([],{x:keys})).toBe(0);
});

it("the next exchange effect requires live authority and a recoverable phase",()=>{
  const next=(phase:string,member=1,auth=1,restore=0,listening=1,reported=0,now=100,retry=0,closed=0)=>
    bloodNumber("exchange_effect",phase,member,bloodReal(now),bloodReal(200),bloodReal(retry),closed,auth,restore,listening,reported);
  expect(next("unknown")).toBe(0);
  expect(next("summarizing")).toBe(0);
  expect(next("exchanging",1,0)).toBe(3);
  expect(next("negotiating")).toBe(4);
  expect(next("preparing",1,1,1,0)).toBe(5);
  expect(next("analyzing",1,1,2,0)).toBe(6);
  expect(next("preparing",1,1,0,0)).toBe(7);
  expect(next("preparing")).toBe(8);
  expect(next("exchanging")).toBe(9);
  expect(next("analyzing")).toBe(10);
  expect(next("confirming",1,1,0,0,1)).toBe(11);
  expect(next("summarizing",0,1,0,0,1)).toBe(12);
  for(const phase of ["negotiating","preparing","exchanging","analyzing","confirming","summarizing"]){
    expect(next(phase,0,1,0,1,0,200)).toBe(2);
    expect(next(phase,0,1,0,1,0,100,150)).toBe(1);
    expect(next(phase,0,1,0,1,0,100,0,1)).toBe(1);
  }
  for(const phase of ["completed","cancelled","failed"])expect(next(phase,0,0,0,0,0,500)).toBe(1);
});
