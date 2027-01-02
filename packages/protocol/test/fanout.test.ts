import { inspectControl } from "../src/control.ts";
import { expect, it } from "vitest";
import { bloodNumber, bloodText, bloodReal } from "../src/network-core.ts";

it("bounds history to the membership, preserves from_seq inclusion and reports actual holes",()=>{
  const range = (inc:number,start:bigint,last:bigint,first:bigint,limit=100) =>
    bloodText("group_range",64,inc,start,last,limit,10n,30n,first);
  expect(range(1,2n,35n,11n)).toBe("10,30,100,0");
  expect(range(1,12n,26n,11n)).toBe("11,26,100,0");
  expect(range(0,12n,25n,14n,300)).toBe("12,25,200,1");
  expect(range(0,0n,1n,0n,0)).toBe("10,1,1,0");
  const check=(seq:bigint,active=1,same=1,mode=1,pause=0)=>
    bloodNumber("group_member",seq,10n,30n,active,same,mode,pause);
  expect([check(10n),check(11n),check(30n),check(31n),check(12n,0),check(12n,1,0),
    check(12n,1,1,0),check(12n,1,1,1,1)]).toEqual([3,1,1,3,2,2,4,5]);
});

it("allows only the documented operations for an owner on a frozen group",()=>{
  for (const route of ["group.settings","group.invite","group.kick","group.brake","group.traces","group.dissolve"]){
    expect(bloodNumber("group_access",route,"active",0)).toBe(0);
    expect(bloodNumber("group_access",route,"active",1)).toBe(1);
    expect(bloodNumber("group_access",route,"frozen",1)).toBe(Number(["group.traces","group.dissolve"].includes(route)));
    expect(bloodNumber("group_access",route,"dissolved",1)).toBe(0);
  }
  for (const op of ["group.send","group.pull","group.grant","outbox","group.roster"]) {
    expect(bloodNumber("group_access",op,"frozen",1)).toBe(0);
    expect(bloodNumber("group_access",op,"active",0)).toBe(1);
  }
  expect(bloodNumber("group_access","unknown","active",1)).toBe(0);
});

it("bounds retries independently of recipient count and separates per-agent and group brakes",()=>{
  const budget=(n:number,used:number)=>bloodNumber("group_budget",1,n,20,used);
  expect([budget(19,4),budget(19,5),budget(20,5)]).toEqual([1,3,2]);
  expect([0,1,28,29,1000,0xffffffff].map(n=>bloodNumber("fanout_retry",1,1,n)))
    .toEqual([2000,4000,58000,60000,60000,60000]);
  expect([0,1].map(n=>bloodNumber("fanout_retry",0,n,8))).toEqual([0,1]);
  expect([4,5].map(n=>bloodNumber("recipient_retry",n))).toEqual([1,2]);
  expect([0,1,120,121].map(n=>bloodNumber("group_setting",1,n,0))).toEqual([30,1,120,30]);
  expect([0,1,100,101].map(n=>bloodNumber("group_setting",0,n,10))).toEqual([10,1,100,10]);
});

it("keeps group control admission bound to the raw JSON and explicit selection",()=>{
  const deny=(kind:Parameters<typeof inspectControl>[0],text:string,error:string)=>
    expect(inspectControl(kind,text)).toMatchObject({ok:false,error});
  deny("group.leave",'{"membership_ids":[]}',"acl_denied");
  deny("group.leave",'{"membership_id":"m1"}',"acl_denied");
  deny("group.leave",'{"membership_ids":["m1",null]}',"acl_denied");
  deny("group.leave",'{"membership_ids":["m1"],"other":0}',"acl_denied");
  deny("group.send",'{"envelope":{},"sender":true}',"invalid_json");
  deny("group.send",String.raw`{"envelope":{"body":"X","\u0062ody":"Y"}}`,"duplicate_json_keys");
  deny("group.accept",'{"invite_id":[]}',"invalid_json");
  deny("group.grant",'{"group_seq":0}',"invalid_group_seq");
  deny("group.ack_pending",'{"seqs":[1,1.1]}',"invalid_seqs");
  deny("group.ack_pending",JSON.stringify({seqs:Array(1001).fill(1)}),"invalid_seqs");
  deny("group.cursor",'{"acked_seq":9007199254740992}',"invalid_acked_seq");
  expect(inspectControl("group.cursor",'{"acked_seq":0}')).toMatchObject({ok:true});
  expect(inspectControl("group.ack_pending",'{"seqs":[1.0,2e1]}')).toMatchObject({ok:true});
  expect(inspectControl("group.leave","{}")).toMatchObject({ok:true});
});

it("keeps group receipts within the active generation and never revives expired deliveries",()=>{
  const cursor=(n:bigint,current=1,state="active")=>bloodNumber("group_cursor",current,state,n,20n,25n);
  expect([cursor(19n),cursor(20n),cursor(25n),cursor(26n),cursor(21n,0),cursor(21n,1,"dissolved")])
    .toEqual([3,1,1,3,2,0]);
  const queue=(n:bigint,prior=0,expires=90,same=1)=>bloodNumber("group_queue",n,20n,prior,same,bloodReal(expires),bloodReal(40));
  expect(queue(21n,1,90,0)).toBe(3);
  expect([queue(20n),queue(21n),queue(21n,1),queue(21n,2),queue(21n,1,40)]).toEqual([0,1,2,0,0]);
});

it("refuses a partial leave when even one selected membership is missing",()=>{
  const select=(filter:unknown)=>bloodText("group_selection",128,2,0,JSON.stringify({rows:["a","c"],filter}));
  expect(select(["a","missing"])).toBe("denied");
  expect(select(["c","c"])).toBe("[1]");
  expect(select([])).toBe("[0,1]");
});

it("never falls back from a missing device to owner visibility",()=>{
  expect(bloodNumber("group_audience","device",0)).toBe(0);
  expect(bloodNumber("group_overview",1,"active",1,0,0,"")).toBe(0);
  expect(bloodNumber("group_overview",1,"active",0,1,1,"mention_only")).toBe(7);
  expect(bloodNumber("group_overview",2,"frozen",1,0,0,"")).toBe(1);
  expect(bloodNumber("group_overview",2,"frozen",0,0,0,"")).toBe(0);
});

it("only proposes a sequence for fresh commits and checks replays before quota",()=>{
  const decide=(state="active",replay=0,total=1,actor=2,attempt=0,live=1)=>
    bloodText("group_commit",32,state,replay,42n,5n,total,20,actor,attempt,live);
  expect(decide()).toBe("43");
  expect(decide("frozen",1)).toBe("denied");
  expect(decide("active",1,20,5,8,0)).toBe("replay");
  expect(decide("active",2,20)).toBe("conflict");
  expect(decide("active",0,20)).toBe("limited");
  expect(decide("active",0,1,5)).toBe("limited");
  expect(decide("active",0,1,2,8)).toBe("busy");
  expect(decide("active",0,1,2,1,0)).toBe("expired");
  expect(bloodText("group_commit",32,"active",0,9007199254740991n,1n,0,1,0,0,1)).toBe("busy");
});

it("consumes only a contiguous safe-integer prefix of bounded big-endian sequence rows", () => {
  const run = (start:bigint, ...seq:bigint[]) => {
    const bytes = new Uint8Array(seq.length * 8);
    seq.forEach((n,i) => new DataView(bytes.buffer).setBigUint64(i * 8,n));
    return bloodNumber("group_run",start,bytes);
  };
  const max=BigInt(Number.MAX_SAFE_INTEGER);
  expect(run(40n,41n,42n,44n,45n)).toBe(3);
  expect(run(40n,42n)).toBe(1);
  expect(run(0n)).toBe(1);
  expect(run(max-1n,max)).toBe(2);
  expect(run(max,max+1n)).toBe(0);
  expect(run(2n,3n,3n)).toBe(0);
  expect(bloodNumber("group_run",0n,new Uint8Array(3))).toBe(0);
  expect(bloodNumber("group_run",0n,new Uint8Array(8200))).toBe(0);
});

it("bounds a one-shot local wake grant by issue time, mode, budget and sender rate", () => {
  const now = 1_700_000_000_000n;
  const check = (at: bigint, op="auto_wake", mode="mention_only", budget="ok", count=0) =>
    bloodNumber("group_guard",op,"active",mode,budget,0,1,count,now,at);
  expect([check(now),check(now-599_999n),check(now-600_000n),check(0n),check(now+1n)]).toEqual([1,1,8,8,8]);
  expect(check(now,"owner_explicit","silent")).toBe(1);
  expect(check(now,"auto_wake","silent")).toBe(4);
  expect(check(now,"unknown")).not.toBe(1);
  expect(check(now,"auto_wake","mention_only","braked")).toBe(5);
  expect(check(now,"auto_wake","mention_only","exhausted")).toBe(6);
  expect(check(now,"auto_wake","mention_only","ok",5)).toBe(10);
  expect(check(now,"wake","mention_only","ok",5)).toBe(9);
});

it("recognizes even a completely expired prefix and terminates a stalled pull", () => {
  expect(bloodText("group_range",64,1,1n,4n,20,0n,4n,0n)).toBe("0,4,20,1");
  expect(bloodText("group_range",64,1,1n,4n,20,0n,4n,3n)).toBe("0,4,20,1");
  expect(bloodText("group_range",64,1,1n,4n,20,4n,4n,0n)).toBe("4,4,20,0");
  expect(bloodNumber("group_sync",3n,6n,4n,1,1,0,0)).toBe(2);
  expect(bloodNumber("group_sync",3n,6n,4n,1,0,0,3)).toBe(0);
  expect(bloodNumber("group_sync",3n,6n,0n,1,1,1,0)).toBe(3);
});

it("preserves the requested order and rejects ambiguous or misbound group devices",()=>{
  const names=(wanted:unknown)=>bloodText("group_claimants",8192,JSON.stringify({wanted}));
  expect(names(["  Dev　","qa","DEV"])).toBe('["dev","qa"]');
  expect(names(Array(1000).fill("qa"))).toBe('["qa"]');
  for(const bad of [[null],["dev","admin"],["bad.wire"],Array.from({length:101},(_,i)=>"agent"+i)]){
    expect(names(bad)).toBe("[]");
  }
  const dev={agent_id:"dev",address:"dev@alice.aimp.example"};
  const qa={agent_id:"qa",address:"qa@alice.aimp.example"};
  const select=(active:unknown[],wanted=["dev","qa"])=>bloodText("group_devices",2048,
    JSON.stringify({wanted,active,owner:"alice",domain:"aimp.example"}));
  expect(select([qa,dev])).toBe("[1,0]");
  for(const row of [qa,{...dev,agent_id:"qa"},{...dev,address:"dev@bob.aimp.example"},
    {...dev,address:"dev@alice.remote.example"},{...dev,address:"qa@alice.aimp.example"}]){
    expect(select([qa,row])).toBe("[]");
  }
  expect(select([dev,qa],["dev","dev"])).toBe("[]");
});

it("binds group governance to the observed owner revision without rejecting existing clients",()=>{
  for (const route of ["group.settings","group.brake"] as const){
    const decide=(seen:number,supplied=1,owner=1,state="active")=>bloodNumber("group_govern",
      route,state,owner,supplied,bloodReal(seen),bloodReal(5));
    const plan=route==="group.settings"?1:2;
    expect([decide(5),decide(4),decide(0,0),decide(5,1,0),decide(5,1,1,"dissolved")]).toEqual([plan,3,plan,0,0]);
    expect(inspectControl(route,"{}").ok).toBe(true);
  }
  expect(inspectControl("group.brake",'{"brake_epoch":0}').ok).toBe(true);
  for(const raw of ['{"brake_epoch":-1}','{"brake":0}','{"brake_epoch":5,"brake_epoch":6}']){
    expect(inspectControl("group.brake",raw).ok).toBe(false);
  }
  expect(inspectControl("group.settings",'{"policy_version":0}').ok).toBe(false);
});

it("never projects a storage or mailbox failure as delivered",()=>{
  const source=(active=1,exists=1,bound=1,expiry=20)=>bloodText("fanout_source",64,active,exists,bound,bloodReal(expiry),bloodReal(10));
  expect(source()).toBe("dispatch");
  expect(source(1,1,1,10)).toBe("canceled,revoked,");
  expect(source(1,1,1,NaN)).toBe("dlq,dlq,invalid_group_message");
  expect(source(1,0)).toBe("dlq,dlq,missing_message");
  expect(source(1,1,0)).toBe("dlq,dlq,invalid_group_message");
  expect(source(0,0)).toBe("canceled,revoked,");
  const effect=(ok:number,err:string,n=0,eligible=1)=>bloodText("fanout_effect",64,eligible,ok,err,n);
  expect(effect(1,"")).toBe("delivered,1,");
  expect(effect(0,"group_delivery_conflict")).toBe("dlq,1,group_delivery_conflict");
  expect(effect(1,"",3,0)).toBe("revoked,0,");
  expect(effect(0,"retired_group_message")).toBe("revoked,0,");
  expect(effect(0,"group_mailbox_full",3)).toBe("pending,1,group_mailbox_full");
  expect(effect(0,"private",4)).toBe("dlq,1,deliver_failed");
  expect(effect(0,"private",0xffffffff)).toBe("dlq,1,deliver_failed");
  expect(bloodText("fanout_settle",64,1,1,1)).toBe("pending,2000");
  expect(bloodText("fanout_settle",64,0,1,2)).toBe("dlq,0");
  expect(bloodText("fanout_settle",64,0,0,1)).toBe("completed,0");
});

it("requires a verified recipient and preserves budget precedence on a grant replay",()=>{
  const plan=(change:Record<string,number>={})=>{
    const x={current:1,eligibility:1,found:1,expires:100,proof:1,recipient:1,mentioned:1,duplicate:0,total:0,cap:1,used:0,tries:0,...change};
    return bloodText("group_grant",64,x.current,x.eligibility,x.found,bloodReal(x.expires),bloodReal(50),
      x.proof,x.recipient,x.mentioned,x.duplicate,x.total,x.cap,x.used,x.tries);
  };
  expect(plan()).toBe("reserve");
  for(const [input,reason] of [
    [{total:1},"global_budget"],[{used:5},"agent_wake_rate"],[{total:1,duplicate:1},"global_budget"],[{duplicate:1},"already_granted"],
    [{total:1,current:0},"denied"],[{total:1,expires:50},"message_not_found"],[{proof:0},"invalid_message"],
    [{recipient:0},"denied"],[{total:1,mentioned:0},"not_mentioned"],[{tries:2},"denied"],
    [{eligibility:2},"stale_membership_id"],[{eligibility:3},"out_of_membership_range"],
    [{eligibility:4},"silent"],[{eligibility:5},"brake"],[{eligibility:0},"denied"],
  ] as const)expect(plan(input)).toBe(reason);
});

it("binds group admission to a single credential, audience, wake choice and full commit",()=>{
  const selector=(id:number,tok:number)=>bloodNumber("group_selector",id,tok);
  expect([selector(1,0),selector(0,1),selector(1,1),selector(0,0),selector(1,2),selector(2,1)])
    .toEqual([1,2,2,0,0,0]);
  const join=(route:string,n:number,selection=0,wake?:string)=>
    bloodNumber("group_join",route,selection,n,wake??"",Number(wake!==undefined));
  expect([join("group.create",101),join("group.create",1),join("group.accept",1,1),join("group.accept",1,0),
    join("group.members",1,1),join("group.members",2,0,"mention_only"),join("group.accept",1,2,"invalid")]).toEqual([3,1,1,4,0,2,6]);
  const offer=(peer="active",count=99,owner=1,self=0)=>bloodNumber("group_offer","guest",self,owner,"active",count,peer);
  expect([offer(),offer("pending"),offer("active",100),offer("active",1,0),offer("active",1,1,1)]).toEqual([1,5,4,3,2]);
  for(const invited of [0,1]){
    const op:[number,number,number,number,number,number,number]=[invited,2,3+invited,2,1,invited,1];
    expect(bloodNumber("group_admission",...op)).toBe(1);
    for(let i=0;i<op.length;i++){
      const wrong:typeof op=[...op];wrong[i]=wrong[i]!+1;
      expect(bloodNumber("group_admission",...wrong)).toBe(0);
    }
  }
});

it("requires one stored group receipt bound to the sequence, revision and sender columns",()=>{
  const digest="a".repeat(64);
  const record={group_id:"g",group_seq:7,membership_version:3,msg_sha256:digest,sig:"A".repeat(86)+"=="};
  const raw=JSON.stringify(record);
  const check=(text=raw,group="g",seq=7,hash=digest,version=3,sender=1,member=1)=>
    bloodNumber("group_record",text,group,bloodReal(seq),hash,bloodReal(version),sender,member);
  expect(check()).toBe(1);
  expect(check(raw,"g",7,"",0)).toBe(1);
  expect(check(raw,"other")).toBe(0);
  expect(check(raw,"g",8)).toBe(0);
  expect(check(raw,"g",7,"b".repeat(64))).toBe(0);
  expect(check(raw,"g",7,digest,4)).toBe(0);
  for(const n of [0,2]){
    expect(check(raw,"g",7,digest,3,n)).toBe(0);
    expect(check(raw,"g",7,digest,3,1,n)).toBe(0);
  }
  expect(check(raw.replace("{",'{"group_\\u0073eq":7,'))).toBe(0);
  for(const membership_version of [undefined,0,1.5,-1,Number.MAX_SAFE_INTEGER+1,"3",true])
    expect(check(JSON.stringify({...record,membership_version}),"g",7,digest,0)).toBe(0);
  for(const sig of [null,undefined,[],true,"","\n ","A".repeat(85)+"B==","A".repeat(87)+"="," ".repeat(86)+"=="])
    expect(check(JSON.stringify({...record,sig}))).toBe(0);
});
