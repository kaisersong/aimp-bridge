import { it,expect } from "vitest";
import { bloodNumber as decide,bloodReal as date } from "../src/network-core.ts";

it("authorizes a direct route without leaking registration through a missing grant",()=>{
  expect([decide("direct_sender",0,0),decide("direct_sender",1,0),decide("direct_sender",1,1)]).toEqual([1,2,0]);
  expect(decide("direct_peer",0,"active")).toBe(1);
  expect(["removed","pending_inviter_confirm","active","inactive"].map(s=>decide("direct_peer",1,s))).toEqual([2,3,0,4]);
  expect([decide("direct_tier",1,0,0,0),decide("direct_tier",0,0,3,3),
    decide("direct_tier",0,1,0,2),decide("direct_tier",0,1,1,2)]).toEqual([3,0,2,1]);
  expect([[0,0],[1,0],[2,1]].map(([n,a])=>decide("direct_device",n!,a!))).toEqual([404,410,200]);
  expect(decide("direct_read",0,0)).toBe(0);
});

it("returns only unused turns and counts at most one successful cross-account collaboration",()=>{
  for(const own of [0,1])for(const reserved of [0,1])for(const ok of [0,1])for(const replay of [0,1]){
    const plan=decide("direct_effect",own,reserved,ok,replay,"nonce_replayed");
    expect(plan>>>2).toBe(ok?200:409);
    expect(plan&1).toBe(Number(!!reserved && (!ok || !!replay)));
    expect(plan&2).toBe(ok && !own && !replay ? 2:0);
  }
  expect(["rate_limited","mailbox_full","idempotency_conflict","other"].map(code=>
    decide("direct_effect",0,0,0,0,code)>>>2)).toEqual([429,507,409,400]);
});

it("checks the original signed acknowledgement including duplicate keys, type, UTF-16 and count",()=>{
  const ack=(ids:unknown)=>decide("ack_ids",JSON.stringify({ids}),1000);
  expect(decide("ack_ids",'{"ids":[],"i\\u0064s":["a"]}',1000)).toBe(0);
  expect(decide("ack_ids",'{"ids":',1000)).toBe(0);
  for(const ids of [null,{},1,[null],[""],["🎵".repeat(65)],Array(1001).fill("a")])expect(ack(ids)).toBe(2);
  for(const ids of [[],["🎵".repeat(64)],Array(1000).fill("a")])expect(ack(ids)).toBe(1);
});

it("does not allow a reconfirm hint to authorize a different signed record",()=>{
  for(const id of ["msg_0_a","msg_123_a94","msg_123_234"])expect(decide("mail_id",id)).toBe(1);
  for(const id of ["msg__a","msg_a_1","msg_12_","msg_1_a_1","msg_1_Ab","msg_1_1!","msg_1_"+"z".repeat(123)])expect(decide("mail_id",id)).toBe(0);
  const exact:[number,number,number,number,number,number,number]=[0,1,1,1,1,1,1];
  expect(decide("reconfirm",...exact)).toBe(1);
  for(let i=0;i<exact.length;i++){
    const wrong:typeof exact=[...exact];wrong[i]=1-wrong[i]!;
    expect(decide("reconfirm",...wrong)).toBe(0);
  }
});

it("separates an authenticated reply, silent ACK and later receipt",()=>{
  const exact:[number,number,number,number,number,number,number,number]=[1,1,1,1,1,3,4,1];
  const match=(time:number,args=exact)=>decide("match_reply",...args,date(time),date(60001),date(70000));
  expect([0,1,69999,70000,NaN].map(t=>match(t))).toEqual([0,1,1,0,0]);
  for(let i=0;i<exact.length;i++){
    const wrong:typeof exact=[...exact];wrong[i]=0;
    expect(match(60001,wrong)).toBe(0);
  }
  for(const delivery of ["delivered","expired"])expect(decide("check_receipt",1,delivery,1,"pending","")).toBe(0);
  expect(decide("check_receipt",1,"waiting",0,"closed","expired")).toBe(1);
  expect(decide("check_receipt",1,"waiting",1,"closed","")).toBe(2);
  expect(decide("receipt_pause",1,"waiting",0)).toBe(0);
  expect([0,1,2,3].map(i=>decide("receipt_pause",2,"waiting",i))).toEqual([200,500,1000,0]);
  expect(decide("receipt_pause",2,"delivered",0)).toBe(0);
  expect(decide("receipt_binding",1,1,0,0,2)).toBe(1);
  for(const args of [[1,1,1,0,2],[1,0,1,1,2],[0,1,1,1,2],[1,1,1,1,0]] satisfies [number,number,number,number,number][])expect(decide("receipt_binding",...args)).toBe(0);
});

it("requires a live inbox device, never a host-only lease, for presence and fanout",()=>{
  for(let n=0;n<16;n++) expect(decide("socket_inbox",n&1,(n>>1)&1,(n>>2)&1,(n>>3)&1)).toBe(n===11?1:0);
});
it("classifies the raw websocket request before accepting an ACK",()=>{
  const req=(text:string,authenticated=1)=>decide("socket_request",text,authenticated);
  expect(req('{"type":"ping"}',0)).toBe(1);
  expect(req('{"type":"ping"}')).toBe(2);
  expect(req('{"type":"message.ack","id":"ok"}')).toBe(3);
  expect(req('{"type":"message.ack","id":""}')).toBe(4);
  expect(req('{"type":"message.ack","id":"a","id":"b"}')).toBe(0);
  expect(req('null')).toBe(0);
  expect(req(' '.repeat(16384)+'{}')).toBe(0);
});
it("rejects wrong auth echoes and delivery bindings before processing or acknowledging",()=>{
  const got=(packet:unknown,on=1)=>decide("socket_event",JSON.stringify(packet),"a","d",on);
  const ok={type:"auth.ok",address:"a",device_id:"d"};
  expect(got(ok,0)).toBe(1);
  expect(got({...ok,device_id:"other"},0)).toBe(4);
  expect(got(ok)).toBe(4);
  const m={type:"message.new",id:"m",envelope:{id:"m"}};
  expect(got(m,0)).toBe(4);
  expect(got({...m,id:"other"})).toBe(4);
  expect(got({...m,delivery_status:"held_for_review"})).toBe(0);
  expect(got({...m,delivery_status:"expired"})).toBe(0);
  expect(got({...m,delivery_status:null})).toBe(5);
  expect(got({...m,delivery_status:"delivered"})).toBe(2);
  expect(got(m)).toBe(2);
  const group_id = "grp_"+"b".repeat(32), membership_id = "mem_self";
  const purge = { type:"group.purge", group_id, membership_id };
  expect(got(purge)).toBe(3);
  expect(got({type:"group.purge"})).toBe(5);
  expect(got({...purge,membership_id:""})).toBe(5);
  const receipt = {group_id,group_seq:4,membership_version:2};
  const delivery = { ...receipt, receipt, membership_id, envelope:{ group_id } };
  expect(got({type:"group.message",delivery})).toBe(3);
  expect(got({type:"group.message",...delivery})).toBe(3);
  expect(got({type:"group.message",delivery,group_id})).toBe(5);
  expect(got({type:"group.message",delivery:{...delivery,group_seq:5}})).toBe(5);
  expect(got({type:"group.message",delivery:{...delivery,membership_id:undefined}})).toBe(5);
  expect(got({type:"group.message"},0)).toBe(4);
  expect(got({type:"host.wake"})).toBe(0);
  expect(decide("socket_event",'{"type":"ping","type":"auth.ok"}',"a","d",0)).toBe(5);
});
it("keeps temporary closure backoff bounded and stops on device revocation",()=>{
  const retry=(ms:number,reason="",code=4003)=>decide("socket_retry",code,reason,ms);
  expect([0,1000,2000,4000,8000,10000].map(v=>retry(v,"acl_denied"))).toEqual([1000,2000,4000,8000,10000,10000]);
  expect(retry(1000,"device_revoked")).toBe(0);
  expect(retry(1000,"invalid_auth_signature")).toBe(0);
  expect(retry(1000,"device_revoked",1006)).toBe(2000);
});

it("evicts by durable event sequence and distinguishes a stale cursor from a fresh subscription",()=>{
  const keep=(n:number,first:number,last:number,next:number)=>decide("event_keep",n,2,BigInt(first),BigInt(last),BigInt(next));
  expect([keep(0,0,0,3),keep(1,3,3,1),keep(2,1,3,2),keep(2,2,3,1),keep(2,2,3,4),keep(2,2,3,3)])
    .toEqual([2,3,7,1,6,8]);
  expect(keep(1,2,2,Number.MAX_SAFE_INTEGER+1)).toBe(0);
  const resume=(want:number,found:number,index:number)=>decide("event_resume",want,found,index,2);
  expect([resume(0,0,0),resume(1,0,0),resume(1,1,0),resume(1,1,1),resume(1,1,2)]).toEqual([0,1,2,3,1]);
  for(const state of [0,1,2,3]) expect(decide("event_subscriber",1,state)).toBe(2);
});

it("separates task control frames, human approval and ordinary MCP text before sending",()=>{
  const act=(verb:string,body=0,owner=0)=>decide("mcp_act",verb,body,owner);
  expect(["chat","inform","propose","request","clarify","counter","deliver"].map(k=>act(k))).toEqual(Array(7).fill(5));
  expect([act("APPROVE"),act("auto_approve"),act("review"),act("chat",1),act("chat",0,1)]).toEqual([1,1,2,3,4]);
  const gate=(s:string,t:string)=>decide("mcp_frame",s,t);
  expect([gate("AIMP-COLLAB/",""),gate("","collab_"+"a".repeat(32)+"_x"),gate("AIMP-FILE/",""),
    gate("","attach_x"),gate("hi","thread")]).toEqual([1,1,2,2,0]);
});

it("bounds wait windows and never mistakes a zero-time send for a status poll",()=>{
  const ms=(mode:number,t?:number)=>decide("wait_time",mode,Number(t!==undefined),date(t??NaN))-1;
  expect([0,1,2,3,4].map(m=>ms(m))).toEqual([0,0,10000,30000,20000]);
  expect([ms(0,0),ms(1,0),ms(2,0),ms(4,0),ms(2,25),ms(0,26),ms(3,600),ms(3,601)])
    .toEqual([0,0,-1,-1,25000,-1,600000,-1]);
  for(const invalid of [NaN,Infinity,1.25,-1]) expect(ms(0,invalid)).toBe(-1);
  expect([NaN,-1,0,0.5,1,99,200].map(n=>decide("inbox_limit",date(n)))).toEqual([20,20,20,20,1,99,100]);
});

it("retains the sender direction and prevents an omitted tier masking a mismatched account",()=>{
  expect(decide("sender_grant",1,0,2,3)).toBe(2);
  expect(decide("sender_grant",0,1,3,0)).toBe(1);
  expect(decide("sender_grant",0,0,3,3)).toBe(0);
  expect(decide("sender_grant",1,1,3,3)).toBe(0);
  expect(decide("pending_peer",0,0,0,"")).toBe(1);
  expect(decide("pending_peer",1,1,0,"")).toBe(1);
  expect(decide("pending_peer",1,0,0,"")).toBe(2);
  expect(decide("pending_peer",1,0,1,"active")).toBe(1);
  for(const status of ["pending_inviter_confirm","removed",""])expect(decide("pending_peer",1,0,1,status)).toBe(3);
});

it("bounds raw operations and validates the signed outer shape before dispatch",()=>{
  for(const [i,size] of [262144,1048576,2048].entries()) {
    expect(decide("direct_limit",i,size,0)).toBe(1);
    expect(decide("direct_limit",i,size+1,0)).toBe(0);
  }
  expect(decide("direct_limit",2,2,1)).toBe(0);
  expect(decide("direct_shape",1,1,1,1)).toBe(1);
  for(let i=0;i<4;i++) expect(decide("direct_shape",Number(i!==0),Number(i!==1),Number(i!==2),Number(i!==3))).toBe(2+i);
  expect(["payload_too_large: 266777","envelope_expired","other"].map(reason=>decide("direct_failure",reason))).toEqual([1,2,0]);
});

it("keeps a single owner for waits through restart and matching races",()=>{
  expect([decide("wait_claim",0,0,0,127),decide("wait_claim",0,1,1,128),
    decide("wait_claim",0,1,0,1),decide("wait_claim",0,0,0,128),decide("wait_claim",1,1,1,128)])
    .toEqual([1,2,3,4,5]);
  const recover=(sub:string,pid:number,gone:number,now:number)=>
    decide("wait_refresh",sub,"pending",pid,gone,date(100),date(now));
  expect([recover("submitting",1,0,99),recover("submitting",0,0,99),recover("submitting",0,1,99),
    recover("submitting",0,1,100),recover("uncertain",0,1,100)]).toEqual([0,1,2,6,4]);
  const bind=(phase:number,status:string,other:number,same:number,now:number)=>
    decide("wait_match",phase,status,other,same,date(1),date(100),date(now));
  expect(bind(0,"pending",0,0,99)).toBe(1);
  for(const phase of [0,2]){
    expect(bind(phase,"pending",1,0,99)).toBe(0);
    expect(bind(phase,"pending",0,0,100)).toBe(0);
    expect(bind(phase,"blocked",0,0,99)).toBe(0);
  }
  expect(bind(2,"pending",1,1,50)).toBe(1);
  expect(bind(3,"replied",1,1,101)).toBe(1);
  expect(bind(3,"replied",1,0,101)).toBe(0);
});

it("selects receipt, inbox and waiting actions independently without a submit effect",()=>{
  for(let word=0;word<256;word++){
    const f=(bit:number)=>(word>>bit)&1;
    const plan=decide("wait_plan","pending","",f(5)?"delivered":"waiting",f(0),f(1),f(2),f(3),f(4),
      date(f(6)),date(f(7)),date(0));
    expect(plan & 3).toBe(0);
    expect(!!(plan&4)).toBe(!!(f(0)&&!f(1)&&!f(2)&&!f(5)));
    expect(!!(plan&8)).toBe(!!(f(2)||!f(6)));
    expect(!!(plan&16)).toBe(!!(f(0)&&!f(1)));
    expect(!!(plan&32)).toBe(!f(3)&&!f(2));
    expect(!!(plan&64)).toBe(!!(!f(3)&&!f(2)&&(!f(1)||f(4))&&!f(7)));
    expect(!!(plan&128)).toBe(!!f(4));
  }
  for(const [state,reason,expected] of [["closed","expired",1],["closed","other",2],["blocked","",2],["unknown","",2]] as const)
    expect(decide("wait_plan",state,reason,"waiting",1,0,0,0,1,date(0),date(0),date(0))).toBe(expected);
});

it("maps the four public delivery states into the legacy transition ABI",()=>{
  const states=["waiting","delivered","expired","held_for_review","replied","accepted"];
  expect(states.map(s=>decide("receipt_code",s))).toEqual([1,2,3,4,0,0]);
  expect(states.map(s=>decide("wait_inbox",1,1,s,1))).toEqual([1,1,0,0,0,0]);
  expect([0,200,202,408,409,429,500].map(http=>decide("wait_rejected",http))).toEqual([0,0,0,0,0,0,0]);
  for(const status of [400,401,403,404,410,413,422])expect(decide("wait_rejected",status)).toBe(1);
});

it("keeps public protocol refusals visible while dropping unrecognized response strings",async()=>{
  const {protocolSpec,directApi,documentCodes,permissionOutcomes,materialOutcomes}=await import("../src/outcomes.generated.ts");
  const errors=new Set<string>();
  function visit(value:unknown) {
    if(!value || typeof value!=="object")return;
    for(const [k,v] of Object.entries(value)) {
      if((k==="code"||k==="error") && typeof v==="string")errors.add(v);
      else visit(v);
    }
  }
  visit([permissionOutcomes,materialOutcomes,directApi]);
  for (const code of [...protocolSpec.clock,...documentCodes.failure,...directApi.sender,...directApi.missing,...directApi.ack]){
    if(code)errors.add(code);
  }
  expect(errors.has("cross_user_approval_forbidden")).toBe(true);
  for(const code of errors) {
    expect(decide("client_error",403,code),code).toBe(1);
    expect(decide("client_error",202,code)).toBe(0);
  }
  for(const code of ["private body","secret_note","auth_token","unknown","", "0".repeat(99)])
    expect(decide("client_error",401,code)).toBe(0);
});

it("distinguishes valid and acknowledged event cursors without floating point rounding",()=>{
  for(const seq of [0n,1n,999999999n,9007199254740991n]){
    expect(decide("event_cursor","ev_"+seq,seq)).toBe(seq?2:1);
    expect(decide("event_cursor","ev_"+seq,seq+1n)).toBe(1);
    expect(decide("event_cursor","ev_0"+seq,seq)).toBe(0);
  }
  for(const id of ["","ev_","ev_1 ","ev_1.0","ev_+2","ev_-3","ev_2\n","ev_３","ev_9007199254740992","ev_10000000000000001"]){
    expect(decide("event_cursor",id,2n)).toBe(0);
  }
});

it("reserves exact assistant aliases for an explicitly selected desktop profile",()=>{
  const kind=(to:string,desktop=1,absent=1)=>decide("assistant_target",to.trim().toLowerCase(),to.trim().slice(0,6),desktop,absent);
  for(const name of ["小K","小ｋ助理","小Ｋ"," KTEAM 的  小K助理 ","Kteam小K","KTeam   小K"]){
    expect(kind(name)).toBe(5);
    expect(kind(name,1,0)).toBe(1);
    expect(kind(name,0)).toBe(0);
  }
  for(const name of ["","kteam","的 小K","小 k","小k@user.example","kteam\t小k","kteam 的 的小k","小Ｋ助理组","小K\n执行","Ｋteam 小K","KTeam@alice.example"]){
    expect(kind(name)).toBe(0);
  }
  expect(kind("kteam@alice.example")).toBe(2);
});

it("does not accept unsafe, under-threshold or ambiguous HID samples",()=>{
  const ok=(ns:number,elapsed?:number,count=1)=>decide("host_console",count,date(ns),Number(elapsed===undefined),date(elapsed??0));
  expect(ok(60e9)).toBe(1);
  expect(ok(60e9-1)).toBe(0);
  expect(ok(300e6,300e6)).toBe(1);
  for(const bad of [300e6-1,NaN,Infinity,300e6+0.5,2**53])expect(ok(60e9,bad)).toBe(0);
  expect(ok(600e6,700e6)).toBe(0);
  expect(ok(600e6,300e6,2)).toBe(0);
  expect(ok(Number.MAX_SAFE_INTEGER+1)).toBe(0);
});

it("does not infer continuity over sleep, a clock jump, a changed peer or an expired task",()=>{
  const check=(elapsed:number,wall=elapsed,gap=3000,stable=1,left=30000)=>decide("host_observation",0,0,1,stable,date(elapsed),date(gap),date(wall),date(gap),date(left));
  expect(check(30000)).toBe(1);
  expect(check(29999)).toBe(3000);
  for(const result of [check(30000,41000),check(30000,28000),check(30000,30000,10001),check(30000,30000,0,0),
    check(30000,30000,3000,1,0),check(3000,3000,3000,1,27000),check(NaN),check(30000,NaN)])expect(result).toBe(0);
});
