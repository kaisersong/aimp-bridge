import {it,expect} from "vitest";
import {fileProfile} from "../src/outcomes.generated.ts";
import {bloodNumber as classify,bloodReal,bloodText} from "../src/network-core.ts";

it("does not infer LAN or Tailscale from a similar prefix",()=>{
  const ip=(s:string,version=4)=>classify("file_ip",s,version);
  expect(["10.0.0.1","172.16.0.1","172.31.255.255","192.168.1.2"].map(s=>ip(s))).toEqual([1,1,1,1]);
  for(const s of ["172.15.0.1","172.32.0.1","10.123","100.63.255.255","100.128.0.0",
    "192.168.300.1","10.00.0.1","127.0.0.1","100.064.1.1","169.254.1.2"])expect(ip(s),s).toBe(0);
  for(const s of ["100.64.0.1","100.127.255.255"])expect(ip(s)).toBe(2);
  expect(ip("fd7a:115c:a1e0::1",6)).toBe(2);
  for(const [prefix,target,allowed] of [[24,"10.0.1.0",0],[24,"10.0.1.255",0],[24,"10.0.1.1",1],
    [24,"10.0.2.1",0],[16,"10.0.2.1",1],[8,"10.1.0.1",1],[7,"10.1.0.1",0],
    [30,"10.0.1.2",1],[31,"10.0.1.2",0],[24,"100.64.0.1",0]] as const)
    expect(classify("file_lan","10.0.1.1",target,prefix)).toBe(allowed);
  expect(([[1,1,1,1],[1,0,1,1],[1,0,0,1],[0,1,1,1]] satisfies [number,number,number,number][]).map(args=>classify("file_tail",...args))).toEqual([1,2,3,0]);
});

it("never falls back after denial, expired authorization, integrity failure or an unknown probe",()=>{
  const plan=(rules:unknown[],limits=[10,10,10,10,10])=>classify("file_plan",JSON.stringify({rules,limits}));
  expect(plan(["auto","private-only","lan-only"])).toBe(3);
  expect(plan(["auto","private-only","cloud-only"])).toBe(0);
  expect(plan(["disabled","bad"])).toBe(16);
  expect(plan(["auto"],[1,2,3,4,0])).toBe(17);
  expect(plan(["auto"],[1,2,3,4,1.1])).toBe(17);
  for(const r of [0,1,2,3]){
    for(const failure of ["timeout","unreachable","handshake_timeout","refused"]){
      expect(classify("file_step",15,r,0,failure)).toBe(0);
      expect(classify("file_step",15,r,1,failure)).toBe(3);
    }
    for(const failure of ["denied","auth_unavailable","expired","identity_mismatch","integrity_failed","quota","bad"]){
      expect(classify("file_step",15,r,1,failure)).toBe(0);
    }
  }
  expect(classify("file_step",3,3,1,"ready")).toBe(0);
  expect(classify("file_step",7,2,1,"ready")).toBe(2);
  expect([302,404,504,409,410,413,507,400].map(s=>classify("object_failure",s))).toEqual([1,2,3,4,5,6,6,0]);
});

it("binds a signed file request to the original card, payload size, MIME, safe basename, time and receipt",()=>{
  const id="a".repeat(32),card="b".repeat(64),sha256="c".repeat(64);
  const intent={id,card,sha256,type:"aimp-file/1",route:"lan",name:"猫.PNG",version:1,size:33_554_432,media:"image/png",expires:12};
  const valid=(change={})=>classify("file_intent",JSON.stringify({...intent,...change}),"lan",card,12n);
  expect(valid()).toBe(1);
  for(const change of [{name:"..",media:"application/octet-stream"},{name:"../kit.png"},{name:"xx\u202e.png"},
      {media:"image/jpeg"},{size:0},{sha256:"x".repeat(64)},{size:1.5},{size:33_554_433},{expires:13},{card:sha256},{route:"r2"}])
    expect(valid(change),JSON.stringify(change)).toBe(0);
  expect(bloodText("file_media",32,".png")).toBe("application/octet-stream");
  expect(bloodText("file_media",32,"Résumé.jPeG")).toBe("image/jpeg");
  const stored=(change={})=>classify("file_receipt",JSON.stringify({type:"stored",id,digest:sha256,saved:12,...change}),id,sha256,12n);
  expect(stored()).toBe(1);
  for(const change of [{saved:13},{saved:-1},{id:card},{digest:card},{type:"sent"}])expect(stored(change)).toBe(0);
});

it("validates a direct request on the original bytes before admitting an ID",()=>{
  const sig="q".repeat(88),card="a".repeat(64),sha256="b".repeat(64);
  const intent={type:"aimp-file/1",id:"f".repeat(32),card,route:"lan",name:"数据.md",sha256,
    media:"application/octet-stream",version:1,size:9,expires:600};
  const make=(change={},purpose="put")=>JSON.stringify({signature:sig,value:{purpose,intent:{...intent,...change}}});
  const decide=(input:string,body=9,hash=sha256,op="put")=>
    classify("attach_request",input,op,"lan",card,600n,body,hash);
  expect(decide(make())).toBe(1);
  expect(decide(make({},"probe"),0,"","probe")).toBe(1);
  for(const value of [make({size:10}),make({extra:"field"}),make({route:"r2"}),make({expires:601}),make({name:"../file"}),
    make().replace('"size":9','"size":9,"size":9'),make().replace('"size":9','"\\u0073ize":9,"size":9')]){
    expect(decide(value)).toBe(0);
  }
  expect(decide(make(),9,card)).toBe(0);
  expect(decide(make({},"probe"),9,sha256,"probe")).toBe(0);
  expect(decide(make({},"status"),0,"","probe")).toBe(0);
  expect(decide(make({size:1048577}),1048577)).toBe(0);
});

it("never reserves a file by probing, changing the target, or polling an unadmitted transfer",()=>{
  const edge={from:"k",to:"a",route:"lan"};
  const id="a".repeat(32);
  const check=(extra={},mask=2)=>classify("attach_admit",JSON.stringify({
    me:"a",edge,id,route:"lan",live:true,action:"put",state:"ready",used:false,...extra
  }),mask);
  expect(check()).toBe(2);
  expect(check({action:"probe",state:"negotiating"})).toBe(1);
  expect(check({known:id,used:true,action:"status"})).toBe(1);
  for(const extra of [{me:"b"},{edge:{...edge,from:"b"}},{id:"bad"},{known:"b".repeat(32)},
    {live:false},{state:"negotiating"},{state:"unselected",action:"probe"},{action:"status"},
    {action:"other"},{route:"tailscale"},{used:true}])expect(check(extra)).toBe(0);
  expect(check({},0)).toBe(0);
  expect(check({action:"probe"},0)).toBe(0);
});

it("keeps uncertain receipt attempts separate from storage and sender proof",()=>{
  const checkpoint=(done:number,pending:number,offer:number)=>classify("file_checkpoint",0,done,pending,offer,"");
  expect([checkpoint(1,0,0),checkpoint(0,0,1),checkpoint(0,1,1),checkpoint(0,0,0)]).toEqual([1,2,3,3]);
  for(const error of ["timeout","unknown","integrity_failed","unreachable","raw_detail"]){
    expect(classify("file_checkpoint",1,0,1,1,error)).toBe(3);
  }
  expect(classify("file_checkpoint",1,0,1,1,"unavailable")).toBe(4);
  const id="a".repeat(32),sha256="e".repeat(64),route="r2";
  const result={id,sha256,route,bytes:123,status:"received"};
  const decide=(op:number,change={},live=true)=>classify("attach_status",
    JSON.stringify({live,route,id,sha256,size:123,count:1,uploads:1,result:{...result,...change}}),op);
  expect([decide(1),decide(2),decide(3)]).toEqual([2,2,2]);
  for(const op of [2,3]){
    for(const bad of [{id:"b".repeat(32)},{route:"lan"},{bytes:124},{sha256:"f".repeat(64)}]){
      expect(decide(op,bad)).toBe(0);
    }
    expect(decide(op,{},false)).toBe(4);
  }
  const uncertain={status:"receipt_pending",awaitSender:true};
  expect(decide(2,uncertain)).toBe(0);
  expect(decide(3,uncertain)).toBe(3);
  expect(decide(3,{noticeAck:false})).toBe(1);
  expect(decide(3,{noticeAck:"true"})).toBe(0);
  for(let mask=0;mask<16;mask++){
    const flags=[mask&1,(mask>>1)&1,(mask>>2)&1,(mask>>3)&1] as const;
    expect(classify("attach_row",...flags)).toBe(flags.indexOf(1)+1);
  }
});

it("cannot skip an authorization, switch routes or append observations after a terminal decision",()=>{
  const next=(events:object[])=>JSON.parse(bloodText("file_walk",4096,8,JSON.stringify({events})));
  const allow={route:"r2",effect:"authorize",code:"allowed",elapsed:11};
  const ready={route:"r2",effect:"probe",code:"ready",elapsed:20};
  expect(next([])).toEqual({effect:"authorize",route:"r2"});
  expect(next([allow])).toEqual({effect:"probe",route:"r2"});
  expect(next([allow,ready])).toMatchObject({status:"ready",route:"r2",attempts:[{elapsedMs:20}]});
  for(const bad of [[ready],[allow,allow],[allow,{...ready,route:"lan"}],[allow,ready,ready],
    [{...allow,code:"denied"},ready],[{...allow,elapsed:-1}]]){
    expect(next(bad)).toMatchObject({status:"blocked",route:null});
  }
  const unsafe=next([allow,{...ready,code:'url"secret',path:"untrusted"}]);
  expect(unsafe).toMatchObject({status:"blocked",reason:"unknown"});
  expect(JSON.stringify(unsafe)).not.toMatch(/secret|untrusted/);
});

it("keeps each incremental file cursor consistent with a replay through every transport mask",()=>{
  const list=["local","lan","tailscale","r2"];
  for(let mask=0;mask<18;mask++){
    for(const stop of ["ready","denied","timeout","unknown","not_local","unreachable"]){
      const events:object[]=[];
      let cursor=classify("file_cursor",mask,0,"");
      for(let i=0;i<=8;i++){
        const next=JSON.parse(bloodText("file_walk",4096,mask,JSON.stringify({events})));
        if(!cursor){expect(next.status).toMatch(/^(blocked|unreachable|ready)$/);break}
        expect(i).toBeLessThan(8);
        expect(next).toEqual({route:list[(cursor-1)>>>1],effect:cursor%2?"authorize":"probe"});
        const code=cursor%2?"allowed":stop;
        events.push({...next,code,elapsed:1});
        cursor=classify("file_cursor",mask,cursor,code);
      }
      expect(cursor).toBe(0);
    }
  }
});

it("keeps encrypted file dimensions, certificate windows and notice TTL consistent across adapters",()=>{
  expect(JSON.parse(bloodText("file_profile",2048))).toEqual(fileProfile);
  const {nonce,tag,stored,key,lifetime}=fileProfile;
  expect([nonce,tag,stored,key,lifetime]).toEqual([12,16,40*1024*1024,32,3600_000]);
  const permit=(open:number,size:number,k=key)=>classify("sealed_object",open,bloodReal(size),k);
  expect(permit(0,stored-nonce-tag)).toBe(1);
  expect(permit(0,stored-nonce-tag+1)).toBe(0);
  expect(permit(1,nonce+tag)).toBe(1);
  expect(permit(1,nonce+tag-1)).toBe(0);
  expect(permit(1,stored)).toBe(1);
  for(const n of [NaN,Infinity,-1,49.5,2**32+32,stored+1])expect(permit(1,n)).toBe(0);
  const valid=(time:number,bits=2048,algo=1)=>classify("offer_key",0,algo,bits,bloodReal(5),bloodReal(100),bloodReal(time));
  expect([valid(5),valid(6,3072),valid(4),valid(100),valid(NaN),valid(10,1024),valid(6,2048,0)]).toEqual([1,1,0,0,0,0,0]);
  for(const [delta,result] of [[0,0],[-1,0],[NaN,0],[1,1],[1.5,0],[lifetime,1],[lifetime+1,0]] as const)
    expect(classify("offer_window",bloodReal(100+delta),bloodReal(100),1)).toBe(result);
});

it("will not reopen a mismatched journal or overwrite an unrelated change",()=>{
  const journal=(route:number,phase:string,fields:number,object:number,ack:number,notice:number,proof:number)=>
    classify("file_journal",route,phase,fields,object,ack,notice,proof);
  expect(journal(0,"pending",3,0,0,0,0)).toBe(1);
  expect(journal(1,"received",4,0,0,0,1)).toBe(2);
  expect(journal(3,"pending",5,1,1,0,0)).toBe(1);
  expect(journal(3,"stored",6,1,1,1,0)).toBe(1);
  expect(journal(3,"received",7,1,1,1,1)).toBe(2);
  expect(journal(3,"received",6,1,1,1,0)).toBe(0);
  expect(journal(3,"stored",6,1,1,0,0)).toBe(0);
  expect(journal(3,"pending",6,1,1,1,0)).toBe(0);
  expect(journal(3,"stored",5,1,0,1,0)).toBe(0);
  expect(journal(2,"stored",3,0,0,0,0)).toBe(0);
  expect(journal(4,"pending",3,0,0,0,0)).toBe(0);
  for(const [exists,expected,prior,same,step] of [
    [0,0,0,0,1],[1,0,0,0,0],[1,1,0,0,0],[1,1,1,0,1],[1,1,0,1,2],[0,1,0,0,0],
  ] as const)expect(classify("file_revision",exists,expected,prior,same)).toBe(step);
});
