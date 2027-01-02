import { expect, it } from "vitest";
import {formatDeviceCode,generateUserCode} from "../src/crypto.ts";
import { bloodNumber, bloodReal, bloodText } from "../src/network-core.ts";

it("separates device, web, and owner credentials and checks every mutating session",()=>{
  for(const either of [0,1])for(const owner of [0,1])for(const session of [0,1])
    for(const device of [0,1])for(const signature of [0,1]){
      const code=bloodNumber("credentials",either,owner,session,device,signature);
      if (either && !(owner || (session && !device))) expect(code).toBe(3);
      else expect(code).toBe(device || signature ? 0 : owner ? 2 : 1);
    }
  const session=(verb:string,now=10n,otp=1,csrf=1)=>bloodNumber("session",verb,otp,csrf,10n,now);
  for (const verb of ["GET","HEAD","OPTIONS"]) expect(session(verb)).toBe(3);
  for (const verb of ["POST","PUT","PATCH","DELETE","X-UNKNOWN"]) {
    expect(session(verb,11n)).toBe(0);
    expect(session(verb)).toBe(7);
    expect(session(verb,10n,0)).toBe(5);
    expect(session(verb,10n,0,0)).toBe(1);
  }
});

it("applies the existing mailbox grammar and the distinct email verification contexts",()=>{
  const address=(s:string)=>bloodNumber("mail_address",s)===1;
  const parts=["a","", "x@", "xy.","a,b","a b","例子","z..","😀","&lt;","ab\t", "x".repeat(246)];
  for(const name of parts)for(const domain of parts)for(const ext of parts){
    const email=name+"@"+domain+"."+ext;
    const prior = !!email && email.length<=254 && !/[<>,;:"\\()[\]\x00-\x20\x7f]/.test(email)
      && !/[\r\n\s]/.test(email) && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
    expect(address(email)).toBe(prior);
  }
  const mime="application/json";
  const context=(type:string,c=0,credentials=0,query=0,same=1)=>bloodNumber("mail_context",c,type,1,credentials,query,same);
  expect([context(mime),context(mime+" "),context(mime.toUpperCase()+" ; charset=UTF-8"),
    context("text/plain"),context(mime,0,1),context(mime,1,0,1),context(mime,1,0,0,0)]).toEqual([1,0,1,0,0,0,0]);
  const id="b".repeat(40), proof=id+"."+"a".repeat(64);
  expect(bloodNumber("mail_proof",0,id,"12345678",0)).toBe(1);
  expect(bloodNumber("mail_proof",0,id,"1234",0)).toBe(0);
  expect(bloodNumber("mail_proof",2,"preview",proof,2)).toBe(1);
  expect(bloodNumber("mail_proof",2,"confirm",proof,2)).toBe(2);
  expect(bloodNumber("mail_proof",2,"confirm",proof,3)).toBe(0);
});

it("keeps OAuth destinations local and device approvals tied to the verified owner and key",()=>{
  const group="/groups/grp_"+"a".repeat(32);
  for(const path of ["/agents","/agents#add","/link","/link?user_code=ABC-12","/groups",group,"/contacts","/invite/x_1"])
    expect(bloodNumber("safe_redirect",path)).toBe(1);
  for(const path of ["/link?user_code=","/agents?next=evil","/link?user_code=a#frag","//external",group+"a","/invite/../","https://example.org"])
    expect(bloodNumber("safe_redirect",path)).toBe(0);
  const claim=(p=1,now=1n,key=1,owner=1,agent="agent")=>bloodNumber("device_claim",p,1n,now,key,owner,agent);
  expect([claim(),claim(0),claim(1,2n),claim(1,1n,0),claim(1,1n,1,0),claim(1,1n,1,1,"bad name")])
    .toEqual([1,2,3,4,5,6]);
  const address="a@b.example.net", id="dev_"+"a".repeat(24);
  const remove=(device_ids:unknown,addr=address)=>bloodNumber("delete_agent",address,JSON.stringify({address:addr,device_ids}));
  expect([remove([id]),remove([]),remove([id,id]),remove(["invalid"]),remove([id],"other")]).toEqual([1,0,0,0,0]);
  expect(["new-user","system","well-known","bad_","-bad"].map(name=>bloodNumber("registration",name))).toEqual([1,2,2,0,0]);
});

it("uses the same first-frame timeout, key presence and clock bounds for WebSocket admission",()=>{
  const frame=(now:number,ts:number,auth=1,sig=1)=>bloodNumber("socket_frame",bloodReal(now),bloodReal(0),
    bloodReal(ts),auth,1,1,1,sig);
  expect([frame(10000,70000),frame(10001,0),frame(50,0,0),frame(10,0,1,0),frame(10,60011),frame(2,NaN)])
    .toEqual([1,2,3,4,5,5]);
});

it("binds a one-time result to its registered identity and a monotone poll clock",()=>{
  const date=bloodReal;
  const poll=(status:string,sent=4,end=10,device=1)=>
    bloodNumber("link_poll",status,date(end),date(10),date(3),date(sent),1,device);
  expect([poll("approved"),poll("pending"),poll("approved",4,9),poll("approved",3),
    poll("claimed"),poll("approved",4,10,0),poll("revoked")]).toEqual([1,2,3,4,5,0,0]);
  const reply=(owner:string,endpoint="desk@alpha.aimp.example")=>bloodNumber("link_reply",200,"approved",endpoint,owner,1);
  expect(reply("alpha")).toBe(1);
  expect(reply("beta")).toBe(0);
  expect(reply("alpha","Desk@alpha.aimp.example")).toBe(0);
  const oauth=(path:string,linked=1,now=5)=>bloodNumber("oauth_return",1,date(5),date(now),linked,path);
  expect([oauth("/contacts"),oauth("//other.example"),oauth("/agents",0),oauth("/agents",1,6)]).toEqual([3,2,1,0]);
  expect([0,1,2].map(n=>bloodNumber("sign_in",1,n))).toEqual([0,1,2]);
  expect(bloodNumber("sign_in",0,1)).toBe(0);
  expect(bloodNumber("sign_up",1,0,1,1,0)).toBe(0);
  expect(bloodNumber("sign_up",1,1,1,1,0)).toBe(4);
  expect(bloodNumber("sign_up",1,1,0,0,1)).toBe(3);
});

it("keeps verification, resend, selection and enrollment windows distinct",()=>{
  const value=(key:string)=>bloodNumber("enrollment_limit",key);
  const limits=["proof","resend","selection","oauth","device","invitation","session","provider",
    "window","per_mailbox","per_source","attempts","unknown"];
  expect(limits.map(value)).toEqual([600,60,300,600,600,86400,604800,10,3600,6,30,5,0]);
  const login=(suffix:string,payload="{}")=>bloodNumber("mail_operation","/aimp/v1/auth/login"+suffix,payload);
  expect([login("/code"),login(""),login("/select"),login("/other")]).toEqual([1,2,3,0]);
  expect(login("/code",'{"email":"x","email":"y"}')).toBe(0);
  expect(login("/select"," ".repeat(16384)+"{}")).toBe(0);
});

it("requires exact device requests and never issues a duplicate confirmation",()=>{
  const next=(post:number,query:number,input:string,stage:number,verified=0)=>
    bloodNumber("mail_device",post,query,input,stage,verified);
  expect([next(1,0,"{}",0),next(0,0,"",2),next(1,0,"{}",1,1),next(0,0,"",1),next(1,0,"{}",1)])
    .toEqual([1,2,3,4,5]);
  expect([next(1,0,"",1),next(0,0,"{}",1),next(1,1,"{}",1)]).toEqual([0,0,0]);
  const route=(config:number,phase:number,response:string)=>bloodNumber("mail_transport",config,phase,response);
  expect([route(0,0,""),route(1,0,""),route(1,1,'{"id":"queued"}'),route(0,1,"")]).toEqual([1,2,3,0]);
  for (const payload of ["[]","{}",'{"id":"  "}','{"id":2}','{"id":"a","id":"b"}']) expect(route(1,1,payload)).toBe(0);
});

it("uses whole symbol buckets and a single form for device-code spacing across clients",()=>{
  const alphabet="ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const counts=new Map<string,number>();
  for(let byte=0;byte<256;byte++){
    const code=bloodText("device_secret",32,new Uint8Array(8).fill(byte));
    if (byte>=256-256%alphabet.length) expect(code).toBe("-");
    else {
      const sym=alphabet[byte%alphabet.length]!;
      expect(code).toBe(sym.repeat(4)+"-"+sym.repeat(4));
      counts.set(sym,1+(counts.get(sym)??0));
    }
  }
  expect(counts.size).toBe(alphabet.length);
  expect(new Set(counts.values())).toEqual(new Set([Math.floor(256/alphabet.length)]));
  for(let i=0;i<24;i++){
    const code=generateUserCode();
    expect(code).toMatch(/^[A-HJKMNP-Z2-9]{4}-[A-HJKMNP-Z2-9]{4}$/);
    expect(formatDeviceCode("  "+code.toLowerCase().replace("-","")+" ")).toBe(code);
    expect(formatDeviceCode(code)).toBe(code);
  }
  expect([""," A ","ab-34567","ABCD1234","bad!","🍋"].map(formatDeviceCode))
    .toEqual(["","A","AB-34567","ABCD-1234","BAD!","🍋"]);
  for(const status of ["pending","approved","claimed","expired","revoked"]){
    const show=(exists=1,end=10)=>bloodNumber("device_view",exists,status,bloodReal(end),bloodReal(9));
    expect([show(),show(0),show(1,9),show(1,NaN)]).toEqual([["expired","revoked"].includes(status)?0:1,0,0,0]);
  }
});

it("checks repeated and wrong-typed fields even in nested control forms",()=>{
  const read=(kind:string,raw:string)=>bloodNumber("control_shape",kind,raw);
  for (const kind of ["account","email","poll","enroll","approve","accept","confirm","share","lower","object"]) {
    expect(read(kind,"{}")).toBe(1);
    expect(read(kind,'{"allowed_agents":[{"tier":"","ti\\u0065r":""}]}')).toBe(2);
    for (const raw of ["[]","null","false","{"]) expect(read(kind,raw)).toBe(0);
  }
  for(const [kind,key] of Object.entries({account:"issue_session",email:"email",enroll:"runtime",approve:"agent_name",
    accept:"invite_token",confirm:"handle",poll:"sig",lower:"agent_id"})){
    expect(read(kind,JSON.stringify({[key]:{}}))).toBe(3);
  }
  expect(read("other","{}")).toBe(3);
});

it("keeps authenticated signup and logout tied to the original session",()=>{
  const live=(provider:string,attached=1,same=1,csrf=1,expected=1)=>
    bloodNumber("session_principal",provider,attached,same,csrf,expected);
  for(const provider of ["email_otp","github","owner_token"]){
    expect(live(provider)).toBe(200);
    expect(live(provider,1,1,0)).toBe(403);
    expect(live(provider,1,1,1,0)).toBe(409);
    expect(live(provider,0)).toBe(provider==="github"?200:401);
    expect(live(provider,1,0)).toBe(provider==="github"?409:401);
  }
  expect(live("unknown")).toBe(401);
  for(const op of ["signup.code","signup.register","auth.logout"]){
    const action=(status:number,bound=0,ambiguous=0,mixed=0)=>
      bloodNumber("session_action",op,status,bound,ambiguous,mixed);
    expect(action(200,1)).toBe(1);
    expect(action(401)).toBe(2);
    expect(action(401,1)).toBe(401);
    expect(action(200,0,1)).toBe(401);
    expect(action(200,1,0,1)).toBe(403);
    for(const status of [403,409])expect(action(status)).toBe(status);
    expect(action(204)).toBe(401);
  }
  for(let plan=0;plan<5;plan++)for(let h=0;h<3;h++)for(let p=0;p<3;p++)for(let s=0;s<3;s++){
    expect(bloodNumber("registration_applied",plan,h,p,s)).toBe(
      Number(h===1 && p===1 && plan>=1 && plan<=3 && s===(plan===2?0:1)));
  }
});

it("expires a device mailbox only for the verified last receiver",()=>{
  const decide=(stage:number,bound:number,state:string,live:number)=>bloodNumber("device_revoke",stage,bound,state,bloodReal(live));
  expect(["active","revoked","pending",""].map(state=>decide(0,1,state,0))).toEqual([1,1,0,0]);
  expect([0,1,2,-1,0.25,NaN,Infinity].map(live=>decide(1,1,"revoked",live))).toEqual([3,2,2,0,0,0,0]);
  expect(decide(1,1,"active",0)).toBe(0);
  expect(decide(1,0,"revoked",0)).toBe(0);
});

it("rejects conflicting code aliases and distinguishes a changed device key from a prior claim",()=>{
  const code=(count:number,present=1,agrees=1)=>bloodNumber("device_selector",count,present,agrees);
  expect([code(0,0),code(1,0),code(1),code(2),code(2,1,0)]).toEqual([1,1,2,2,0]);
  const state=(s:string,end=1)=>bloodText("link_metadata",16,s,bloodReal(end),bloodReal(1));
  expect([state("pending"),state("pending",2),state("approved"),state("claimed"),state("revoked"),state("bad",2)])
    .toEqual(["expired","pending","expired","claimed","revoked","expired"]);
  const poll=(stamp:number)=>bloodNumber("link_input",1,bloodReal(stamp),1);
  expect([0,-1,0.5,1,1.5,Number.MAX_SAFE_INTEGER,2**53,NaN,Infinity].map(poll)).toEqual([0,0,0,1,0,1,0,0,0]);
  const conflict=(status:string,active=1,bound=1,end=2)=>bloodNumber("link_conflict",status,active,bound,bloodReal(end),bloodReal(1));
  expect([conflict("revoked"),conflict("approved",0),conflict("approved",1,1,0),conflict("approved",1,0),
    conflict("claimed"),conflict("approved")]).toEqual([1,1,2,3,4,5]);
  expect(bloodNumber("enrollment_limit","poll")).toBe(2);
});

it("checks device credentials before storage, before signature work and again after verification",()=>{
  const auth=(stage:number,complete=1,stamp=1,status="active",ok=1,replay=0)=>
    bloodNumber("device_auth",stage,complete,bloodReal(stamp),bloodReal(1),status,ok,replay);
  expect([auth(0),auth(0,0),auth(0,1,1.1),auth(0,1,NaN),auth(1,0),auth(1,1,1,"unknown"),auth(1),
    auth(2,1,1,"active",0,1),auth(2,1,1,"active",1,1),auth(2),auth(2,1,300002),auth(3)])
    .toEqual([1,2,3,3,4,5,1,6,7,1,3,0]);
});

it("selects one public wire refusal across the Relay and the Bridge",()=>{
  const problem=(cause:number,route="object")=>bloodText("control_problem",64,route,cause);
  expect([problem(2),problem(3,"poll"),problem(3,"enroll"),problem(3,"xxx"),problem(4),problem(5),
    problem(6),problem(7),problem(8),problem(9),problem(10),problem(4000)])
    .toEqual(["400:duplicate_json_keys","400:invalid_poll_payload","400:invalid_device_request","400:invalid_json",
      "403:acl_denied","400:invalid_seqs","400:invalid_acked_seq","400:invalid_group_seq","400:invalid_agent_ids",
      "400:agent_ids_required","413:payload_too_large","400:invalid_json"]);
});

it("ties the socket verdict to one still-pending connection and a valid time window",()=>{
  const ttl=(n:number)=>bloodNumber("socket_ttl",bloodReal(90000+n),bloodReal(90000));
  expect([NaN,-60001,-60000,0,0.1,60000,60001].map(ttl)).toEqual([0,0,60001,60001,60002,120001,0]);
  const outcome=(claim:number,open=1,pending=1,same=1,closed=0)=>
    bloodText("socket_admission",48,open,pending,same,closed,claim);
  expect([200,401,403,409,429,503].map(status=>outcome(status))).toEqual([
    "auth.ok","auth_timestamp_out_of_window","key_revoked","socket_auth_replayed",
    "request_window_unavailable","request_window_unavailable",
  ]);
  expect([outcome(200,0),outcome(200,1,0),outcome(200,1,1,0),outcome(200,1,1,1,1)])
    .toEqual(["ignore","ignore","key_revoked","key_revoked"]);
});

it("never changes the selected principal to an ambient cookie when credentials conflict",()=>{
  for(const scope of [0,1,2]){
    for(const cookie of [0,1]){
      expect(bloodNumber("credentials",scope,2,cookie,0,0)).toBe(4);
      expect(bloodNumber("credentials",scope,1,cookie,0,0)).toBe(scope===2?4:2);
      expect(bloodNumber("credentials",scope,1,cookie,1,1)).toBe(0);
      for(const signature of [0,1]){
        expect(bloodNumber("credentials",2,0,cookie,1,signature)).toBe(0);
        expect(bloodNumber("credentials",1,0,cookie,1,signature)).toBe(3);
      }
    }
  }
  expect(bloodNumber("credentials",2,0,1,0,0)).toBe(1);
  expect(bloodNumber("turn_principal",1,1)).toBe(200);
  expect(bloodNumber("turn_principal",0,1)).toBe(403);
  for(const mode of [1,2,4,5]){
    expect(bloodNumber("turn_principal",mode,0)).toBe(401);
    if(mode!==1)expect(bloodNumber("turn_principal",mode,1)).toBe(401);
  }
});
