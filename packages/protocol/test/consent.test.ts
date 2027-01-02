import { expect, it } from "vitest";
import { consentPrompt,consentReceipt,planConsent } from "../src/consent.ts";

const id = "a".repeat(32);
const request = {action:"request",peer:"peer-x",agent:"editor_1",tier:"L2",reason:" review "};
const pair = {...request,action:"request_both",return_agent:"local",outbound_tier:"L1",return_tier:"L3"};
const check = (data:unknown,device="local")=>planConsent("permission",JSON.stringify(data),"self",device);
const owner = (data:unknown)=>planConsent("owner",JSON.stringify(data),"self");

it("keeps directed requests, both directions and owner credentials separate",()=>{
  expect(check(request)).toMatchObject({ok:true,action:"request",reason:"review"});
  expect(check(pair)).toMatchObject({ok:true,action:"request_both",reason:"review"});
  expect(check(pair,"other")).toEqual({ok:false,error:"invalid_bilateral_request"});
  expect(check(pair,"")).toMatchObject({ok:true});
  for(const patch of [{extra:true},{peer:"self"},{peer:"other_owner"},{tier:"L1"},{tier:"l3"},
    {return_agent:null},{agent:"A"},{outbound_tier:"L4"},{return_tier:"L0"},{reason:"\t"}]){
    expect(check({...pair,...patch})).toEqual({ok:false,error:"invalid_bilateral_request"});
  }
  for(const patch of [{peer:"self"},{return_agent:"local"},{bilateral:false},{tier:"L1"}]){
    expect(check({...request,...patch})).toEqual({ok:false,error:"invalid_permission_request"});
  }
  expect(check({...request,action:"lower",tier:"L1"})).toMatchObject({ok:true,status:"lowered"});
  expect(check({...request,action:"lower",tier:"L3"})).toEqual({ok:false,error:"invalid_downgrade"});
  expect(check({action:"accept_both",id,other:1})).toMatchObject({ok:false});
  expect(check({action:"revoke",id})).toEqual({ok:false,error:"invalid_decision"});
  expect(owner({action:"revoke",id})).toMatchObject({ok:true,action:"revoke"});
  expect(owner({action:"accept",id})).toEqual({ok:false,error:"owner_link_code_invalid"});
  expect(owner({action:"accept",id,code:"b".repeat(12)})).toMatchObject({ok:true,action:"accept"});
  expect(owner({action:"accept_both",id})).toEqual({ok:false,error:"invalid_owner_link_action"});
  expect(owner({action:"request",peer:"self"})).toEqual({ok:false,error:"invalid_peer"});
});
it("checks every original field and preserves the 120 UTF-16 unit limit after whitespace trimming",()=>{
  for (const [reason,success] of [["😀".repeat(60),true],["😀".repeat(61),false],["\ntext\t",true],
    ["a\tb",false],["a\u202eb",false],["x\u2069",false],["a\u3000b",true],["\uFEFF",false]] as const) {
    expect(check({...pair,reason}).ok).toBe(success);
  }
  for (const suffix of ["","_both"]) {
    for(const action of ["accept","decline","withdraw"]) {
      expect(check({action:action+suffix,id})).toMatchObject({ok:true,action:action+suffix});
      expect(check({action:action+suffix,id:id.toUpperCase()})).toMatchObject({ok:false});
    }
  }
  expect(planConsent("permission",'{"action":"accept","\\u0061ction":"decline"}',"self"))
    .toEqual({ok:false,error:"invalid_json"});
  expect(planConsent("permission"," ".repeat(2048)+"{}","self")).toEqual({ok:false,error:"invalid_json"});
});

it("only prompts the matching, unique role on a live directional or bilateral request",()=>{
  for (const paired of [false,true]) for(const action of ["accept","withdraw","decline"]) {
    const row={status:"pending",id,expires_at:Date.now()+60000,tier:"L2",reason:"review",
      ...(paired ? {requester_handle:"first",recipient_handle:"second",requester_agent:"mobile",
         recipient_agent:"desk",outbound_tier:"L1",return_tier:"L2"} :
         {owner_handle:"second",friend_handle:"first",agent_id:"desk"})};
    const actor=action==="withdraw"?"first":"second";
    const input={actor,action:action+(paired?"-both":""),target:id,argc:2,bilateral:"enabled",rows:[row]};
    const check=(data:object)=>consentPrompt("permission",{...input,...data});
    expect(check({})).toBe(16);
    for(const data of [{actor:"other"},{actor:actor==="first"?"second":"first"},{rows:[row,row]},
      {rows:[{...row,expires_at:Date.now()}]},{rows:[{...row,tier:"L1"}]},
      {rows:[{...row,status:"accepted"}]},{reason:"other"},{argc:3}]){
      expect(check(data)).toBe(paired?7:8);
    }
    if (paired) expect(check({bilateral:""})).toBe(4);
  }
});

it("pins owner decisions and accepts only action-specific terminal states",()=>{
  const request={id,status:"pending",requester:"someone",expires_at:Date.now()+60000};
  const peer={status:"active",handle:"someone",owner_link:request};
  const prompt=(action:string,contacts:unknown[])=>consentPrompt("owner",{actor:"self",target:id,action,contacts});
  expect(prompt("accept",[peer])).toBe(16);
  expect(prompt("accept",[peer,peer])).toBe(1);
  expect(prompt("withdraw",[peer])).toBe(3);
  expect(prompt("revoke",[peer])).toBe(3);
  expect(prompt("revoke",[{...peer,owner_link:{...request,status:"active",expires_at:null}}])).toBe(16);
  for(const action of ["request","accept","decline","withdraw","revoke","lower","request_both","accept_both","decline_both","withdraw_both"]) {
    const state:Record<string,string>={request:"pending",accept:"accepted",decline:"declined",withdraw:"withdrawn",revoke:"revoked",lower:"lowered"};
    const status=state[action.replace("_both","")]!;
    const packet=action==="lower"?{status}:{id,status};
    expect(consentReceipt("permission",action,id,packet)).toBe(action==="revoke"?0:1);
    expect(consentReceipt("permission",action,id,{...packet,status:"active"})).toBe(0);
    expect(consentReceipt("permission",action,id,{...packet,code:"0".repeat(12)})).toBe(0);
    if(!action.startsWith("request"))
      expect(consentReceipt("permission",action,id,{...packet,id:"2".repeat(32)})).toBe(0);
  }
  const receipt=(action:string,status:string,extra:object={})=>consentReceipt("owner",action,id,{id,status,...extra});
  expect(receipt("request","pending",{code:"a".repeat(12),expires_at:request.expires_at})).toBe(2);
  expect(receipt("accept","active")).toBe(1);
  expect(receipt("accept","accepted")).toBe(0);
  expect(receipt("withdraw","revoked")).toBe(0);
  expect(receipt("revoke","revoked")).toBe(1);
  expect(receipt("revoke","revoked",{code:"a".repeat(12)})).toBe(0);
});

it("compiles distinct database actions for owner, directed and bilateral confirmations",()=>{
  expect(owner({action:"accept",id,code:"f".repeat(12)})).toMatchObject({
    ok:true,status:"active",effect:{scope:"owner",role:"responder",writes:0}});
  expect(check({action:"accept",id})).toMatchObject({
    ok:true,status:"accepted",effect:{scope:"directed",role:"responder",writes:1}});
  expect(check({action:"accept_both",id})).toMatchObject({
    ok:true,status:"accepted",effect:{scope:"bilateral",role:"responder",writes:2}});
  expect(check({action:"withdraw_both",id})).toMatchObject({
    ok:true,status:"withdrawn",effect:{scope:"bilateral",role:"initiator",writes:0}});
  expect(owner({action:"revoke",id})).toMatchObject({
    ok:true,status:"revoked",effect:{scope:"owner",role:"participant",writes:0}});
});
it("rejects mixed grant, approval and pairing shapes before any mutation",()=>{
  for(const extra of [{peer:"someone"},{tier:"L2"},{code:"a".repeat(12)},{agent:"desk"},{return_tier:"L3"}]){
    expect(check({action:"accept",id,...extra})).toMatchObject({ok:false});
    expect(owner({action:"decline",id,...extra})).toMatchObject({ok:false});
  }
  expect(owner({action:"request",peer:"other",tier:"L3"})).toMatchObject({ok:false});
  expect(owner({action:"accept",id,code:"a".repeat(12),peer:"other"})).toMatchObject({ok:false});
  for(const patch of [{peer:"wrong_handle"},{peer:"alice-"},{code:"a".repeat(12)},{outbound_tier:"L2"}])
    expect(check({...request,...patch})).toMatchObject({ok:false});
  expect(check({...request,action:"lower",tier:"L1",peer:"self"})).toMatchObject({ok:false});
  expect(planConsent("permission",JSON.stringify(request),"")).toMatchObject({ok:false});
});
