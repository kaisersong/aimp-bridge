import {it,expect,vi,afterEach} from "vitest";
import {parseArgs} from "../src/cli-options.ts";
import {verifyCurrentEmail} from "../src/verify-email.ts";
import {deviceEmail} from "../src/device-email.ts";
import {owner} from "../src/owner.ts";
import type {AimpBridgeClient} from "../src/client.ts";

afterEach(()=>vi.unstubAllGlobals());
const creds={handle:"alice",relayUrl:"https://relay.example.test",ownerToken:"fixture",domain:"example.test",savedAt:""};
const address="desk@alice.example.test";
const cfg={handle:"alice",deviceId:"dev_one",relayUrl:creds.relayUrl,address};
const confirm=async()=>"";

it("rejects competing credential, profile or account flags without losing repeated shares",()=>{
  for(const cmd of ["init","login","enroll","owner","owner-register","owner-approve","owner-verify-email","friend-confirm","friend-accept","approve"]){
    expect(()=>parseArgs([cmd,"--data-dir","one","--data-dir","other"])).toThrow("参数不可重复");
  }
  expect(parseArgs(["friend-accept","--share","A","--share","B"]).flags.share).toBe("B");
});

it("rejects ambiguous or loosely typed owner email confirmations",async()=>{
  const person={handle:"alice",email:"alice@example.test"};
  const send=vi.fn();vi.stubGlobal("fetch",send);
  for(const receipt of [JSON.stringify({...person,email_verified:"false"}),
    '{"handle":"other","handle":"alice","email":"alice@example.test","email_verified":true}',
    JSON.stringify({...person,email_verified:true,error:"expired"})]){
    send.mockResolvedValueOnce(Response.json(person))
      .mockResolvedValueOnce(Response.json({challenge_id:"challenge"}))
      .mockResolvedValueOnce(new Response(receipt));
    await expect(verifyCurrentEmail(creds,async()=>"01234567")).rejects.toThrow("confirmation unavailable");
  }
});

it("fails closed on duplicate mailbox evidence or a success frame that also reports an error",async()=>{
  for (const text of ['{"email_verified":false,"email_verified":true}',
    '{"email_verified":true,"error":"denied"}','{"email_verified":true,"sent":true,"expires_in":600}']){
    const client={store:{requireConfig:()=>cfg,requireKeyPair:()=>({keyFingerprint:"fixture"})},
      signedFetch:async()=>new Response(text)} as unknown as AimpBridgeClient;
    await expect(deviceEmail(client,["request"],{},confirm)).rejects.toThrow("invalid_email_verification_status");
  }
});

it("does not apply a consent when the signing device key changed during confirmation",async()=>{
  let fp="old";
  const signedFetch=vi.fn(async()=>Response.json({}));
  const client={store:{requireConfig:()=>cfg,requireKeyPair:()=>({keyFingerprint:fp})},
    listFriends:async()=>({own_agents:[],friends:[{handle:"bob",status:"active",owner_link:null}]}),
    signedFetch} as unknown as AimpBridgeClient;
  await expect(owner(client,["request","bob"],{},async()=>{fp="new";return ""})).rejects.toThrow("账号已变化");
  expect(signedFetch).not.toHaveBeenCalled();
});

import {pinOwner,watchEnrollment} from "../src/cli-enroll.ts";
import {capabilities,enterBridge,pollAction} from "../src/cli-options.ts";
import type {BridgeStore} from "../src/store.ts";

it("checks competing command sources before opening the local profile",()=>{
  expect(enterBridge(["--version"])).toEqual({early:"version"});
  expect(enterBridge(["__proto__"])).toEqual({early:"help"});
  expect(enterBridge(["login","--name","desk","--timeout","200"])).toMatchObject({plan:2});
  expect(enterBridge(["enroll","--agent","desk"])).toMatchObject({plan:1});
  expect(capabilities(false,true)).toMatchObject({reply_tracking_v1:false,desktop_hook_v1:false});
  expect(capabilities(true,true)).toMatchObject({reply_tracking_v1:true,desktop_hook_v1:true});
  for(const args of [
    ["login","--timeout","0"],["enroll","--timeout","9999999999999999"],["owner-register","--email"],
    ["login","--name","a","--agent","b"],["enroll","--timeout","NaN"],
    ["owner-approve","one","--user-code","two"],["owner-register","alice","--handle","bob","--email","a@example.test"],
    ["friend-confirm","--address","a","--handle","b"],["owner-verify-email","--relay","https://other.example.test"],
    ["init","--force","no"],["approve","one","--id","two"],
  ])expect(()=>enterBridge(args)).toThrow();
});

it("stops the owner flow if the selected account changes during the prompt",async()=>{
  let active=creds;
  const current=pinOwner({loadOwnerCredentials:()=>active} as unknown as BridgeStore);
  const send=vi.fn().mockResolvedValueOnce(Response.json({handle:"alice",email:"alice@example.test"}))
    .mockResolvedValueOnce(Response.json({challenge_id:"challenge"}));
  vi.stubGlobal("fetch",send);
  await expect(verifyCurrentEmail(creds,async()=>{
    active={...creds,ownerToken:"rotated"};
    return "12345678";
  },current)).rejects.toThrow("enrollment_changed");
  expect(send).toHaveBeenCalledTimes(2);
});

it("expires the pending device grant before consuming it even when a timer wakes up late",async()=>{
  for(const fault of ["expired","late","replaced","key","agent","pending","ok"]){
    let t=0,fp="first",profile=cfg,posts=0;
    const read=()=>({keyFingerprint:fp});
    const client={store:{requireKeyPair:read,loadKeyPair:read,loadConfig:()=>profile},
      startEnrollment:async()=>({device_code:"fixture",expires_in:10,poll_interval:2,key_fingerprint:fp}),
      pollEnrollmentOnce:async(_a:string,_b:string,_m:object,current:()=>void)=>{
        if(fault==="key")fp="second";
        if(fault==="late")t+=10000;
        current();posts++;
        return fault==="pending" && posts===1?{status:"pending"}:{status:"approved",config:profile};
      }} as unknown as AimpBridgeClient;
    const result=watchEnrollment(client,creds.relayUrl,{agentName:"desk",runtime:"test"},
      fault==="expired"?1000:120000,()=>{},()=>t,async ms=>{
        t+=ms;
        if(fault==="replaced")profile={...cfg,deviceId:"dev_two"};
        if(fault==="agent")t+=10000;
      });
    if(fault==="ok" || fault==="pending"){
      expect(await result).toEqual(cfg);
      expect(posts).toBe(fault==="ok"?1:2);
      expect(t).toBe(posts*2000);
    }else{
      await expect(result).rejects.toThrow(/enrollment_changed|timed out/);
      expect(posts).toBe(0);
    }
  }
  expect(pollAction(10000,60000,10,2,0)).toBe(0);
  expect(pollAction(100,60000,10,0,0)).toBe(0);
  expect(pollAction(100,60000,10,2,200)).toBe(0);
});
