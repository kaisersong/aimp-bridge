
import { it,expect,vi,afterEach } from "vitest";
import { mkdtempSync,rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AimpBridgeClient } from "../src/client.ts";
import { BridgeStore } from "../src/store.ts";
import { generateEd25519KeyPair } from "@aimp-relay/protocol";

const root:string[]=[];
const relay="https://relay.example.com";
const selected="alice";
const owner="alice.example.net";
const code="AC34-5678";
const candidate={agentName:"desk",requestedHandle:selected};
const setup=async()=>{
  const dir=mkdtempSync(join(tmpdir(),"enroll-proof-"));
  root.push(dir);
  const store=new BridgeStore(dir);
  const client=new AimpBridgeClient(store);
  const kp=await client.initKeyPair();
  const send=vi.fn();
  vi.stubGlobal("fetch",send);
  const claim={status:"approved",address:"desk@"+owner,handle:selected,
    device_id:"dev_"+"b".repeat(24),key_fingerprint:kp.keyFingerprint};
  return {client,store,send,claim,kp};
};
afterEach(()=>{
  vi.unstubAllGlobals();
  for(const dir of root.splice(0)) rmSync(dir,{recursive:true,force:true});
});

it("checks the identity of every enrollment step before storing it",async()=>{
  const {client,store,send,claim,kp}=await setup();
  const start={user_code:code,device_code:"local-only",key_fingerprint:kp.keyFingerprint,expires_in:600,
    poll_interval:2,verification_url:relay+"/link",verification_url_complete:relay+"/link?user_code="+code};
  const wrong=(await generateEd25519KeyPair()).keyFingerprint;
  for(const changes of [{key_fingerprint:wrong},{verification_url_complete:"https://other.example/link?user_code="+code},
    {poll_interval:0},{expires_in:2},{user_code:"bad"},{device_code:null},{error:"already_claimed"}]){
    send.mockResolvedValueOnce(Response.json({...start,...changes}));
    await expect(client.startEnrollment(relay,candidate)).rejects.toThrow("invalid_enrollment_response");
  }
  send.mockResolvedValueOnce(Response.json(start,{status:201}));
  expect(await client.startEnrollment(relay,candidate)).toEqual(start);
  const poll=()=>client.pollEnrollmentOnce(relay,start.device_code,candidate);
  send.mockResolvedValueOnce(Response.json({status:"authorization_pending"},{status:202}));
  expect(await poll()).toEqual({status:"pending"});
  for(const changes of [{key_fingerprint:wrong},{device_id:"other"},{key_fingerprint:null},{address:"desk@other.example.net"},
    {status:"authorization_pending"},{address:"desk@other.example.net",handle:"other"},{error:"already_claimed"}]){
    send.mockResolvedValueOnce(Response.json({...claim,...changes}));
    await expect(poll()).rejects.toThrow("invalid_enrollment_response");
    expect(store.loadConfig()).toBeNull();
  }
  send.mockResolvedValueOnce(Response.json(claim,{status:202}));
  await expect(poll()).rejects.toThrow("invalid_enrollment_response");
  send.mockResolvedValueOnce(new Response('{"handle":"other","\\u0068andle":"alice"}'));
  await expect(poll()).rejects.toThrow("duplicate_json_keys");
  send.mockResolvedValueOnce(Response.json(claim));
  expect(await poll()).toMatchObject({status:"approved",config:{address:claim.address,deviceId:claim.device_id}});
});

it("rejects a different displayed request or changed owner confirmation",async()=>{
  const {client,kp,send,claim}=await setup();
  const meta={user_code:code,agent_name:"desk",requested_handle:selected,key_fingerprint:kp.keyFingerprint,
    runtime:"test",alias:null,status:"pending",expires_at_ms:Date.now()+60000,relay_domain:"example.net"};
  send.mockResolvedValueOnce(Response.json({...meta,user_code:"ABCD-EF23"}));
  await expect(client.getLinkRequest(code,relay)).rejects.toThrow("invalid_enrollment_response");
  send.mockResolvedValueOnce(Response.json(meta));
  expect(await client.getLinkRequest("ac345678",relay)).toEqual(meta);
  expect(send.mock.calls[1]?.[0]).toMatch(/\/AC34-5678$/);
  const approve=()=>client.approveLinkRequest(code,kp.keyFingerprint,{relayUrl:relay,agentName:"desk",
    handle:selected,ownerToken:"fixture"});
  const result={...claim,owner_handle:selected,agent_id:"desk"};
  for(const changes of [{agent_id:"other",address:"other@"+owner},{owner_handle:"other"},
    {key_fingerprint:(await generateEd25519KeyPair()).keyFingerprint}]){
    send.mockResolvedValueOnce(Response.json({...result,...changes}));
    await expect(approve()).rejects.toThrow("invalid_enrollment_response");
  }
  send.mockResolvedValueOnce(Response.json(result));
  expect(await approve()).toMatchObject({address:claim.address,device_id:claim.device_id});
});

it("never leaks credentials in errors or replaces a concurrently selected account",async()=>{
  const {client,store,send}=await setup();
  const account={domain:"example.net",owner_token:"fixture_credential",handle:selected};
  const signup=()=>client.registerOwner(selected,{relayUrl:relay});
  send.mockResolvedValueOnce(Response.json({...account,handle:"other"}));
  await expect(signup()).rejects.toThrow("invalid_enrollment_response");
  send.mockResolvedValueOnce(Response.json({owner_token:account.owner_token},{status:500}));
  await expect(signup()).rejects.not.toThrow(account.owner_token);
  expect(store.loadOwnerCredentials()).toBeNull();
  const next={handle:"other",ownerToken:"other",relayUrl:relay,domain:account.domain,savedAt:new Date().toISOString()};
  send.mockImplementationOnce(async()=>{store.saveOwnerCredentials(next);return Response.json(account);});
  await expect(signup()).rejects.toThrow("enrollment_changed");
  expect(store.loadOwnerCredentials()).toEqual(next);
});

it("checks both key and active profile again at commit after a successful signed poll",async()=>{
  const {client,store,send,claim}=await setup();
  const other=new BridgeStore(store.dataDir);
  const cfg={relayUrl:relay,agentName:"new",address:"new@"+owner,handle:selected,runtime:"other",deviceId:"another"};
  const poll=()=>client.pollEnrollmentOnce(relay,"fixture",candidate);
  send.mockImplementationOnce(async()=>{other.saveConfig(cfg);return Response.json(claim);});
  await expect(poll()).rejects.toThrow("enrollment_changed");
  send.mockImplementationOnce(async()=>{other.saveKeyPair(await generateEd25519KeyPair());return Response.json(claim);});
  await expect(poll()).rejects.toThrow("enrollment_changed");
  expect(store.loadConfig()).toEqual(cfg);
});

it("returns the existing key to parallel initializers and refuses an outdated replacement",async()=>{
  const {store,kp}=await setup();
  const competitor=await generateEd25519KeyPair();
  expect(store.initializeKey(competitor,null,false)).toEqual(kp);
  expect(()=>store.initializeKey(competitor,null,true)).toThrow("enrollment_changed");
  expect(store.requireKeyPair()).toEqual(kp);
});
