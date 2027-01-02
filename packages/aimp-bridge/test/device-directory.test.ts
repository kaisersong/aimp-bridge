import { afterEach, describe, expect, it, vi } from "vitest";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { mkdtempSync, rmSync } from "node:fs";
import { createSignedRelayEnvelope, generateEd25519KeyPair, toAimpAgentUri } from "@aimp-relay/protocol";
import { AimpBridgeClient } from "../src/client.ts";
import { BridgeStore } from "../src/store.ts";
import { selectDevice } from "../src/device-directory.ts";

const peer="writer@studio.example.test",self="desk@viewer.example.test";
const key=await generateEd25519KeyPair(),other=await generateEd25519KeyPair();
const pin={address:peer,keyFingerprint:key.keyFingerprint,publicKeyB64:key.publicKeyB64,pinnedAt:new Date().toISOString()};
const row={device_id:"device",key_fingerprint:key.keyFingerprint,public_key_b64:key.publicKeyB64,runtime:"test"};
const second={...row,device_id:"second",key_fingerprint:other.keyFingerprint,public_key_b64:other.publicKeyB64};
const record={address:peer,aimp_uri:toAimpAgentUri(peer),online:false,devices:[row]};
const expected=key.keyFingerprint;
const queries=[
  {action:"reply",pin,expected}, {action:"inbox",expected}, {action:"service",expected,pin},
  {action:"participant",pin}, {action:"file",deviceId:row.device_id,key:row.public_key_b64,expected},
] as const;
afterEach(()=>{vi.restoreAllMocks();vi.unstubAllGlobals();});

describe.each(queries)("directory device selection for $action",query=>{
  it("checks the exact bound device across unrelated active keys",()=>{
    expect(selectDevice({...record,devices:[second,row]},peer,query)).toEqual(row);
    expect(selectDevice({...record,devices:[second]},peer,query)).toBeUndefined();
  });
  it("rejects a mismatched address, URI, stale device, ambiguous record or incorrect key material",()=>{
    const devices=[
      [row,row],[{...row,revoked_at:0}],[{...row,status:"disabled"}],[{...row,address:self}],
      [{...row,device_id:""}],[{...row,public_key_b64:other.publicKeyB64}],
    ];
    for (const bad of [{...record,address:self},{...record,aimp_uri:toAimpAgentUri(self)},
        ...devices.map(devices=>({...record,devices}))]) {
      expect(selectDevice(bad,peer,query)).toBeUndefined();
    }
  });
});

it("never invents a pin, chooses an unbound recipient arbitrarily, or accepts a file device alias",()=>{
  expect(selectDevice(record,peer,{action:"reply",expected})).toBeUndefined();
  expect(selectDevice(record,peer,{action:"service",expected,pin:undefined})).toBeUndefined();
  for(const action of ["participant","reply"] as const) {
    expect(selectDevice(record,peer,{action})).toEqual(row);
    expect(selectDevice({...record,devices:[row,second]},peer,{action})).toBeUndefined();
    expect(selectDevice(record,peer,{action,pin:{...pin,address:self}})).toBeUndefined();
  }
  const alias={...second,device_id:row.device_id};
  expect(selectDevice({...record,devices:[row,alias]},peer,queries[4])).toBeUndefined();
});

it("does not pin, append or notify on a mismatched first delivery, then accepts the original valid signature",async()=>{
  const dir=mkdtempSync(join(tmpdir(),"aimp-directory-"));
  try {
    const store=new BridgeStore(dir);
    store.saveConfig({relayUrl:"https://relay.example.test",handle:"viewer",agentName:"desk",address:self,deviceId:"local",runtime:"test"});
    store.saveKeyPair(other);
    const client=new AimpBridgeClient(store);
    const envelope=await createSignedRelayEnvelope({from:peer,to:self,senderKeyId:expected,
      privateKeyPkcs8B64:key.privateKeyPkcs8B64,
      payload:{aimp:"1.0",id:"evt_001",thread_id:"sample",act:"chat",body:"sample",source_level:"peer",
        from:toAimpAgentUri(peer),to:[toAimpAgentUri(self)],ts:new Date().toISOString()}});
    const raw=JSON.stringify(record);
    vi.stubGlobal("fetch",vi.fn()
      .mockResolvedValueOnce(new Response('{"devices":[],'+raw.slice(1)))
      .mockResolvedValueOnce(Response.json({...record,address:self}))
      .mockResolvedValueOnce(Response.json({...record,devices:[row,row]}))
      .mockResolvedValueOnce(Response.json(record)));
    for(let i=0;i<3;i++){
      await expect(client.processInboundEnvelope(envelope,true)).rejects.toThrow();
      expect(store.loadPins()).toEqual({});
      expect(store.loadInbox()).toHaveLength(0);
    }
    await client.processInboundEnvelope(envelope,true);
    expect(store.loadPins()[peer]?.keyFingerprint).toBe(expected);
    expect(store.loadInbox()).toHaveLength(1);
  } finally {
    rmSync(dir,{recursive:true,force:true});
  }
});

function openInbox(cleanup:(fn:()=>void)=>void) {
  const dir=mkdtempSync(join(tmpdir(),"aimp-inbox-snapshot-"));
  cleanup(()=>rmSync(dir,{recursive:true,force:true}));
  const store=new BridgeStore(dir);
  const cfg={relayUrl:"https://relay.example.test",handle:"viewer",agentName:"desk",address:self,deviceId:"local",runtime:"test"};
  store.saveConfig(cfg);
  store.saveKeyPair(other);
  const client=new AimpBridgeClient(store);
  const signed=async(n=1)=>({...await createSignedRelayEnvelope({from:peer,to:self,senderKeyId:expected,
    privateKeyPkcs8B64:key.privateKeyPkcs8B64,
    payload:{aimp:"1.0",id:"evt_00"+n,thread_id:"sample",act:"chat",body:"sample",source_level:"peer",
      from:toAimpAgentUri(peer),to:[toAimpAgentUri(self)],ts:new Date().toISOString()}}),id:"msg_1000_aabbcc"});
  return {store,client,cfg,signed};
}

for(const fault of ["relay","address","key","document"])it("does not cross a pending directory read after a changed "+fault,async({onTestFinished})=>{
  const {store,cfg,client,signed}=openInbox(onTestFinished);
  const input=await signed();
  vi.stubGlobal("fetch",vi.fn(async()=>{
    if(fault==="relay")store.saveConfig({...cfg,relayUrl:"https://other.example.test"});
    if(fault==="address")store.saveConfig({...cfg,address:"local@elsewhere.example.test"});
    if(fault==="key")store.saveKeyPair(key);
    if(fault==="document")input.id="msg_1000_ddffee";
    return Response.json(record);
  }));
  await expect(client.processInboundEnvelope(input,true)).rejects.toThrow(/enrollment_changed|document_changed/);
  expect(store.loadPins()).toEqual({});
  expect(store.loadInbox()).toHaveLength(0);
});

it("does not use one Relay ID for different signed messages even with distinct nonces",async({onTestFinished})=>{
  const {store,client,signed}=openInbox(onTestFinished);
  store.pinPeer(pin);
  const one=await signed(1);
  await client.processInboundEnvelope(one,true);
  await client.processInboundEnvelope(structuredClone(one),true);
  await expect(client.processInboundEnvelope(await signed(2),true)).rejects.toThrow("inbox_identity_conflict");
  expect(store.loadInbox()).toHaveLength(1);
});

it("rechecks the signing identity after signing and before submitting an ACK",async({onTestFinished})=>{
  const {store,cfg,client}=openInbox(onTestFinished);
  const fetch=vi.fn(async()=>Response.json({acked:1}));
  vi.stubGlobal("fetch",fetch);
  const action=client.ackPendingMessages(["msg_1000_aabbcc"]);
  store.saveConfig({...cfg,deviceId:"rotated"});
  await expect(action).rejects.toThrow("enrollment_changed");
  expect(fetch).not.toHaveBeenCalled();
});

it("does not use the next enrollment to repair receipts on a previous device's pending page",async({onTestFinished})=>{
  const {store,client,signed}=openInbox(onTestFinished);
  store.pinPeer(pin);
  const input=await signed();
  await client.processInboundEnvelope(input,true);
  const ack=vi.spyOn(client,"ackPendingMessages").mockResolvedValue({acked:1});
  vi.stubGlobal("fetch",vi.fn(async()=>{
    store.saveKeyPair(key);
    return Response.json({messages:[],reconfirm:[{id:input.id,sender_address:peer}]});
  }));
  await expect(client.getPendingMessages(undefined,undefined,{reconcileStored:true})).rejects.toThrow("enrollment_changed");
  expect(ack).not.toHaveBeenCalled();
});

it("checks that the returned public key really has the signed-in sender fingerprint",async({onTestFinished})=>{
  const {client,store,signed}=openInbox(onTestFinished);
  const forged={...record,devices:[{...row,key_fingerprint:other.keyFingerprint}]};
  vi.stubGlobal("fetch",vi.fn(async()=>Response.json(forged)));
  const valid=await signed();
  const input=await createSignedRelayEnvelope({from:peer,to:self,senderKeyId:other.keyFingerprint,
    privateKeyPkcs8B64:key.privateKeyPkcs8B64,payload:valid.payload});
  await expect(client.processInboundEnvelope(input,true)).rejects.toThrow("Cannot resolve sender key");
  expect(store.loadPins()).toEqual({});
  store.pinPeer({...pin,keyFingerprint:other.keyFingerprint});
  await expect(client.processInboundEnvelope(input,true)).rejects.toThrow("inbox_pin_changed");
  expect(store.loadInbox()).toHaveLength(0);
});

it("rechecks a stopped inbox consumer while signing a confirmed repair, even with the same key",async({onTestFinished})=>{
  const {store,client,signed}=openInbox(onTestFinished);
  store.pinPeer(pin);
  const envelope=await signed();
  await client.processInboundEnvelope(envelope,true);
  let enabled=true;
  const request=vi.fn(async()=>Response.json({messages:[],reconfirm:[{id:envelope.id,sender_address:peer}]}));
  vi.stubGlobal("fetch",request);
  const original=client.ackPendingMessages.bind(client);
  const ack=vi.spyOn(client,"ackPendingMessages").mockImplementation((...args)=>{
    const operation=original(...args);
    // The first synchronous check has passed. WebCrypto is still pending.
    enabled=false;
    return operation;
  });
  await expect(client.getPendingMessages(undefined,undefined,{
    reconcileStored:true,checkEnrollment:()=>enabled,
  })).rejects.toThrow("enrollment_changed");
  expect(ack).toHaveBeenCalledTimes(1);
  expect(request).toHaveBeenCalledTimes(1);
  expect(store.loadInbox()).toHaveLength(1);
});
