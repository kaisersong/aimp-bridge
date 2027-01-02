import {it, expect} from "vitest";
import {
  generateEd25519KeyPair,createSignedRelayEnvelope,verifyRelayEnvelope,
  createSignedGroupEnvelope,verifyGroupEnvelope,createSignedGroupRoster,verifyGroupRoster,
  createSignedGroupReceipt,verifyGroupReceipt,groupEnvelopeDigest,checkGroupBinding,canonicalize,
  type AimpEnvelope,
} from "../src/index.ts";

const sender="desk@studio.example.test", peer="bot@work.example.test";
const id="grp_"+"a".repeat(32);
const groupAddress=id+"@groups.example.test";
const now=1893456000000, sentAt=new Date(now).toISOString();
const pair=generateEd25519KeyPair();

function inner():AimpEnvelope {
  return {aimp:"1.0",act:"chat",source_level:"peer",id:"one",thread_id:"topic",body:"first",
    from:"agent://studio.example.test/desk",to:["agent://work.example.test/bot"],ts:sentAt};
}

it("retains the submitted direct payload and rejects changes during async verification",async()=>{
  const keys=await pair;
  const payload=inner();
  const create=createSignedRelayEnvelope({from:sender,to:peer,senderKeyId:keys.keyFingerprint,
    privateKeyPkcs8B64:keys.privateKeyPkcs8B64,payload,sentAt});
  payload.body="after call";
  const signed=await create;
  expect(signed.payload.body).toBe("first");
  expect((await verifyRelayEnvelope(signed,keys.publicKeyB64,{nowMs:now})).ok).toBe(true);
  const checked=verifyRelayEnvelope(signed,keys.publicKeyB64,{nowMs:now});
  await Promise.resolve();
  signed.payload.body="during check";
  expect(await checked).toMatchObject({ok:false,reason:"document_changed"});
});

it("retains the submitted group body and rejects an edit before verification returns",async()=>{
  const keys=await pair;
  const input={groupId:id,groupAddress,senderAgent:sender,senderMembershipId:"mem_test",
    privateKeyPkcs8B64:keys.privateKeyPkcs8B64,senderKeyId:keys.keyFingerprint,body:"first",sentAt};
  const create=createSignedGroupEnvelope(input);
  input.body="after call";
  const signed=await create;
  expect(signed.body).toBe("first");
  expect(await verifyGroupEnvelope(signed,keys.publicKeyB64,{nowMs:now})).toEqual({ok:true});
  const check=verifyGroupEnvelope(signed,keys.publicKeyB64,{nowMs:now});
  signed.body="during check";
  expect(await check).toMatchObject({ok:false,reason:"document_changed"});
});

it("never attaches the result of a completed check to a different receipt or representation",async()=>{
  const keys=await pair;
  const envelope=await createSignedGroupEnvelope({groupId:id,groupAddress,senderAgent:sender,senderMembershipId:"mem_test",
    privateKeyPkcs8B64:keys.privateKeyPkcs8B64,senderKeyId:keys.keyFingerprint,body:"first",sentAt});
  const receipt=await createSignedGroupReceipt({groupId:id,groupSeq:1,membershipVersion:1,
    msgSha256:await groupEnvelopeDigest(JSON.stringify(envelope)),relayPrivateKeyPkcs8B64:keys.privateKeyPkcs8B64});
  const binding=checkGroupBinding({envelope,receipt,group_id:id,group_seq:1,membership_version:1});
  const checked=verifyGroupReceipt(receipt,keys.publicKeyB64);
  receipt.group_seq=2;
  envelope.body="during binding";
  const [bound,result]=await Promise.allSettled([binding,checked]);
  expect(result).toMatchObject({status:"fulfilled",value:{ok:false,reason:"document_changed"}});
  expect(bound.status).toBe("rejected");
});

it("owns a stable snapshot of the roster and its nested member records",async()=>{
  const keys=await pair;
  const members=[{membership_id:"mem_a",agent_address:sender,owner_handle:"studio",public_key_b64:keys.publicKeyB64,
    key_fingerprint:keys.keyFingerprint,key_alg:"ed25519" as const,revoked_at:null}];
  const create=createSignedGroupRoster({groupId:id,membershipVersion:1,members,relayPrivateKeyPkcs8B64:keys.privateKeyPkcs8B64});
  members[0]!.owner_handle="changed";
  const roster=await create;
  expect(roster.members[0]!.owner_handle).toBe("studio");
  const check=verifyGroupRoster(roster,keys.publicKeyB64);
  roster.members[0]!.revoked_at=sentAt;
  expect(await check).toMatchObject({ok:false,reason:"document_changed"});
});

it("rejects sparse arrays like explicit undefined and reports cycles before recursion overflows",()=>{
  expect(()=>canonicalize(Array(2))).toThrow("array cannot contain undefined");
  const cycle:unknown[]=[];
  cycle.push(cycle);
  expect(()=>canonicalize(cycle)).toThrow("circular");
  const item={a:1};
  expect(canonicalize([item,item])).toBe('[{"a":1},{"a":1}]');
});

it("rejects accessor-based envelopes without executing a callback before or after validation",async()=>{
  const keys=await pair;
  let calls=0;
  const input={from:sender,to:peer,senderKeyId:keys.keyFingerprint,privateKeyPkcs8B64:keys.privateKeyPkcs8B64,
    payload:inner(),sentAt};
  const slot={get(){calls++;return "first";},enumerable:true};
  const signed=await createSignedRelayEnvelope(input);
  Object.defineProperty(input.payload,"body",slot);
  await expect(createSignedRelayEnvelope(input)).rejects.toThrow("invalid_document");
  const check=verifyRelayEnvelope(signed,keys.publicKeyB64,{nowMs:now});
  Object.defineProperty(signed.payload,"body",slot);
  expect(await check).toMatchObject({ok:false,reason:"document_changed"});
  expect((await verifyRelayEnvelope(signed,keys.publicKeyB64,{nowMs:now})).ok).toBe(false);
  expect(calls).toBe(0);
});
it("rejects a group sequence or proof that was replaced while reading a committed binding",async()=>{
  const keys=await pair;
  const envelope=await createSignedGroupEnvelope({groupId:id,groupAddress,senderAgent:sender,senderMembershipId:"mem_test",
    privateKeyPkcs8B64:keys.privateKeyPkcs8B64,senderKeyId:keys.keyFingerprint,body:"first",sentAt});
  const receipt=await createSignedGroupReceipt({groupId:id,groupSeq:1,membershipVersion:1,
    msgSha256:await groupEnvelopeDigest(JSON.stringify(envelope)),relayPrivateKeyPkcs8B64:keys.privateKeyPkcs8B64});
  for(const change of [{group_seq:2},{membership_version:2},{group_id:"other"},{envelope_json:"{}"},
      {receipt:{...receipt,group_seq:2}},{envelope:{...envelope,body:"other"}}]){
    const request={envelope,receipt,group_id:id,group_seq:1,membership_version:1};
    const verify=checkGroupBinding(request);
    Object.assign(request,change);
    await expect(verify).rejects.toThrow();
  }
  let calls=0;
  Object.defineProperty(receipt,"group_seq",{get(){calls++;return 1;},enumerable:true});
  expect((await verifyGroupReceipt(receipt,keys.publicKeyB64)).ok).toBe(false);
  expect(calls).toBe(0);
});
