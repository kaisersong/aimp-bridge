import { describe, it, expect } from "vitest";
import {
  generateEd25519KeyPair,
  generateGroupId,
  deriveShortGroupId,
  formatGroupAddress,
  validateGroupId,
  validateShortGroupId,
  validateGroupMentions,
  createSignedGroupEnvelope, checkGroupBinding, groupEnvelopeFields,
  verifyGroupEnvelope,
  createSignedGroupReceipt,
  verifyGroupReceipt,
  createSignedGroupRoster,
  verifyGroupRoster,
  sha256Hex,
} from "../src/index.ts";

describe("AIMP Group G1 protocol primitives", () => {
  it("generates and validates 128-bit group IDs, short IDs, and group addresses", () => {
    const gid = generateGroupId();
    expect(validateGroupId(gid)).toBe(true);
    const shortId = deriveShortGroupId(gid);
    expect(validateShortGroupId(shortId)).toBe(true);
    expect(formatGroupAddress(gid, "aimp.space")).toBe(`${gid}@groups.aimp.space`);
    expect(validateGroupId("grp_short")).toBe(false);
    expect(validateShortGroupId("bad")).toBe(false);
  });

  it("enforces GRL-05 mention rules: <= 5 deduplicated federated targets and no @all/@everyone/@here", () => {
    const ok = validateGroupMentions([
      "@bob@team.aimp.space",
      "alice@team.aimp.space",
      "bob@team.aimp.space",
    ]);
    expect(ok).toEqual({
      ok: true,
      normalized: ["alice@team.aimp.space", "bob@team.aimp.space"],
    });

    for (const banned of ["@all", "all", "@EVERYONE", "@here"]) {
      const res = validateGroupMentions([banned]);
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.code).toBe("mention_all_forbidden");
    }

    const tooMany = validateGroupMentions([
      "a1@u.aimp.space",
      "a2@u.aimp.space",
      "a3@u.aimp.space",
      "a4@u.aimp.space",
      "a5@u.aimp.space",
      "a6@u.aimp.space",
    ]);
    expect(tooMany.ok).toBe(false);
    if (!tooMany.ok) expect(tooMany.code).toBe("too_many_mentions");
  });

  it("signs and verifies GroupEnvelope, rejecting tampering, expiry, wrong keys, and unknown sig_alg", async () => {
    const sender = await generateEd25519KeyPair();
    const other = await generateEd25519KeyPair();
    const gid = generateGroupId();
    const gaddr = formatGroupAddress(gid, "aimp.space");
    const now = Date.parse("2027-01-01T00:00:00.000Z");

    const env = await createSignedGroupEnvelope({
      groupId: gid,
      groupAddress: gaddr,
      senderMembershipId: "mem_001",
      senderAgent: "dev@alice.aimp.space",
      senderKeyId: sender.keyFingerprint,
      privateKeyPkcs8B64: sender.privateKeyPkcs8B64,
      body: "API schema updated to v2.",
      mentions: ["fe@carol.aimp.space"],
      sentAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 3600_000).toISOString(),
    });

    expect(await verifyGroupEnvelope(env, sender.publicKeyB64, { nowMs: now + 1000 })).toEqual({ ok: true });
    expect((await verifyGroupEnvelope(env, other.publicKeyB64, { nowMs: now + 1000 })).reason).toBe("invalid_signature");
    expect((await verifyGroupEnvelope({ ...env, body: "tampered" }, sender.publicKeyB64, { nowMs: now + 1000 })).reason).toBe("body_hash_mismatch");
    expect((await verifyGroupEnvelope({ ...env, sender_membership_id: "mem_999" }, sender.publicKeyB64, { nowMs: now + 1000 })).reason).toBe("invalid_signature");
    expect((await verifyGroupEnvelope(env, sender.publicKeyB64, { nowMs: now + 7200_000 })).reason).toBe("envelope_expired");

    // CTO hardening: future clock skew, excessive TTL, and exact group_address match
    const futureEnv = await createSignedGroupEnvelope({
      groupId: gid,
      groupAddress: gaddr,
      senderMembershipId: "mem_001",
      senderAgent: "dev@alice.aimp.space",
      senderKeyId: sender.keyFingerprint,
      privateKeyPkcs8B64: sender.privateKeyPkcs8B64,
      body: "future msg",
      sentAt: new Date(now + 10 * 60_000).toISOString(),
      expiresAt: new Date(now + 70 * 60_000).toISOString(),
    });
    expect((await verifyGroupEnvelope(futureEnv, sender.publicKeyB64, { nowMs: now })).reason).toBe("sent_at_in_future");

    const longTtlEnv = await createSignedGroupEnvelope({
      groupId: gid,
      groupAddress: gaddr,
      senderMembershipId: "mem_001",
      senderAgent: "dev@alice.aimp.space",
      senderKeyId: sender.keyFingerprint,
      privateKeyPkcs8B64: sender.privateKeyPkcs8B64,
      body: "long ttl",
      sentAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 30 * 24 * 3600_000).toISOString(),
    });
    expect((await verifyGroupEnvelope(longTtlEnv, sender.publicKeyB64, { nowMs: now })).reason).toBe("ttl_exceeds_limit");
    expect((await verifyGroupEnvelope(env, sender.publicKeyB64, { nowMs: now + 1000, expectedGroupAddress: gaddr })).ok).toBe(true);
    expect((await verifyGroupEnvelope(env, sender.publicKeyB64, { nowMs: now + 1000, expectedGroupAddress: `${gid}@groups.evil.test` })).reason).toBe("group_address_mismatch");

    // Fail-closed on unknown sig_alg
    const unknownAlg = { ...env, sig_alg: "ml-dsa-99" as unknown as "ed25519" };
    expect((await verifyGroupEnvelope(unknownAlg, sender.publicKeyB64, { nowMs: now + 1000 })).reason).toBe("unsupported_sig_alg");
  });

  it("signs and verifies Relay GroupReceipt and GroupRoster with tamper & unknown alg rejection", async () => {
    const relay = await generateEd25519KeyPair();
    const member = await generateEd25519KeyPair();
    const gid = generateGroupId();
    const msgHash = await sha256Hex("hello group");

    const receipt = await createSignedGroupReceipt({
      groupId: gid,
      groupSeq: 42,
      membershipVersion: 3,
      msgSha256: msgHash,
      relayPrivateKeyPkcs8B64: relay.privateKeyPkcs8B64,
    });
    expect(await verifyGroupReceipt(receipt, relay.publicKeyB64)).toEqual({ ok: true });
    expect((await verifyGroupReceipt({ ...receipt, group_seq: 43 }, relay.publicKeyB64)).reason).toBe("invalid_signature");
    expect((await verifyGroupReceipt({ ...receipt, sig_alg: "unknown" as unknown as "ed25519" }, relay.publicKeyB64)).reason).toBe("unsupported_sig_alg");

    const roster = await createSignedGroupRoster({
      groupId: gid,
      membershipVersion: 3,
      members: [
        {
          membership_id: "mem_001",
          agent_address: "dev@alice.aimp.space",
          owner_handle: "alice",
          public_key_b64: member.publicKeyB64,
          key_fingerprint: member.keyFingerprint,
          key_alg: "ed25519",
          revoked_at: null,
        },
      ],
      relayPrivateKeyPkcs8B64: relay.privateKeyPkcs8B64,
    });
    expect(await verifyGroupRoster(roster, relay.publicKeyB64)).toEqual({ ok: true });
    expect(
      (
        await verifyGroupRoster(
          {
            ...roster,
            members: [{ ...roster.members[0]!, revoked_at: "2027-01-01T00:00:00.000Z" }],
          },
          relay.publicKeyB64,
        )
      ).reason,
    ).toBe("invalid_signature");
  });
});

it("keeps signed commit and membership numbers exact in both directions",async()=>{
  const relay=await generateEd25519KeyPair();
  const max=Number.MAX_SAFE_INTEGER;
  const base={groupId:generateGroupId(),membershipVersion:max,relayPrivateKeyPkcs8B64:relay.privateKeyPkcs8B64};
  const args={...base,groupSeq:max,msgSha256:"a".repeat(64)};
  const receipt=await createSignedGroupReceipt(args);
  expect(await verifyGroupReceipt(receipt,relay.publicKeyB64)).toEqual({ok:true});
  const roster=await createSignedGroupRoster({...base,members:[]});
  expect(await verifyGroupRoster(roster,relay.publicKeyB64)).toEqual({ok:true});
  for(const invalid of [0,-1,1.5,max+1,Infinity,NaN]){
    await expect(createSignedGroupReceipt({...args,groupSeq:invalid})).rejects.toThrow(/groupSeq/);
    await expect(createSignedGroupRoster({...base,members:[],membershipVersion:invalid})).rejects.toThrow(/membershipVersion/);
    expect((await verifyGroupReceipt({...receipt,group_seq:invalid},relay.publicKeyB64)).reason).toBe("invalid_group_seq");
    expect((await verifyGroupRoster({...roster,membership_version:invalid},relay.publicKeyB64)).reason).toBe("invalid_membership_version");
  }
  await expect(createSignedGroupReceipt({...args,committedAt:"bad"})).rejects.toThrow("invalid_committed_at");
  const bad={...roster,members:[null]} as unknown as typeof roster;
  expect((await verifyGroupRoster(bad,relay.publicKeyB64)).reason).toBe("unsupported_member_key_alg");
});

it("rejects a broadcast hidden after deduplication and counts distinct mentions only",()=>{
  const names=["c","a","d","b","e"].map(x=>x+"@friends.aimp.example");
  const list=[...names,...names.map(x=>" @"+x.toUpperCase()+" ")];
  expect(validateGroupMentions(list)).toEqual({ok:true,normalized:[...names].sort()});
  expect(validateGroupMentions([...list,"@@HeRe"])).toMatchObject({ok:false,code:"mention_all_forbidden"});
  expect(validateGroupMentions([...list,"f@friends.aimp.example"])).toMatchObject({ok:false,code:"too_many_mentions"});
  expect(validateGroupMentions(["\u00a0@\u3000"+names[0]+"\u00a0",names[0]])).toEqual({ok:true,normalized:[names[0]]});
  expect(validateGroupMentions(["@  "+names[0]])).toEqual({ok:true,normalized:[names[0]]});
});

it("binds receipts to exact stored envelopes, even for a non-compact direct sender",async()=>{
  const sender=await generateEd25519KeyPair(),relay=await generateEd25519KeyPair();
  const id=generateGroupId();
  const envelope=await createSignedGroupEnvelope({groupId:id,groupAddress:formatGroupAddress(id,"aimp.example"),
    senderMembershipId:"mem_fixture_a",senderAgent:"a@owner.aimp.example",senderKeyId:sender.keyFingerprint,
    body:"same text",idempotencyKey:"record-1",privateKeyPkcs8B64:sender.privateKeyPkcs8B64});
  const compact=JSON.stringify(envelope),pretty=JSON.stringify(envelope,null,2);
  const sign=async(raw:string)=>createSignedGroupReceipt({groupId:id,groupSeq:4,membershipVersion:7,
    msgSha256:await sha256Hex(raw),relayPrivateKeyPkcs8B64:relay.privateKeyPkcs8B64});
  const exact={...groupEnvelopeFields(compact),group_seq:4,group_id:id,membership_version:7,receipt:await sign(compact)};
  expect(exact.envelope_json).toBeUndefined();
  await checkGroupBinding(exact);
  await checkGroupBinding({...exact,...groupEnvelopeFields(pretty),receipt:await sign(pretty)});
  const another=JSON.stringify({...envelope,idempotency_key:"record-2"});
  const duplicate=compact.replace("{",'{"body":"prior",');
  for(const change of [
    {group_id:generateGroupId()},{group_seq:3},{membership_version:9},{receipt:await sign(envelope.body)},
    {receipt:await sign(pretty)},{receipt:await sign(another),envelope_json:another},
    {receipt:await sign(duplicate),envelope_json:duplicate},
  ]){
    const input={...exact,...change};
    expect(await verifyGroupReceipt(input.receipt,relay.publicKeyB64)).toMatchObject({ok:true});
    await expect(checkGroupBinding(input)).rejects.toThrow(/mismatch/);
  }
});

it("refuses ambiguous active rosters before signing or trusting them",async()=>{
  const relay=await generateEd25519KeyPair();
  const member={membership_id:"mem_1",agent_address:"desk@studio.example.test",owner_handle:"studio",
    public_key_b64:relay.publicKeyB64,key_fingerprint:relay.keyFingerprint,key_alg:"ed25519" as const,revoked_at:null};
  const request={groupId:generateGroupId(),membershipVersion:3,members:[member],relayPrivateKeyPkcs8B64:relay.privateKeyPkcs8B64};
  const signed=await createSignedGroupRoster(request);
  const second={...member,membership_id:"mem_2"};
  for(const members of [
    [member,member],[member,second],[{...member,owner_handle:"other"}],[{...member,membership_id:"  "}],
    [{...member,revoked_at:"bad"}],[{...member,agent_address:"unbound"}],
    [{...member,public_key_b64:""}],[{...member,key_fingerprint:""}],
    Array.from({length:101},(_,i)=>({...member,membership_id:"mem_"+i,agent_address:"a"+i+"@studio.example.test"})),
  ]){
    await expect(createSignedGroupRoster({...request,members})).rejects.toThrow("invalid_members");
    expect(await verifyGroupRoster({...signed,members},relay.publicKeyB64)).toEqual({ok:false,reason:"invalid_members"});
  }
  await expect(createSignedGroupRoster({...request,issuedAt:"bad"})).rejects.toThrow("invalid_members");
  const prior={...second,revoked_at:"2026-12-01T00:00:00.000Z"};
  const historical=await createSignedGroupRoster({...request,members:[prior,member]});
  expect(await verifyGroupRoster(historical,relay.publicKeyB64)).toEqual({ok:true});
});

it("uses the same exact group name and Relay suffix before signing and on receipt",async()=>{
  const gid=generateGroupId(),sender=await generateEd25519KeyPair();
  const data={groupId:gid,groupAddress:formatGroupAddress(gid," Example.Test "),
    senderMembershipId:"mem_t",senderAgent:"desk@owner.example.test",senderKeyId:sender.keyFingerprint,
    body:"hello",privateKeyPkcs8B64:sender.privateKeyPkcs8B64};
  expect(deriveShortGroupId(gid)).toBe("g"+gid.slice(4,12));
  expect(data.groupAddress).toBe(gid+"@groups.example.test");
  const signed=await createSignedGroupEnvelope(data);
  for(const invalid of ["",".","-bad.test","test..invalid","relay.example/other","a.example@fake.test",
    "relay.example:5000","x".repeat(64)+".test","x.y.","x.y\u0000z","内网.example"]){
    const group_address=gid+"@groups."+invalid;
    expect(()=>formatGroupAddress(gid,invalid)).toThrow();
    expect(await verifyGroupEnvelope({...signed,group_address},sender.publicKeyB64)).toMatchObject({
      ok:false,reason:"invalid_group_address",
    });
    await expect(createSignedGroupEnvelope({...data,groupAddress:group_address})).rejects.toThrow("invalid_group_address");
  }
});
