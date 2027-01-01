import { describe, it, expect } from "vitest";
import {
  generateEd25519KeyPair,
  generateGroupId,
  deriveShortGroupId,
  formatGroupAddress,
  validateGroupId,
  validateShortGroupId,
  validateGroupMentions,
  createSignedGroupEnvelope,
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
