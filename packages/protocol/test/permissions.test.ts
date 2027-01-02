import { describe, expect, it } from "vitest";
import {
  DEFAULT_FRIEND_PERMISSION_TIER,
  MAX_ENVELOPE_BYTES,
  bytesToBase64,
  createSignedRelayEnvelope,
  evaluatePermissionGate,
  generateEd25519KeyPair,
  normalizePermissionTier,
  permissionTierName,
  sha256Hex,
  validateInlineAttachments,
  verifyRelayEnvelope,
  type AimpEnvelope,
} from "../src/index.ts";

function makeInner(act: AimpEnvelope["act"], overrides?: Partial<AimpEnvelope>): AimpEnvelope {
  return {
    aimp: "1.0",
    id: "evt_perm_001",
    thread_id: "thr_perm_001",
    from: "agent://bob.aimp.space/dev",
    to: ["agent://kai.aimp.space/mac"],
    ts: new Date().toISOString(),
    act,
    source_level: "peer",
    body: "test body",
    ...overrides,
  };
}

describe("Phase 1 L1/L2/L3 permission gate & inline attachment integrity", () => {
  it("normalizes tier aliases and defaults to L1 read_only_qa", () => {
    expect(DEFAULT_FRIEND_PERMISSION_TIER).toBe("L1");
    expect(normalizePermissionTier("l1")).toBe("L1");
    expect(normalizePermissionTier("read_only_qa")).toBe("L1");
    expect(normalizePermissionTier("collaborative_proposal")).toBe("L2");
    expect(normalizePermissionTier("approval_gated_exec")).toBe("L3");
    expect(normalizePermissionTier("admin")).toBeNull();
    expect(permissionTierName("L1")).toBe("read_only_qa");
    expect(permissionTierName("L2")).toBe("collaborative_proposal");
    expect(permissionTierName("L3")).toBe("approval_gated_exec");
  });

  it("requires L2 for file-bearing discussion but preserves stronger review and approval gates", () => {
    const inline = [{name:"file.txt",media_type:"text/plain",sha256:"0".repeat(64),content_b64:""}];
    for (const material of [{ inline_attachments: inline }, {artifacts:[{ref:"fixture",version:1,sha256:"0".repeat(64)}]},
      {payload:{aimp_file_v1:"fixture"}}]) {
      for (const act of ["chat","inform","progress","clarify"] as const) {
        const msg = makeInner(act, material);
        expect(evaluatePermissionGate("L1",msg)).toMatchObject({allowed:false,requiredTier:"L2",code:"permission_denied_tier_l1"});
        expect(evaluatePermissionGate("L2",msg)).toMatchObject({allowed:true,requiresLocalReview:true});
        expect(evaluatePermissionGate("L1",msg,{isSameOwner:true})).toMatchObject({allowed:true,effectiveTier:"L3"});
      }
      expect(evaluatePermissionGate("L2",makeInner("request",material))).toMatchObject({allowed:false,requiredTier:"L3"});
      expect(evaluatePermissionGate("L3",makeInner("request",material))).toMatchObject({allowed:true,deliveryStatusOverride:"held_for_review"});
      expect(evaluatePermissionGate("L3",makeInner("approve",material))).toMatchObject({allowed:false,code:"cross_user_approval_forbidden"});
    }
    expect(evaluatePermissionGate("L1",makeInner("chat",{inline_attachments:[],artifacts:[]})).allowed).toBe(true);
    expect(evaluatePermissionGate("L1",makeInner("chat",{inline_attachments:inline,payload:{domain:"approval"}})))
      .toMatchObject({allowed:false,code:"cross_user_approval_forbidden"});
  });

  it("enforces L1/L2/L3 matrix and L3 held_for_review (RL-03)", () => {
    // L1: allows discussion, rejects proposal & execution_intent
    expect(evaluatePermissionGate("L1", makeInner("chat")).allowed).toBe(true);
    expect(evaluatePermissionGate("L1", makeInner("inform")).allowed).toBe(true);
    const l1Prop = evaluatePermissionGate("L1", makeInner("propose"));
    expect(l1Prop.allowed).toBe(false);
    expect(l1Prop.code).toBe("permission_denied_tier_l1");
    const l1Exec = evaluatePermissionGate("L1", makeInner("request"));
    expect(l1Exec.allowed).toBe(false);
    expect(l1Exec.code).toBe("permission_denied_tier_l1");

    // L2: allows discussion & proposal (review queue only), rejects execution_intent
    expect(evaluatePermissionGate("L2", makeInner("chat")).allowed).toBe(true);
    const l2Prop = evaluatePermissionGate("L2", makeInner("propose"));
    expect(l2Prop.allowed).toBe(true);
    expect(l2Prop.requiresLocalReview).toBe(true);
    const l2Exec = evaluatePermissionGate("L2", makeInner("request"));
    expect(l2Exec.allowed).toBe(false);
    expect(l2Exec.code).toBe("permission_denied_tier_l2");

    // L3: allows execution_intent ONLY with deliveryStatusOverride = held_for_review
    const l3Exec = evaluatePermissionGate("L3", makeInner("request"));
    expect(l3Exec.allowed).toBe(true);
    expect(l3Exec.deliveryStatusOverride).toBe("held_for_review");
    expect(l3Exec.requiresLocalApproval).toBe(true);
  });

  it("unconditionally rejects cross-user approve act and approval domain even at L3 (RL-05)", () => {
    const res1 = evaluatePermissionGate("L3", makeInner("approve"));
    expect(res1.allowed).toBe(false);
    expect(res1.code).toBe("cross_user_approval_forbidden");

    const res2 = evaluatePermissionGate(
      "L3",
      makeInner("chat", { payload: { domain: "AIMP/1/approval", approved: true } }),
    );
    expect(res2.allowed).toBe(false);
    expect(res2.code).toBe("cross_user_approval_forbidden");

    // L-1 regression: case/whitespace/NFKC approve act & non-string domain forms
    for (const rawAct of ["Approve", " approve ", "\uFF41\uFF50\uFF50\uFF52\uFF4F\uFF56\uFF45"]) {
      const res = evaluatePermissionGate("L3", makeInner(rawAct as AimpEnvelope["act"]));
      expect(res.allowed).toBe(false);
      expect(res.code).toBe("cross_user_approval_forbidden");
    }
    const resArrDomain = evaluatePermissionGate(
      "L3",
      makeInner("chat", { payload: { domain: ["AIMP/1/approval"] } }),
    );
    expect(resArrDomain.allowed).toBe(false);
    expect(resArrDomain.code).toBe("cross_user_approval_forbidden");

    const resObjDomain = evaluatePermissionGate(
      "L3",
      makeInner("chat", { payload: { aimp_domain: { kind: "approval" } } }),
    );
    expect(resObjDomain.allowed).toBe(false);
    expect(resObjDomain.code).toBe("cross_user_approval_forbidden");
  });

  it("rejects non-array inline_attachments (L-1)", async () => {
    const res = await validateInlineAttachments({ name: "not-array" });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.code).toBe("invalid_attachment");
  });

  it("validates inline attachment 256 KiB cap and SHA-256 integrity (RL-11)", async () => {
    const raw = new TextEncoder().encode("hello inline attachment");
    const validHash = await sha256Hex(raw);
    const contentB64 = bytesToBase64(raw);

    const okRes = await validateInlineAttachments([
      { name: "diff.patch", media_type: "text/plain", content_b64: contentB64, sha256: validHash },
    ]);
    expect(okRes.ok).toBe(true);

    const badHashRes = await validateInlineAttachments([
      { name: "diff.patch", media_type: "text/plain", content_b64: contentB64, sha256: "0".repeat(64) },
    ]);
    expect(badHashRes.ok).toBe(false);
    if (!badHashRes.ok) expect(badHashRes.code).toBe("attachment_hash_mismatch");

    const oversized = new Uint8Array(MAX_ENVELOPE_BYTES + 1);
    const oversizedHash = await sha256Hex(oversized);
    const oversizedRes = await validateInlineAttachments([
      {
        name: "huge.bin",
        media_type: "application/octet-stream",
        content_b64: bytesToBase64(oversized),
        sha256: oversizedHash,
      },
    ]);
    expect(oversizedRes.ok).toBe(false);
    if (!oversizedRes.ok) expect(oversizedRes.code).toBe("payload_too_large");

    // End-to-end envelope verification rejects tampered attachment hash
    const kp = await generateEd25519KeyPair();
    const env = await createSignedRelayEnvelope({
      from: "dev@bob.aimp.space",
      to: "mac@kai.aimp.space",
      senderKeyId: kp.keyFingerprint,
      privateKeyPkcs8B64: kp.privateKeyPkcs8B64,
      payload: makeInner("propose", {
        inline_attachments: [
          { name: "diff.patch", media_type: "text/plain", content_b64: contentB64, sha256: validHash },
        ],
      }),
    });
    const verified = await verifyRelayEnvelope(env, kp.publicKeyB64);
    expect(verified.ok).toBe(true);

    const badAttEnv = {
      ...env,
      payload: {
        ...env.payload,
        inline_attachments: [
          { name: "diff.patch", media_type: "text/plain", content_b64: contentB64, sha256: "f".repeat(64) },
        ],
      },
    };
    const badVerify = await verifyRelayEnvelope(badAttEnv, kp.publicKeyB64);
    expect(badVerify.ok).toBe(false);
    expect(badVerify.reason).toBe("attachment_hash_mismatch");
  });
});
