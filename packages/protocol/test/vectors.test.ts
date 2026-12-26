import { describe, it, expect } from "vitest";
import vectors from "../../../specs/vectors/ed25519-test-vectors.json";
import {
  verifyRelayEnvelope,
  verifyApprovalObjectHash,
  verifyLinkPoll,
  verifyWsAuth,
  type RelayEnvelope,
  type ApprovalObject,
} from "../src/index.ts";

describe("Committed Ed25519 Test Vectors (specs/vectors/ed25519-test-vectors.json)", () => {
  it("verifies transport envelope Ed25519 signature & payload_hash", async () => {
    const res = await verifyRelayEnvelope(
      vectors.transport_envelope_vector.envelope as RelayEnvelope,
      vectors.keypair_public.public_key_b64,
      { nowMs: Date.parse(vectors.transport_envelope_vector.verified_at) },
    );
    expect(res.ok).toBe(true);
  });

  it("verifies 9-field AIMP v3.3 Approval Object hash", async () => {
    const ok = await verifyApprovalObjectHash(
      vectors.approval_object_vector.approval_object as ApprovalObject,
      vectors.approval_object_vector.expected_sha256_hex,
    );
    expect(ok).toBe(true);
  });

  it("verifies link-poll and ws-auth Ed25519 signatures", async () => {
    const lp = vectors.link_poll_vector;
    expect(
      await verifyLinkPoll(
        vectors.keypair_public.public_key_b64,
        lp.host,
        lp.device_code,
        lp.timestamp_ms,
        lp.sig,
      ),
    ).toBe(true);

    const ws = vectors.ws_auth_vector;
    expect(
      await verifyWsAuth(
        vectors.keypair_public.public_key_b64,
        ws.address,
        ws.device_id,
        ws.timestamp_ms,
        ws.nonce,
        ws.sig,
      ),
    ).toBe(true);
  });
});
