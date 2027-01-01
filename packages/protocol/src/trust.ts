import { bloodTrust } from "./blood.generated.ts";
import {
  MAX_ENVELOPE_BYTES,
  type DowngradedInboundMessage,
  type RelayEnvelope,
  type TrustLabel,
} from "./types.ts";
import { isSameOwner, normalizeFederatedAddress } from "./address.ts";
import { utf8ByteLength } from "./jcs.ts";

const DISCUSSION_ACTS = new Set(["chat", "inform"]);

export interface InboundTrustContext {
  recipientAddress: string;
  signatureVerified: boolean;
  keyPinned: boolean;
  isFriend: boolean;
  receivedAt?: string;
}

function escapeAttr(val: string): string {
  return val.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/**
 * Enforce AIMP Cloud Relay Trust Boundary on every inbound message:
 * 1. Rejects > 256 KiB payloads.
 * 2. Cross-user messages MUST be labeled trust="external" and source_level="peer".
 * 3. Same-owner cross-device messages MUST be labeled trust="same-owner" and source_level="peer".
 * 4. Any inner claim of source_level="principal" is unconditionally downgraded to "peer".
 * 5. Phase 1 is discussion-only: non-discussion acts or load-bearing fields have their effect suppressed.
 */
export function downgradeInboundMessage(
  envelope: RelayEnvelope,
  ctx: InboundTrustContext,
): DowngradedInboundMessage {
  const byteSize = utf8ByteLength(JSON.stringify(envelope));
  if (byteSize > MAX_ENVELOPE_BYTES) {
    throw new Error(`Inbound envelope exceeds 256 KiB limit (${byteSize} bytes)`);
  }

  const fromNorm = normalizeFederatedAddress(envelope.from);
  const toNorm = normalizeFederatedAddress(ctx.recipientAddress);
  const sameOwner = isSameOwner(fromNorm, toNorm);

  const trust: TrustLabel = (["untrusted", "untrusted", "same-owner", "external"] as const)[
    bloodTrust(Number(ctx.signatureVerified === true), Number(ctx.keyPinned === true),
      Number(sameOwner), Number(ctx.isFriend === true))
  ] ?? "untrusted";

  const claimedSourceLevel = envelope.payload.source_level;
  const downgradedFromPrincipal = claimedSourceLevel === "principal";
  const effectiveSourceLevel = "peer" as const;

  const suppressedReasons: string[] = [];
  const discussionOnly = DISCUSSION_ACTS.has(envelope.payload.act);
  if (!discussionOnly) {
    suppressedReasons.push(`act "${envelope.payload.act}" is non-discussion in Phase 1`);
  }
  if (envelope.payload.payload !== undefined) {
    suppressedReasons.push("inner payload field has no execution effect in Phase 1");
  }
  if (envelope.payload.task_ref !== undefined) {
    suppressedReasons.push("inner task_ref has no commitment effect in Phase 1");
  }
  if (envelope.payload.capability_token !== undefined) {
    suppressedReasons.push("inner capability_token is not honored across relay in Phase 1");
  }
  if (downgradedFromPrincipal) {
    suppressedReasons.push('inner source_level="principal" downgraded to "peer"');
  }

  const innerDowngraded = {
    ...envelope.payload,
    source_level: effectiveSourceLevel,
  };

  const wrappedBody =
    trust === "same-owner"
      ? `<same-owner-device from="${escapeAttr(fromNorm)}" key_fingerprint="${escapeAttr(envelope.sender_key_id)}" trust="same-owner" source_level="peer">\n${envelope.payload.body}\n</same-owner-device>`
      : `<external-content from="${escapeAttr(fromNorm)}" key_fingerprint="${escapeAttr(envelope.sender_key_id)}" trust="${trust}" source_level="peer">\n${envelope.payload.body}\n</external-content>`;

  return {
    envelopeId: envelope.id ?? envelope.nonce,
    fromAddress: fromNorm,
    toAddress: toNorm,
    senderKeyId: envelope.sender_key_id,
    trust,
    effectiveSourceLevel,
    claimedSourceLevel,
    downgradedFromPrincipal,
    discussionOnly,
    effectSuppressed: suppressedReasons.length > 0,
    suppressedReasons,
    wrappedBody,
    inner: innerDowngraded,
    outer: envelope,
    payloadHash: envelope.payload_hash,
    receivedAt: ctx.receivedAt ?? new Date().toISOString(),
  };
}
