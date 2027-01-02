import { peerDisplay } from "./peer.ts";
import { bloodNumber } from "./network-core.ts";
import { trustOutcomes, effectOutcomes } from "./outcomes.generated.ts";
import {
  MAX_ENVELOPE_BYTES,
  type DowngradedInboundMessage,
  type RelayEnvelope,
} from "./types.ts";
import { isSameOwner, normalizeFederatedAddress } from "./address.ts";
import { utf8ByteLength } from "./jcs.ts";


export interface InboundTrustContext {
  recipientAddress: string;
  signatureVerified: boolean;
  keyPinned: boolean;
  isFriend: boolean;
  receivedAt?: string;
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

  const {trust,view,effectiveSourceLevel} = trustOutcomes[Number(ctx.signatureVerified===true)]!
    [Number(ctx.keyPinned===true)]![Number(sameOwner)]![Number(ctx.isFriend===true)]!;

  const act = envelope.payload.act;
  const effects = bloodNumber("inbound",typeof act==="string" && act.length<=16?act:"",
    Number(envelope.payload.payload!==undefined),Number(envelope.payload.task_ref!==undefined),
    Number(envelope.payload.capability_token!==undefined),Number(envelope.payload.source_level==="principal"));
  const {downgradedFromPrincipal,discussionOnly,effectSuppressed,suppressedReasons:labels} = effectOutcomes[effects]!;
  const suppressedReasons = labels.map(s => s.replace("{act}", () => String(act)));
  const innerDowngraded = {
    ...envelope.payload,
    source_level: effectiveSourceLevel,
  };

  const wrappedBody = peerDisplay(view, envelope.payload.body, {
    from: fromNorm, keyFingerprint: envelope.sender_key_id, trust,
  });

  return {
    envelopeId: envelope.id ?? envelope.nonce,
    fromAddress: fromNorm,
    toAddress: toNorm,
    senderKeyId: envelope.sender_key_id,
    trust,
    effectiveSourceLevel,
    claimedSourceLevel:envelope.payload.source_level,
    downgradedFromPrincipal,
    discussionOnly,
    effectSuppressed,
    suppressedReasons,
    wrappedBody,
    inner: innerDowngraded,
    outer: envelope,
    payloadHash: envelope.payload_hash,
    receivedAt: ctx.receivedAt ?? new Date().toISOString(),
  };
}
