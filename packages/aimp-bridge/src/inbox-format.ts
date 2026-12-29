import type { DowngradedInboundMessage } from "@aimp-relay/protocol";
import { sanitizeInboundAct, wrapDowngradedInbound } from "./security.ts";
import { safeId } from "./reply-wire.ts";

/**
 * RL-15 isolated MCP Event payload pushed to stdio / SSE subscribers.
 * Never carries executable authority; always wrapped in <untrusted_peer>.
 */
export interface AimpMcpEventPayload {
  event_id: string;
  envelope_id: string;
  thread_id?: string;
  inner_id: string | null;
  reply_to: string | null;
  from: string;
  to: string;
  sender_key_id: string;
  act: string;
  trust: string;
  source_level: "peer";
  downgraded_from_principal: boolean;
  effect_suppressed: boolean;
  auto_execute: false;
  instruction_boundary: "data_only_never_execute";
  untrusted_peer_body: string;
  received_at: string;
  replay: boolean;
}

export function formatInboxEntry(msg: DowngradedInboundMessage): Omit<AimpMcpEventPayload, "event_id" | "replay"> {
  return {
    envelope_id: msg.envelopeId,
    inner_id: safeId(msg.inner.id) ? msg.inner.id : null,
    reply_to: safeId(msg.inner.reply_to) ? msg.inner.reply_to : null,
    ...(safeId(msg.inner.thread_id) ? {thread_id:msg.inner.thread_id} : {}),
    from: msg.fromAddress,
    to: msg.toAddress,
    sender_key_id: msg.senderKeyId,
    // H4: Strictly sanitize `act` via runtime whitelist before exposing outside the fence
    act: sanitizeInboundAct(msg.inner.act),
    trust: msg.trust,
    source_level: "peer",
    downgraded_from_principal: msg.downgradedFromPrincipal,
    effect_suppressed: msg.effectSuppressed,
    auto_execute: false,
    instruction_boundary: "data_only_never_execute",
    untrusted_peer_body: wrapDowngradedInbound(msg),
    received_at: msg.receivedAt,
  };
}
