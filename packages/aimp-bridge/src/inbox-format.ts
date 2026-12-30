import type { DowngradedInboundMessage } from "@aimp-relay/protocol";
import { sanitizeInboundAct, wrapDowngradedInbound } from "./security.ts";
import { plainLetter, safeId } from "./reply-wire.ts";
import { readFailure, type TaskFailure } from "./task-failure.ts";
import { describeInboundAttachments, type InboundAttachmentNameView } from "./inbound-filename.ts";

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
  task_state?: "failed";
  failure_code?: TaskFailure;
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
  /** 入站内联附件名视图：safe_name 为清洗后可安全落盘的文件名 */
  attachments?: InboundAttachmentNameView[];
}

export function formatInboxEntry(msg: DowngradedInboundMessage): Omit<AimpMcpEventPayload, "event_id" | "replay"> {
  const failure = msg.inner.act==="deliver" && msg.inner.reply_to && plainLetter(msg.outer,true)
    ? readFailure(msg.inner.id,msg.inner.body) : undefined;
  return {
    ...(failure ? {task_state:"failed" as const, failure_code:failure} : {}),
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
    ...(Array.isArray(msg.inner.inline_attachments) && msg.inner.inline_attachments.length > 0
      ? { attachments: describeInboundAttachments(msg.inner.inline_attachments) }
      : {}),
  };
}
