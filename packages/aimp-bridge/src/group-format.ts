/**
 * Structured group inbox view. Mixed-group zero trust: even same-owner devices
 * are wrapped as peer / auto_execute=false (INV-06 / GRL-14).
 */

import { scanRows } from "./group-cursor.ts";
import { wrapUntrustedPeer } from "./security.ts";
import type { StoredGroupMessage, StoredGroupMeta } from "./group-store.ts";

export interface GroupInboxEntry {
  header: string;
  group_id: string;
  short_id: string;
  group_seq: number;
  sender: string;
  mentions: string[];
  source_level: "peer";
  auto_execute: false;
  instruction_boundary: "data_only_never_execute";
  untrusted_peer_body: string;
  received_at: string;
}

export function formatGroupMentions(mentions: string[]): string {
  if (mentions.length === 0) return "(none)";
  return mentions.map((m) => (m.startsWith("@") ? m : `@${m}`)).join(" ");
}

export function formatGroupHeader(meta: Pick<StoredGroupMeta, "name" | "short_id">, msg: StoredGroupMessage): string {
  return `[Group: ${meta.name} (#${meta.short_id}) | #${msg.group_seq} | ${msg.sender_agent} → ${formatGroupMentions(msg.mentions)}]`;
}

export function formatGroupInboxEntry(meta: StoredGroupMeta, msg: StoredGroupMessage): GroupInboxEntry {
  const wrapped = wrapUntrustedPeer(msg.body, {
    from: msg.sender_agent,
    keyFingerprint: msg.envelope.sender_key_id,
    trust: "external",
    sourceLevel: "peer",
    act: "chat",
  });
  return {
    header: formatGroupHeader(meta, msg),
    group_id: msg.group_id,
    short_id: meta.short_id,
    group_seq: msg.group_seq,
    sender: msg.sender_agent,
    mentions: msg.mentions,
    source_level: "peer",
    auto_execute: false,
    instruction_boundary: "data_only_never_execute",
    untrusted_peer_body: wrapped,
    received_at: msg.received_at,
  };
}

/** Contiguous prefix only: never skip a hole when presenting the inbox (GRL-10). */
export function contiguousMessages(
  messages: StoredGroupMessage[],
  joinedSeq: number,
  ackedSeq: number,
): { visible: StoredGroupMessage[]; gap_at: number | null } {
  const ordered = [...new Map(messages.map(m => [m.group_seq, m])).values()]
    .filter(m => m.group_seq > joinedSeq).sort((a, b) => a.group_seq - b.group_seq);
  const { through, gap_at } = scanRows(joinedSeq, ordered);
  void ackedSeq;
  return { visible: ordered.slice(0, through - joinedSeq), gap_at };
}
