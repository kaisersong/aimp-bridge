import { bloodResponse, toAimpAgentUri, type AimpEnvelope, type RelayEnvelope } from "@aimp-relay/protocol";
import { redactOutboundSecrets } from "./security.ts";
import { readFailure } from "./task-failure.ts";

// Advertise the reader in the signed inner ID. Old proposal decoders reject extra fields.
export const requestId = /^evt_r1_[a-f0-9]{32}$/;
export const waitId = /^w_[a-f0-9]{32}$/;
export type QuestionAct = "propose" | "chat" | "inform";

export function safeId(value: unknown): value is string {
  return typeof value === "string" && /^[a-zA-Z0-9_-]{1,128}$/.test(value) &&
    !redactOutboundSecrets(value).redactedCount;
}

export function textThread(thread: unknown, body: string) {
  return safeId(thread) && !/^(collab|attach|file)_/.test(thread) &&
    !/^AIMP-(COLLAB|ATTACH|FILE)\//.test(body.trimStart());
}

export function responseAct(question: string, answer: string) {
  const acts = ["chat", "inform", "propose", "deliver"];
  return bloodResponse(acts.indexOf(question) + 1, acts.indexOf(answer) + 1) === 1;
}

const keys = ["act","aimp","body","from","id","source_level","thread_id","to","ts"];
const baseKeys = keys.join(",");
const replyKeys = [...keys, "reply_to"].sort().join(",");

// Always inspect the original signed payload, never the normalized display copy.
export function plainLetter(e: RelayEnvelope, reply: boolean): boolean {
  const p = e.payload;
  return !!p && Object.keys(p).sort().join(",") === (reply ? replyKeys : baseKeys) &&
    p.aimp === "1.0" && p.source_level === "peer" && safeId(p.id) &&
    typeof p.body === "string" && !!p.body.trim() && p.body.length <= 4000 &&
    (!p.id.startsWith("evt_f1_") || (reply && p.act==="deliver" && !!readFailure(p.id,p.body))) &&
    textThread(p.thread_id, p.body) && p.from === toAimpAgentUri(e.from) &&
    Array.isArray(p.to) && p.to.length === 1 && p.to[0] === toAimpAgentUri(e.to) &&
    typeof p.ts === "string" && Number.isFinite(Date.parse(p.ts)) &&
    Date.parse(p.ts) <= Date.parse(e.sent_at) && Date.parse(e.sent_at) - Date.parse(p.ts) <= 300_000 &&
    (!reply || (safeId(p.reply_to) && requestId.test(p.reply_to) && p.id !== p.reply_to));
}

export function canReference(p: AimpEnvelope) {
  return requestId.test(p.id) && !p.reply_to &&
    (p.act === "propose" || p.act === "inform" || p.act === "chat") && textThread(p.thread_id,p.body);
}
