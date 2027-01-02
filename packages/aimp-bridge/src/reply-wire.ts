import { bloodNumber, bloodResponse, ordinaryThread, textEnvelope, wireId, type AimpEnvelope, type RelayEnvelope } from "@aimp-relay/protocol";
import { redactOutboundSecrets } from "./security.ts";
import { readFailure } from "./task-failure.ts";

// Advertise the reader in the signed inner ID. Old proposal decoders reject extra fields.
export const requestId = { test: (id:unknown) => wireId("request",id) };
export const waitId = { test: (id:unknown) => wireId("wait",id) };
export type QuestionAct = "propose" | "chat" | "inform";

export function safeId(value: unknown): value is string {
  return wireId("field", value) && !redactOutboundSecrets(value).redactedCount;
}

export function textThread(thread: unknown, body: string) {
  return safeId(thread) && ordinaryThread(thread,body);
}

export function responseAct(question: string, answer: string) {
  const acts = ["chat", "inform", "propose", "deliver"];
  return bloodResponse(acts.indexOf(question) + 1, acts.indexOf(answer) + 1) === 1;
}

// Local redaction and the known failure catalog are Bridge-only. Every
// other field, reference and timestamp is checked by the shared wire rule.
export function plainLetter(e: RelayEnvelope, reply: boolean): boolean {
  const p = e.payload;
  if (!p || !safeId(p.id) || !safeId(p.thread_id) || (reply && !safeId(p.reply_to))) return false;
  return textEnvelope(e, reply ? "reply" : "question", reply && !!readFailure(p.id,p.body));
}

export function canReference(p: AimpEnvelope) {
  return bloodNumber("reply_reference",typeof p.act==="string"?p.act.slice(0,64):"",
    Number(requestId.test(p.id)),Number(p.reply_to!==undefined),
    Number(typeof p.body==="string" && textThread(p.thread_id,p.body)))===1;
}
