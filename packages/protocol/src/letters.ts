import { toAimpAgentUri } from "./address.ts";
import { bloodNumber, bloodReal } from "./network-core.ts";
import type { RelayEnvelope } from "./types.ts";

const ids = ["field","request","wait","nonce","challenge"] as const;
export function wireId(kind: typeof ids[number], value: unknown): value is string {
  return typeof value === "string" && value.length <= 128 &&
    bloodNumber("wire_id", ids.indexOf(kind), value) === 1;
}

// Lossless adapter for guest schemas containing only fixed ASCII field
// names. Escape both the separator and the escape before joining, and keep
// an empty member distinct from an empty record. No values are encoded.
export function fieldList(value:unknown):string {
  if(!value || typeof value!=="object" || Array.isArray(value))return "%invalid";
  return Object.keys(value).sort().map(key=>key===""?"%":key.replaceAll("%","%25").replaceAll(",","%2C")).join(",");
}

// Preserve ECMAScript whitespace and UTF-16 length rules. Only the bounded
// protocol prefix, never the complete message, is needed for classification.
function prefix(body: string): string { return body.trimStart().slice(0,12); }

export function ordinaryThread(thread: string, body: string): boolean {
  return bloodNumber("text_thread", thread, prefix(body)) === 1;
}

export function textEnvelope(e: RelayEnvelope, mode: "question" | "reply" | "wake" | "service" | "collab", failure = false): boolean {
  const p = e.payload;
  if (!p || typeof p.body !== "string" || typeof p.ts !== "string" || typeof p.thread_id !== "string" ||
      typeof p.id !== "string" || typeof p.aimp !== "string" || typeof p.act !== "string" ||
      typeof p.source_level !== "string" || (mode === "reply" && typeof p.reply_to !== "string")) return false;
  try {
    return bloodNumber("plain_letter", ["question","reply","wake","service","collab"].indexOf(mode),
      fieldList(p), p.aimp, p.source_level, p.act, p.id, p.reply_to ?? "",
      p.thread_id, prefix(p.body), p.body.length, Number(p.from === toAimpAgentUri(e.from)),
      Number(Array.isArray(p.to) && p.to.length === 1 && p.to[0] === toAimpAgentUri(e.to)),
      bloodReal(Date.parse(p.ts)), bloodReal(Date.parse(e.sent_at)), Number(failure)) === 1;
  } catch {
    return false;
  }
}
