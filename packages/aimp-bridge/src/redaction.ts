import lock from "../blood/local.lock.json" with {type:"json"};
import { localData } from "./attachments/local.js";

// Hints are generated from the same Blood source as the scanner. Native
// RegExp is only a prefilter. Every replacement range comes from the guest.
const rules = lock.scrub.map(r => ({
  ...r, candidate: new RegExp(r.hint),
  order: r.first && r.last ? [new RegExp(r.first,"i"),new RegExp(r.last,"i")] as const : undefined,
}));
const likely = new RegExp([...new Set(rules.map(r => r.hint))].join("|"));

export function scrub(input: string) {
  if (typeof input !== "string") throw TypeError("invalid_redaction_input");
  const findings = new Set<string>();
  let text = input, redactedCount = 0;
  // No rule can replace a code unit before the first possible marker.
  // A keyword before the digits still requires the full context below.
  const earliest = likely.exec(text);
  if (earliest) for (const rule of rules) {
    const hint = rule.candidate.exec(text.slice(earliest.index));
    if (!hint) continue;
    let at = earliest.index + hint.index;
    if (rule.order) {
      const [first, last] = rule.order;
      const start = rule.first === rule.hint ? { index:at } : first.exec(text);
      if (!start || !last.test(text.slice(start.index))) continue;
      at = start.index;
    }
    // At most one prior code unit is needed to determine a word boundary.
    const offset = Math.max(0, at - 1);
    const suffix = text.slice(offset);
    const raw = Buffer.from(suffix, "utf16le");
    let result: Buffer;
    try {
      // Six UTF-16 code units is the shortest possible redacted span.
      result = localData("scrub", raw, 8 + 8 * Math.floor(suffix.length / 6), rule.id);
    } finally {
      raw.fill(0);
    }
    const count = result.readUInt32BE(4);
    if (result.readUInt32BE(0) !== suffix.length || result.length !== 8 + 8 * count) throw Error("invalid_redaction_result");
    if (!count) continue;
    const chunks: string[] = [];
    let pos = 0;
    for (let i = 8; i < result.length; i += 8) {
      const start = offset + result.readUInt32BE(i), end = offset + result.readUInt32BE(i + 4);
      if (start < pos || start >= end || end > text.length) throw Error("invalid_redaction_span");
      chunks.push(text.slice(pos, start), rule.text);
      pos = end;
    }
    chunks.push(text.slice(pos));
    text = chunks.join("");
    redactedCount += count;
    findings.add(rule.label);
  }
  return { text, redactedCount, findings: [...findings] };
}
