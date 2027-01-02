import { peerLayouts, peerPolicy } from "./outcomes.generated.ts";

// The guest supplies all literals, substitutions and acts. Native string
// replacement keeps UTF-16 values intact, with no JSON or Wasm size limit.
function substitutions(entries: Readonly<Record<string,string>>) {
  const map = new Map(Object.entries(entries));
  const units = Array.from(map.keys(), s => "\\u" + s.charCodeAt(0).toString(16).padStart(4,"0"));
  const pattern = new RegExp("[" + units.join("") + "]", "g");
  return (value: string) => value.replace(pattern, c => map.get(c)!);
}
export const quotePeerBody = substitutions(peerPolicy.text);
const attribute = substitutions({...peerPolicy.text, ...peerPolicy.attr});
export const outboundActs = Object.freeze([...peerPolicy.send]);
export const displayActs = Object.freeze([...peerPolicy.receive]);
const acts = new Set<string>(displayActs);

export function displayPeerAct(raw: unknown) {
  const act = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return acts.has(act) ? act : peerPolicy.unknown;
}

export function peerDisplay(view: 0 | 1 | 2 | 3, body: string, meta: {
  from: string; keyFingerprint: string; trust: string; act?: unknown;
}): string {
  const fields = {
    from: attribute(meta.from), key: attribute(meta.keyFingerprint), trust: attribute(meta.trust),
    act: displayPeerAct(meta.act), body: quotePeerBody(body),
  };
  const layout = peerLayouts[view];
  let result: string = layout[0];
  for (let i = 1; i < layout.length; i += 2) {
    const field = layout[i] as keyof typeof fields;
    result += fields[field] + layout[i+1]!;
  }
  return result;
}
