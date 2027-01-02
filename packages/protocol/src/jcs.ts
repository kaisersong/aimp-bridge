import { canonicalSets, jsonValues } from "./outcomes.generated.ts";
import { bloodNumber, orderedMembers } from "./network-core.ts";

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) + duplicate-key detection.
 * Portable across Cloudflare Workers and Node.js.
 */

const textEncoder = new TextEncoder();

export function utf8Bytes(str: string): Uint8Array<ArrayBuffer> {
  const encoded = textEncoder.encode(str);
  const copy = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  copy.set(encoded);
  return copy;
}

export function utf8ByteLength(str: string): number {
  return textEncoder.encode(str).byteLength;
}

// Never memoize user-provided property names in module state. When
// processing an array, reuse one order only within that stack frame.
const shared=new Map<number,Array<{set:Set<string>;order:readonly string[]}>>();
for (const fields of canonicalSets) {
  const entries=shared.get(fields.length)??[];
  entries.push({set:new Set<string>(fields),order:fields});
  shared.set(fields.length,entries);
}
type Prior={keys:string[];order:readonly string[]};
function memberOrder(keys:string[],prior?:Prior):readonly string[] {
  if (keys.length<2) return keys;
  if (prior && prior.keys.length===keys.length && keys.every((key,i)=>prior.keys[i]===key)) return prior.order;
  const known=shared.get(keys.length)?.find(row=>keys.every(key=>row.set.has(key)));
  const order=known?.order??orderedMembers(keys);
  if (prior) { prior.keys=keys; prior.order=order; }
  return order;
}

/**
 * RFC 8785 JCS canonicalization.
 * Rejects NaN, Infinity, -Infinity, and undefined values in arrays/top-level.
 * Omits object properties whose value is undefined (matching JSON.stringify).
 */
export function canonicalize(value: unknown): string {
  return encode(value,0,new Set())!;
}

function jsonAction(value:unknown,context:0|1|2,ancestors:Set<object>) {
  const t=typeof value;
  const tag=value===null?0:t==="boolean"?1:t==="string"?2:t==="number"?Number.isFinite(value)?3:4:
    Array.isArray(value)?5:t==="object"?6:t==="undefined"?7:8;
  return jsonValues[context][tag][Number((tag===5||tag===6) && ancestors.has(value as object))];
}

// Snapshot only plain data. Reading a getter, a class serializer, an
// inherited array slot or a toJSON callback here could swap the document
// between shape validation and use. Repeated (non-cyclic) children are OK.
export function documentSnapshot<T>(value:T,options?:{preserveNonfinite?:boolean}):T {
  const path=new Set<object>();
  function copy(node:unknown,context:0|1|2):unknown {
    const action=jsonAction(node,context,path);
    // Group proof validation reports the exact bad field before JCS.
    if(action==="nonfinite" && options?.preserveNonfinite)return node;
    if(action==="scalar" || action==="omit")return node;
    if(action!=="record" && action!=="list")throw Error("invalid_document");
    const data=node as object;
    const proto=Object.getPrototypeOf(data);
    if(proto!==null && proto!==(action==="list"?Array.prototype:Object.prototype))throw Error("invalid_document");
    const slots=Object.getOwnPropertyDescriptors(data) as Record<string,PropertyDescriptor>;
    const entries=Object.entries(slots).filter(([,d])=>d.enumerable);
    if(entries.some(([,d])=>!("value" in d)))throw Error("invalid_document");
    path.add(data);
    let result:unknown;
    if(action==="list"){
      if(slots.length?.value!==entries.length || entries.some(([key],i)=>key!==String(i)))throw Error("invalid_document");
      result=entries.map(([,d])=>copy(d.value,1));
    }else result=Object.fromEntries(entries.map(([key,d])=>[key,copy(d.value,2)]));
    path.delete(data);
    return result;
  }
  return copy(value,0) as T;
}

// Use the generated policy per value, with native formatting for ECMAScript
// scalars. The ancestor path is per invocation. Shared children are legal.
function encode(value:unknown,context:0|1|2,ancestors:Set<object>,prior?:Prior):string|undefined {
  const t=typeof value;
  const action=jsonAction(value,context,ancestors);
  switch(action) {
    case "scalar": return JSON.stringify(value);
    case "omit": return undefined;
    case "nonfinite": throw new Error("JCS cannot serialize non-finite number");
    case "hole": throw new Error("JCS array cannot contain undefined");
    case "cycle": throw new Error("JCS cannot serialize circular value");
    case "list":
    case "record": break;
    default: throw new Error("JCS cannot serialize value of type "+t);
  }
  const obj=value as Record<string,unknown>;
  ancestors.add(obj);
  const parts:string[]=[];
  if (action==="list") {
    const list=value as unknown[];
    const adjacent:Prior={keys:[],order:[]};
    for(let i=0;i<list.length;i++){
      parts.push(encode(Object.hasOwn(list,i)?list[i]:undefined,1,ancestors,adjacent)!);
    }
    ancestors.delete(obj);
    return "["+parts.join(",")+"]";
  }
  for(const k of memberOrder(Object.keys(obj),prior)){
    const text=encode(obj[k],2,ancestors);
    if(text!==undefined)parts.push(JSON.stringify(k)+":"+text);
  }
  ancestors.delete(obj);
  return "{"+parts.join(",")+"}";
}

/** Inspect original request bytes, before a host decoder can erase duplicate fields. */
export function jsonStructure(raw: string): "invalid_json" | "duplicate_json_keys" | null {
  try {
    // TextEncoder replaces an unpaired UTF-16 surrogate. Reject it before
    // converting to UTF-8, so it cannot alias a different signed identifier.
    if (/[\uD800-\uDFFF]/u.test(raw)) return "invalid_json";
    const result = bloodNumber("json_structure", raw);
    if (result === 1) return null;
    return result === 2 ? "duplicate_json_keys" : "invalid_json";
  } catch { return "invalid_json"; }
}

export function hasDuplicateJsonKeys(raw: string): boolean {
  const result = jsonStructure(raw);
  if (result === "invalid_json") throw new SyntaxError("Invalid JSON document");
  return result === "duplicate_json_keys";
}

// Decode on the host. Give the duplicate-field scanner the original escaped
// member spellings, nesting and separators only. Keep credential values,
// endpoint URLs, object contents and native parser excerpts out of errors.
export function privateRecord<T>(raw:string,reason="invalid_local_record",limit=1024*1024):T{
  try{
    if(raw.length>limit)throw Error();
    const value=JSON.parse(raw,(_key,item:unknown)=>{
      if(typeof item==="string" && /[\uD800-\uDFFF]/u.test(item))throw Error();
      return item;
    }) as T;
    const fields=raw.replace(/"(?:[^"\\]|\\.)*"|-?\d[0-9.eE+-]*|true|false|null/gu,(token,offset:number)=>{
      let i=offset+token.length;
      while(i<raw.length && /[\t\n\r ]/.test(raw[i]!))i++;
      return raw[i]===":"?token:"0";
    });
    if(jsonStructure(fields))throw Error();
    return value;
  }catch{throw Error(reason)}
}
