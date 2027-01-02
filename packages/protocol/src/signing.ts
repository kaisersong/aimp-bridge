import {ed25519VerifyB64} from "./crypto.ts";
import {documentCodes,signedPrefixes} from "./outcomes.generated.ts";
import {documentSnapshot,canonicalize,utf8Bytes} from "./jcs.ts";
import {bloodNumber,bloodSessionBytes} from "./network-core.ts";
import schemas from "./signing.generated.json" with {type:"json"};

export function domain(kind:number){return schemas[kind]!.domain;}
export function project<T extends object>(kind:0|1|2|3,row:T):T {
  return Object.fromEntries(schemas[kind]!.keys.map(k=>[k,row[k as keyof T]])) as T;
}

export function documentBytes(kind:0|1|2|3,row:object){
  return bloodSessionBytes(kind,canonicalize(project(kind,row)));
}

// File cards, storage proofs and one-use intents are bound to their signer.
export function fileSigningBytes(signer:object,value:unknown) {
  if (value===undefined) throw Error("invalid_file_record");
  return utf8Bytes(signedPrefixes.file+canonicalize(documentSnapshot({signer,value})));
}

export function sameWire(source:object,serialized:string) {
  try { return JSON.stringify(documentSnapshot(source))===serialized; } catch { return false; }
}

// WebCrypto runs asynchronously. Only associate its result with the wire
// document actually submitted to verification. Never pass the key to Wasm.
export async function verifyDocument(kind:0|1|2|3,key:string,source:object,serialized:string,
  projection:object,signature:string,digest?:boolean) {
  const state=(status:number,current:boolean)=>bloodNumber("document_step",kind,
    digest===undefined?0:digest?1:2,status,Number(current));
  const next=state(0,true);
  const code=next===1
    ? state(await ed25519VerifyB64(key,documentBytes(kind,projection),signature)?1:2,sameWire(source,serialized))
    : next;
  return code===2?{ok:true as const}:{ok:false as const,reason:documentCodes.failure[code]??"invalid_envelope"};
}
