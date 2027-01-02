import { readFileSync } from "node:fs";
import { privateRecord } from "@aimp-relay/protocol";
import { localData } from "./attachments/local.ts";
export { privateRecord };

const decoder = new TextDecoder("utf-8", {fatal:true, ignoreBOM:true});
const batch = 262144;

// Lossy decoding can turn distinct enrollment, service or receipt bytes
// into identical JS strings. Preserve filesystem errors for caller policy.
export function readPrivateText(file:string|number, reason="invalid_local_record"):string {
  const bytes=readFileSync(file);
  try { return decoder.decode(bytes); }
  catch { throw Error(reason); }
  finally { bytes.fill(0); }
}

// The inbox and approval list use the local-only, import-free scanner.
// Credentials and configuration continue through the key-only projection.
// The caller owns the immutable file snapshot. Nothing is persisted here.
export function privateRows<T>(input:string | Uint8Array, reason:string):T[] {
  try {
    const raw = typeof input==="string" ? input : decoder.decode(input);
    if(raw.length<16384){
      const rows=privateRecord<T[]>(raw,reason);
      if(!Array.isArray(rows))throw Error();
      return rows;
    }
    const rows=JSON.parse(raw);
    if(!Array.isArray(rows))throw Error();
    if(!rows.length)return rows;
    if(typeof input==="string" && /[\uD800-\uDFFF]/u.test(input))throw Error();
    const bytes=typeof input==="string"?Buffer.from(input):input;
    try {
      // JSON.parse has established a single complete top-level array.
      let at=bytes.indexOf(91)+1, start=at, state=0;
      const end=bytes.lastIndexOf(93);
      while(at<end){
        const part=bytes.subarray(at,Math.min(at+batch,end));
        const result=localData("local_rows",part,12,state,Number(at+part.length===end));
        const used=result.readUInt32BE(0), next=result.readUInt32BE(4), check=result.readUInt32BE(8);
        if(!used || used>part.length || next>511 || check>1 || (check && (!state || next)))throw Error();
        at+=used;
        if(check){
          // A single oversized entry still needs the original escaped keys.
          const row=decoder.decode(bytes.subarray(start,at===end?at:at-1));
          privateRecord("["+row+"]",reason,Number.MAX_SAFE_INTEGER);
        }
        if(!next)start=at;
        state=next;
      }
      if(state || at!==end)throw Error();
      return rows;
    } finally {
      if(typeof input==="string")bytes.fill(0);
    }
  }catch{throw Error(reason)}
}
