// The published Bridge resolves only this adapter. All protocol and
// Bridge operations live in the same linked guest. No filesystem lookups.
import {Buffer} from "node:buffer";
import {createHash} from "node:crypto";
import {gunzipSync} from "node:zlib";
import bytes from "../blood/client.bytes.json" with {type:"json"};
import lock from "../blood/client.lock.json" with {type:"json"};

export function load(data:string,digest:string){
  const buf=data.startsWith("gzip:")?
    gunzipSync(Buffer.from(data.slice(5),"base64"),{maxOutputLength:1024*1024}):
    Buffer.from(data,"base64");
  if(createHash("sha256").update(buf).digest("hex")!==digest)throw Error("blood_integrity_failed");
  const verified=new WebAssembly.Module(buf);
  if(WebAssembly.Module.imports(verified).length)throw Error("blood_imports_forbidden");
  return verified;
}

let active:WebAssembly.Module|undefined;
export function networkModule(_operation?:string):WebAssembly.Module {
  return active??=load(bytes,lock.sha256);
}

export {signatures} from "./client-abi.generated.ts";
