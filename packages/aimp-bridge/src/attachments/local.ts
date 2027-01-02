// Import-free module for private local content. Each call has exclusive
// access to the heap. Only bounded text scans permit a reset instance.
import { gunzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import bytes from "../../blood/local.bytes.json" with {type:"json"};
import lock from "../../blood/local.lock.json" with {type:"json"};
import {check} from "./fault.js";

import {signatures} from "./local-abi.generated.ts";
type Calls=typeof signatures;
type Operation={ [K in keyof Calls]:Calls[K] extends `s${string}>`?K:never }[keyof Calls];
type Fields<S extends string>=S extends `s${infer R}`?[Uint8Array,...Fields<R>]:
  S extends `u${infer R}`?[number,...Fields<R>]:[];
type Extra<K extends Operation>=Calls[K] extends `s${infer R}>`?Fields<R>:never;
type Engine = WebAssembly.Exports & {
  memory:WebAssembly.Memory;
  blood_alloc(n:number,alignment:number):number;
  __wasm_call_ctors?():void;
  aimp_local_version():number;
};
let compiled:WebAssembly.Module|undefined;
function moduleForFiles() {
  if(!compiled){
    const raw=bytes.startsWith("gzip:")?
      gunzipSync(Buffer.from(bytes.slice(5),"base64"),{maxOutputLength:512*1024}):
      Buffer.from(bytes,"base64");
    check(createHash("sha256").update(raw).digest("hex")===lock.sha256,"blood_integrity_failed");
    const mod=new WebAssembly.Module(raw);
    check(!WebAssembly.Module.imports(mod).length,"blood_imports_forbidden");
    compiled=mod;
  }
  return compiled;
}

function instantiate() {
  const engine = new WebAssembly.Instance(moduleForFiles()).exports as Engine;
  engine.__wasm_call_ctors?.();
  check(engine.aimp_local_version() === 1,"blood_abi_mismatch");
  return engine;
}

// A snapshot taken before the first input. The builder checks the sole
// mutable global is the stack pointer and that the module imports nothing.
function newScanner() {
  const engine = instantiate();
  const memory = new Uint8Array(engine.memory.buffer);
  return {engine, memory, pristine: memory.slice()};
}
let scanner: ReturnType<typeof newScanner> | undefined;

const pngErrors=["invalid_png","invalid_png","unsupported_png","image_too_large","incomplete_png","invalid_attachment"];
const limit=4*4194304+4096;
export function localData<K extends Operation>(op:K,raw:Uint8Array,capacity:number,...fields:Extra<K>){
  const layout=signatures[op];
  check(typeof layout==="string" && layout.startsWith("s") && layout.endsWith(">") &&
    fields.length+2===layout.length && raw instanceof Uint8Array,"blood_signature_mismatch");
  check(raw.byteLength<=limit && Number.isSafeInteger(capacity) && capacity>0 && capacity<=limit,"blood_invalid_size");
  const scan = op === "scrub" || op === "assignment" || op === "excerpt" || op === "advice_lines" || op === "advice_filter";
  const slot = scan && raw.length <= 12288 ? scanner ?? newScanner() : undefined;
  if (slot) scanner = undefined;
  const g = slot?.engine ?? instantiate();
  let done = false;
  const fn=g["aimp_"+op];
  check(typeof fn==="function","blood_signature_mismatch");
  const allocate=(n:number)=>{
    const p=g.blood_alloc(Math.max(1,n),16)>>>0;
    check(p && p+n<=g.memory.buffer.byteLength,"blood_memory_limit");
    return p;
  };
  try{
    const args:number[]=[];
    let total=0;
    let lane=0;
    for(const value of [raw,...fields]){
      const code=layout[lane++];
      if(typeof value==="number"){
        check(code==="u","blood_signature_mismatch");
        check(Number.isInteger(value)&&value>=0&&value<=0xffffffff,"blood_integer_out_of_range");
        args.push(value);
        continue;
      }
      check(code==="s"&&value instanceof Uint8Array,"blood_signature_mismatch");
      total+=value.byteLength;
      check(total<=limit,"blood_invalid_size");
      const pos=allocate(value.byteLength);
      new Uint8Array(g.memory.buffer,pos,value.byteLength).set(value);
      args.push(pos,value.byteLength);
    }
    const output=allocate(capacity);
    check(fn.length===args.length+2,"blood_signature_mismatch");
    const n=fn(...args,output,capacity)>>>0;
    check(n>5 && n<=capacity,op==="scrub" ? "invalid_redaction_result" : (pngErrors[n]??"blood_invalid_output"));
    const result = Buffer.from(new Uint8Array(g.memory.buffer,output,n));
    done = true;
    return result;
  } finally {
    if (done && slot && slot.memory.buffer === g.memory.buffer) {
      slot.memory.set(slot.pristine);
      scanner = slot;
    } else {
      // Discard every bulk, grown or faulted instance including the stack.
      new Uint8Array(g.memory.buffer).fill(0);
    }
  }
}

type Inspection={status:0;lines:number;max?:string;min?:string;row?:number}|{status:1|2|3|4};
export function inspect(s:string,limit:number,kind=0):Inspection{
  // TextEncoder replaces lone surrogates. Report them before conversion.
  const prohibited=Number(/[\p{Cf}\ud800-\udfff]/u.test(s));
  return JSON.parse(localData("inspect",Buffer.from(s),256,limit,kind,prohibited).toString("utf8"));
}

export function excerpt(text:string){
  const span=localData("excerpt",Buffer.from(text,"utf16le"),12);
  return text.slice(span.readUInt32BE(0),span.readUInt32BE(4))+(span.readUInt32BE(8)?"…":"");
}

// NFKC can change lengths and even the number of punctuation marks. Only
// pass normalized copies for classification. Emit slices of the original.
export function filterAdvice(text:string){
  const spans=localData("advice_lines",Buffer.from(text,"utf16le"),8+8*text.length);
  const count=spans.readUInt32BE(0);
  const lines=Array.from({length:count},(_,i)=>
    text.slice(spans.readUInt32BE(8+8*i),spans.readUInt32BE(12+8*i)));
  const lengths=Buffer.alloc(count*4);
  const normalized=lines.map((line,i)=>{
    const raw=Buffer.from(line.normalize("NFKC"),"utf16le");
    lengths.writeUInt32BE(raw.length,4*i);
    return raw;
  });
  const mask=localData("advice_filter",Buffer.concat(normalized),8+count,lengths);
  return mask.readUInt32BE(0)?lines.filter((_,i)=>!mask[8+i]).join("").trim():undefined;
}
