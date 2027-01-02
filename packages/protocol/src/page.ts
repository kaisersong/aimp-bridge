import {bloodNumber,bloodText} from "./network-core.ts";
import {mailLimits} from "./outcomes.generated.ts";
import {MAX_ENVELOPE_BYTES} from "./types.ts";

const limit=1024*1024;
const batch=mailLimits[10];
const maxPage=limit+batch*(MAX_ENVELOPE_BYTES+4096);
const decode=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});

// Page rows may be individually small enough while the response as a
// whole exceeds the Wasm boundary. Preserve original bytes even across
// escaped quotes, multibyte characters or a row split across chunks.
function unambiguous(bytes:Uint8Array):boolean {
  const valid=(value:Uint8Array)=>value.length<=limit && bloodNumber("page_structure",value)===1;
  if(bytes.length<=limit)return valid(bytes);
  const skeleton=new Uint8Array(limit);
  let state=0,start=-1,at=0,written=0;
  for(let pos=0;pos<bytes.length;pos+=limit){
    const edges=bloodText("page_spans",32768,bytes.subarray(pos,pos+limit),state);
    const colon=edges.indexOf(":");
    if(colon<1)return false;
    state=Number(edges.slice(0,colon));
    for(const token of edges.slice(colon+1).split(",")){
      if(!token) continue;
      const offset=pos+Number(token.slice(1));
      if(token[0]==="+"){
        if(start!==-1 || offset<at || written+offset-at>=limit)return false;
        skeleton.set(bytes.subarray(at,offset),written);
        written+=offset-at;
        start=offset;
      }else{
        if(start===-1 || !valid(bytes.subarray(start,offset)))return false;
        skeleton[written++]=48; // one JSON scalar in place of the validated object
        at=offset;
        start=-1;
      }
    }
  }
  if(state!==0 || start!==-1 || written+bytes.length-at>limit)return false;
  skeleton.set(bytes.subarray(at),written);
  return valid(skeleton.subarray(0,written+bytes.length-at));
}

// Bound the actual decompressed bytes even without Content-Length. Never
// keep a separate reference per chunk or a view into an unbounded backing
// store. A stalled peer must not hold up failure reporting via cancel().
async function collectBody(res:Request|Response,maximum:number):Promise<Uint8Array|"overflow"|"interrupted">{
  let reader:ReadableStreamDefaultReader<Uint8Array>|undefined;
  try{
    reader=res.body?.getReader();
    if(!reader)return new Uint8Array(0);
    let bytes=new Uint8Array(0),total=0;
    for(;;){
      const {value,done}=await reader.read();
      if(done)return bytes.subarray(0,total);
      if(value.length>maximum-total){
        void reader.cancel().catch(()=>{});
        return "overflow";
      }
      const next=total+value.length;
      if(next>bytes.length){
        const span=Math.min(maximum,Math.max(1024,next,bytes.length*2));
        const buffer=new Uint8Array(span);
        buffer.set(bytes);
        bytes=buffer;
      }
      bytes.set(value,total);
      total=next;
    }
  }catch{return "interrupted";}
  finally{reader?.releaseLock();}
}

// An empty request is legal for several forms. Never convert an interrupted
// or malformed request into an empty one (which would change what was signed).
export async function readRequestBody(req:Request,route:string):Promise<
  {ok:true;text:string}|{ok:false;refusal:number}
>{
  const maximum=bloodNumber("request_limit",route);
  const fail=(overflow=false)=>({ok:false as const,refusal:bloodNumber("request_refusal",route,Number(overflow))});
  if (!maximum || maximum>limit) return fail();
  // Leave unopened upload streams to the HTTP runtime. Explicitly cancelling
  // one here can reset the connection before the error response is flushed.
  const declared=req.headers.get("content-length");
  if (declared!==null && (!/^[0-9]+$/.test(declared)||Number(declared)>maximum)) {
    return fail(true);
  }
  const bytes=await collectBody(req,maximum);
  if(typeof bytes==="string")return fail(bytes==="overflow");
  try{return {ok:true,text:decode.decode(bytes)};}
  catch{return fail();}
}

async function bodyBytes(res:Response,maximum:number){
  const bytes=await collectBody(res,maximum);
  return typeof bytes==="string" || !bytes.length ? null : bytes;
}

export async function readWireText(res:Response,maximum=limit):Promise<string|null>{
  if(!Number.isSafeInteger(maximum)||maximum<1||maximum>limit)return null;
  const bytes=await bodyBytes(res,maximum);
  try{return bytes?decode.decode(bytes):null;}catch{return null;}
}

// Every original key, including those lost by JSON.parse, must also be
// unambiguous in Blood. Page scanners handle bodies above the frame limit.
export async function readObjectPage<T>(res:Response):Promise<T|null> {
  const bytes=await bodyBytes(res,maxPage);
  if(!bytes)return null;
  try{
    const data=JSON.parse(decode.decode(bytes)) as T;
    return unambiguous(bytes)?data:null;
  }catch{return null;}
}
