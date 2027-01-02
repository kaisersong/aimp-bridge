import {bloodNumber,bloodText} from "@aimp-relay/protocol";
import {privateRecord} from "./private-record.ts";
import type {JsonRpcRequest,JsonRpcResponse} from "./mcp-server.ts";

export const parseError:JsonRpcResponse={jsonrpc:"2.0",id:null,error:{code:-32700,message:"Parse error"}};
export const requestError:JsonRpcResponse={jsonrpc:"2.0",id:null,error:{code:-32600,message:"Invalid Request"}};

function object(value:unknown):value is Record<string,unknown>{
  if(value===null || typeof value!=="object" || Array.isArray(value))return false;
  const proto=Object.getPrototypeOf(value);
  return proto===Object.prototype || proto===null;
}
function id(value:unknown){
  if(value===undefined)return undefined;
  if(typeof value==="string")return /[\uD800-\uDFFF]/u.test(value)?null:"s";
  return typeof value==="number"?value:null;
}

// Preserve types and presence, including explicit nulls, without forwarding
// arguments, identifiers or user-provided tool data to the policy.
export function envelope(input:unknown){
  if(!object(input))return 0;
  const params=input.params;
  return bloodNumber("mcp_envelope",JSON.stringify({
    jsonrpc:typeof input.jsonrpc==="string"?input.jsonrpc.slice(0,16):null,
    id:id(input.id),
    method:typeof input.method==="string"?input.method.slice(0,128):null,
    result:"result" in input?true:undefined,error:"error" in input?true:undefined,
    params:params===undefined?undefined:object(params)?{
      name:typeof params.name==="string"?params.name.slice(0,128):null,
      requestId:id(params.requestId),
      arguments:params.arguments===undefined?undefined:object(params.arguments)?{}:null,
    }:null,
  }));
}

export function decodeRequest(line:Uint8Array,limit:number):JsonRpcRequest{
  const raw=new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(line);
  return privateRecord(raw,"invalid_rpc",limit);
}

// Retain at most one bounded partial frame. Drain an oversized line once,
// then resume at the very next delimiter. UTF-8 decoding happens only on a
// complete frame, including across a native exec handoff and at EOF.
export function receiveFrames(limit:number,accept:(line?:Uint8Array)=>void,closed:()=>void){
  let buffer=Buffer.allocUnsafe(Math.min(limit,8192)),length=0,overflow=false,ended=false;
  function finish(){
    if(overflow) accept();
    else if(length) accept(buffer.subarray(0,length));
    length=0;overflow=false;
  }
  function receive(chunk:Buffer|string){
    const data=typeof chunk==="string"?Buffer.from(chunk):chunk;
    for(let start=0;start<data.length;){
      const newline=data.indexOf(10,start);
      const end=newline<0?data.length:newline;
      const wanted=length+end-start;
      if(wanted>limit) overflow=true;
      if(!overflow){
        if(wanted>buffer.length){
          const next=Buffer.allocUnsafe(Math.min(limit,Math.max(buffer.length*2,wanted)));
          buffer.copy(next,0,0,length);buffer=next;
        }
        data.copy(buffer,length,start,end);length=wanted;
      }
      if(newline>=0)finish();
      start=end+1;
    }
  }
  function disconnect(){
    if(ended)return;
    ended=true;
    process.stdin.off("data",receive);
    process.stdin.off("end",end);
    process.stdin.off("close",disconnect);
    process.stdin.off("error",disconnect);
    closed();
  }
  function end(){finish();disconnect()}
  process.stdin.on("data",receive);
  process.stdin.once("end",end);
  process.stdin.once("close",disconnect);
  process.stdin.once("error",disconnect);
}

export function mcpOrigin(host:string,port:number){
  const value=bloodText("mcp_origin",128,host.slice(0,64),Number.isInteger(port)&&port>=0&&port<=0xffffffff?port:65536);
  if(value==="!")throw Error("Refusing to bind local MCP HTTP server to non-loopback host: "+host);
  return value;
}
