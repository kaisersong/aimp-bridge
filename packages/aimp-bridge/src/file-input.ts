import {closeSync, constants, fstatSync, openSync, readSync} from "node:fs";
import {inspectControl} from "@aimp-relay/protocol";

// Bound the bytes on the opened descriptor. A replacement between stat and
// open, a short read, a growing file or a malformed UTF-8 stream cannot
// silently turn into a different ticket, certificate or cloud configuration.
export function readBounded(path:string|0,maximum=65536,error="unconfigured"){
  const fd=path===0?0:openSync(path,constants.O_RDONLY | constants.O_NONBLOCK);
  try{
    const stat=path===0?undefined:fstatSync(fd);
    if(stat && (!stat.isFile() || stat.size>maximum))throw Error(error);
    const bytes=Buffer.alloc((stat?.size??maximum)+1);
    let count=0;
    while(count<bytes.length){
      const got=readSync(fd,bytes,count,bytes.length-count,null);
      if(!got)break;
      count+=got;
    }
    if(count>maximum || stat && stat.size!==count)throw Error(error);
    return bytes.subarray(0,count);
  }finally{
    if(path!==0)closeSync(fd);
  }
}

export function readPrivate(path:string|0,maximum=65536,error="unconfigured"){
  const bytes=readBounded(path,maximum,error);
  try{return new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes)}
  catch{throw Error(error)}
}

export function fileConfiguration<T>(text:string):T {
  const result=inspectControl<T>("object",text);
  if(!result.ok)throw Error("unconfigured");
  return result.data;
}
