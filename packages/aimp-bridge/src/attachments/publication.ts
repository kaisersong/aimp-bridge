import {existsSync,mkdirSync,mkdtempSync,renameSync,rmSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {wireId} from "@aimp-relay/protocol";

// One publication point for standalone, scoped and cloud deliveries. A
// reader can see the complete directory or nothing. The original filename
// is metadata only. A duplicate must verify the first winner on disk.
export function publishStored(parent:string,id:string,bytes:Buffer,intent:object,receipt:object,current:()=>void){
  if(!wireId("nonce",id))throw Error("integrity_failed");
  mkdirSync(parent,{recursive:true,mode:0o700});
  const target=join(parent,id),temp=mkdtempSync(join(parent,".incoming-"));
  try{
    for(const [name,value] of [
      ["content",bytes],["file.json",JSON.stringify(intent)],["receipt.json",JSON.stringify(receipt)]
    ] as const)writeFileSync(join(temp,name),value,{flag:"wx",mode:0o600});
    current();
    if(existsSync(target))return false;
    try{renameSync(temp,target);return true}
    catch(error){
      if(existsSync(target))return false;
      throw error;
    }
  }finally{rmSync(temp,{force:true,recursive:true})}
}
