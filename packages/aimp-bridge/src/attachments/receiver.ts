import {privateRecord,readPrivateText} from "../private-record.js";
import {bloodNumber} from "@aimp-relay/protocol";
import {createPrivateKey,X509Certificate} from "node:crypto";
import {existsSync,lstatSync,readFileSync} from "node:fs";
import {join} from "node:path";
import {publishStored} from "./publication.js";
import {listenDirect} from "../file-direct.js";
import {listenAddresses,selectEndpoint} from "../file-network.js";
import {check,digest,hash,maxBytes,policy,signedBy,type Card,type Intent,type Receipt,type Signed} from "./contract.js";

type Action="probe"|"status"|"put";
type Access={
  dir:string;
  active:()=>boolean;
  authorize:()=>Promise<void>;
  accept:(intent:Intent,action:Action)=>boolean;
  sign:(value:unknown)=>Promise<string>;
};

// The same narrow receiver runs in a Bridge process and in a desktop embedding
// an older sending SDK. It never offers general, peer-initiated file storage.
export async function listenAttachment(access:Access,card:Card,key:string,route:"lan"|"tailscale"){
  const c=card.value;
  signedBy(c.receiver,card);
  check(c.policy===policy(route)&&c.expires>Date.now()&&new X509Certificate(c.cert).checkPrivateKey(createPrivateKey(key)),"denied");
  const bound=digest(card);
  const addresses=await listenAddresses();
  const hosts=addresses[route].filter(ip=>c[route].includes(ip));
  check(hosts.length&&access.active(),"unavailable");
  const servers:Awaited<ReturnType<typeof listenDirect>>[]=[];
  try{
    for(const host of hosts)servers.push(await listenDirect({
      host,port:c.port,cert:c.cert,key,maxFileBytes:maxBytes,
      async handle(action,header,bytes,remote){
        // Inspect the original bytes, including nested duplicate keys. Keep
        // the SDK's compact serialization invariant and platform signatures.
        check(bloodNumber("attach_request",header,action,route,bound,BigInt(c.expires),
          bytes.length,action==="put"?hash(bytes):"")===1,"integrity_failed");
        const request:Signed<{intent:Intent;purpose:Action}>=JSON.parse(header);
        check(JSON.stringify(request)===header,"integrity_failed");
        signedBy(c.sender,request);
        const i=request.value.intent;
        const current=()=>check(access.active()&&Date.now()<i.expires,"denied");
        current();
        const src=await selectEndpoint(route,remote,AbortSignal.timeout(5500));
        check(src.code==="ready"&&src.localAddress===host,"denied");
        await access.authorize();
        current();
        check(access.accept(i,action),"denied");
        const seal=async<T>(value:T)=>{
          const rec={value,signature:await access.sign(value)};
          current();signedBy(c.receiver,rec);return rec;
        };
        const fingerprint=digest(i);
        if(action==="probe")return JSON.stringify(await seal({type:"ready",digest:fingerprint}));
        const parent=join(access.dir,"received"),dir=join(parent,i.id);
        const prior=()=>{
          const content=join(dir,"content"),stat=lstatSync(content);
          check(stat.isFile()&&stat.size===i.size&&hash(readFileSync(content))===i.sha256,"integrity_failed");
          const saved=<T>(file:string)=>privateRecord<T>(readPrivateText(join(dir,file),"integrity_failed"),"integrity_failed");
          const receipt=saved<Receipt>("receipt.json");
          signedBy(c.receiver,receipt);
          check(bloodNumber("file_receipt",JSON.stringify(receipt.value),i.id,fingerprint,BigInt(i.expires))===1&&
            digest(saved("file.json"))===fingerprint,"integrity_failed");
          return JSON.stringify(receipt);
        };
        if(existsSync(dir))return prior();
        if(action==="status")return JSON.stringify(await seal({type:"pending",digest:fingerprint}));
        const receipt=await seal({type:"stored",id:i.id,digest:fingerprint,saved:Date.now()});
        // The async signature may race a duplicate or revocation. Publish the
        // bytes and both records together, with no awaits after the final gate.
        if(existsSync(dir))return prior();
        check(access.accept(i,action),"denied");
        return publishStored(parent,i.id,bytes,i,receipt,current)?JSON.stringify(receipt):prior();
      },
    }));
    return servers;
  }catch(error){
    for(const server of servers){server.close();server.closeAllConnections?.()}
    throw error;
  }
}
