import {readPrivateText,privateRecord} from "./private-record.ts";
import {join,isAbsolute} from "node:path";
import {appendFileSync,lstatSync,writeFileSync} from "node:fs";
import {bloodNumber,wireId,computeKeyFingerprint, generateEd25519KeyPair, normalizeFederatedAddress, type SerializedKeyPair} from "@aimp-relay/protocol";
import {type AimpBridgeClient, DEFAULT_RELAY_URL} from "./client.ts";
import {confirmLocal} from "./confirm-local.ts";
import {changeHostWake,checkedWakeLease,hostEndpoint,reserveNotification,watchHostEvents} from "./host-wake.ts";
import {MuseHost,bindMuse,diagnoseMuse,locateMuseHistory,notifyMuse,probeMuse,type MuseBinding} from "./muse-host.ts";
import {digest,trackingAvailable,withWakeWindow} from "./reply-store.ts";
import {noticePair} from "./notice-pin.ts";

type Registration={provider:"muse-mac";relay:string;binding:MuseBinding;keys:SerializedKeyPair};
const usage="wake init|check|find-history|notice-pin|listen|authorize|revoke --data-dir DIR";
async function withMuse<T>(run:(host:MuseHost)=>Promise<T>){
  const host=new MuseHost();
  try{return await run(host);}finally{await host.close();}
}

function privatePath(path:string,dir=false){
  const stat=lstatSync(path);
  if ((stat.mode&0o077)!==0 || stat.uid!==process.getuid?.() || (dir?!stat.isDirectory():!stat.isFile()||stat.nlink!==1))
    throw Error("host_private_directory_required");
}

export async function wakeCli(client:AimpBridgeClient,args:string[],flags:Record<string,string>){
  const action=args[0]??"",dir=client.store.dataDir;
  const properties=Object.fromEntries(Object.entries(flags).map(([key,value])=>[key,value==="true"?2:value?1:0]));
  const command=bloodNumber("wake_cli",JSON.stringify({action,flags:properties}),args.length,
    Number(isAbsolute(flags["data-dir"]??"")),Number(wireId("challenge",flags["notice-pin"])));
  if(command===2)throw Error("host_history_requires_pinned_navigation");
  if(command===3)throw Error("host_diagnostics_require_pin");
  if(command!==1)throw Error(usage);
  const findPinnedHistory=flags["find-pinned-history"]==="true";
  if(!trackingAvailable)throw Error("host_sqlite_required");
  if(action==="authorize"||action==="revoke"){
    console.log(JSON.stringify(await changeHostWake(client,action,flags)));return;
  }
  privatePath(dir,true);
  const path=join(dir,"host-wake.json");
  if(action==="init"){
    if(flags.provider!=="muse-mac" || !flags.vm || !flags.companion || process.platform!=="darwin") throw Error(usage);
    const sender=normalizeFederatedAddress(flags.from??""),recipient=normalizeFederatedAddress(flags.to??"");
    const relay=flags.relay??DEFAULT_RELAY_URL;
    hostEndpoint({sender,recipient,relay});
    if(!relay.startsWith("https://"))throw Error("host_https_required");
    const binding=await withMuse(host=>bindMuse(sender,recipient,[flags.vm!,flags.companion!],host));
    const keys=await generateEd25519KeyPair();
    await confirmLocal(flags)("BIND",`绑定已打开的 Muse 主聊天，${sender} → ${recipient}，${relay}。两节点离线时，每个有效任务最多发一次固定通知，仅含随机编号和启动核对要求。不会打开设置或读取任务。`);
    const record:Registration={provider:"muse-mac",binding,keys,relay};
    writeFileSync(path,JSON.stringify(record),{mode:0o600,flag:"wx"});
    console.log(JSON.stringify({state:"bound",sender,recipient,host_key:keys.publicKeyB64,fingerprint:keys.keyFingerprint}));
    return;
  }
  privatePath(path);
  const data=privateRecord<Registration>(readPrivateText(path,"invalid_wake_config"),"invalid_wake_config");
  const {keys,binding,relay}=data;
  if(data.provider!=="muse-mac" || !relay.startsWith("https://") ||
    keys.keyFingerprint!==await computeKeyFingerprint(keys.publicKeyB64))throw Error("invalid_wake_config");
  const {sender,recipient}=binding;
  hostEndpoint({sender,recipient,relay});
  const leasePath=flags["lease-file"];
  const lease=leasePath===undefined?undefined:(()=>{
    if(!isAbsolute(leasePath))throw Error("invalid_host_lease");
    privatePath(leasePath);
    return checkedWakeLease(privateRecord(readPrivateText(leasePath,"invalid_host_lease"),"invalid_host_lease"),{sender,recipient});
  })();
  const pin=flags["notice-pin"];
  const locate=flags["locate-main"]==="true";
  const proof=()=>{
    if(!leasePath || !lease)throw Error("invalid_host_lease");
    try{
      const db=join(dir,"reply-index.sqlite"),audit=join(dir,"host-audit.jsonl");
      privatePath(dir,true);
      for(const file of [path,leasePath,db,audit])privatePath(file);
      if(lstatSync(audit).size>8*1024*1024 || digest(privateRecord<Registration>(readPrivateText(path,"invalid_wake_config"),"invalid_wake_config"))!==digest(data) ||
         digest(privateRecord(readPrivateText(leasePath,"invalid_host_lease"),"invalid_host_lease"))!==digest(lease))throw Error();
      return noticePair(readPrivateText(audit,"host_notice_proof_unavailable"),db,lease,digest([keys.keyFingerprint,binding,relay]),pin);
    }catch{throw Error("host_notice_proof_unavailable");}
  };
  if(action==="find-history"){
    proof();
    const report=await withWakeWindow(dir,()=>withMuse(host=>locateMuseHistory(binding,proof,host)));
    return console.log(JSON.stringify(report));
  }
  if(action==="check" || action==="notice-pin"){
    const pair=action==="notice-pin" || pin!==undefined?proof():undefined;
    if(flags.diagnostics==="true"){
      if(!pair)throw Error("host_diagnostics_require_pin");
      const report=await withMuse(host=>diagnoseMuse(binding,pair,host));
      console.log(JSON.stringify(report));
      if(report.state!=="ready")process.exitCode=2;
      return;
    }
    const {presence,needsMain}=await withMuse(host=>probeMuse(binding,host,locate,pair));
    console.log(JSON.stringify({state:needsMain?"needs_main":"ready",sender,recipient,relay,offline:presence.offline,
      host_key:keys.publicKeyB64,fingerprint:keys.keyFingerprint,...(pair?{notice_pin:pair.pin}:{})}));return;
  }
  const protectedIds=pin!==undefined?proof().events:undefined;
  const stop=new AbortController();
  const cancel=()=>stop.abort();
  const log=(state:string,meta:object={})=>{
    const line=JSON.stringify({at:Date.now(),state,...meta});
    const audit=join(dir,"host-audit.jsonl");
    try { privatePath(audit); }
    catch (e) {
      if((e as NodeJS.ErrnoException).code!=="ENOENT")throw e;
      writeFileSync(audit,"",{flag:"wx",mode:0o600});
    }
    appendFileSync(audit,line+"\n",{mode:0o600});
    console.log(line);
  };
  process.once("SIGINT",cancel);process.once("SIGTERM",cancel);
  try {
    await watchHostEvents({sender,recipient,relay,privateKeyPkcs8B64:keys.privateKeyPkcs8B64},{
      ...(lease?{lease}:{}),signal:stop.signal,ready:info=>log("listening",info),disconnected:()=>log("disconnected"),
      event:async (e,live)=>{
        if(!reserveNotification(dir,e,protectedIds))return;
        const record=(state:string,extra?:object)=>log(state,{event:e.event,message:e.message,...extra});
        record("issued",{queued:e.queued,issued:e.issued,expires:e.expires});
        try{
          await withWakeWindow(dir,()=>withMuse(host=>
            notifyMuse(binding,e,record,host,live,locate,pin!==undefined?proof:undefined,{findPinnedHistory})));
        }
        catch(err){
          const code=err instanceof Error && /^host_[a-z_]+$/.test(err.message)?err.message:"host_provider_failed";
          record("stopped",{code});
        } finally {
          if(flags.once)cancel();
        }
      },
    });
    if(lease && Date.now()>=lease.expires)log("lease_expired");
  }catch(err){
    // A pinned launch service must not restart into a replacement lease.
    if(!lease || !(err instanceof Error) || err.message!=="host_wake_unauthorized_or_invalid")throw err;
    log("lease_rejected");
  }finally{
    process.off("SIGINT",cancel);process.off("SIGTERM",cancel);
  }
}
