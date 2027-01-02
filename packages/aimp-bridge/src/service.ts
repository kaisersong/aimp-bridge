import {withProfileControl} from "./reply-store.ts";
import {authorizedReceiver,receiverStamp} from "./service-identity.ts";
import {readPrivateText,privateRecord} from "./private-record.ts";
import { createHash, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, unlinkSync, writeFileSync, appendFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";
import { bloodNumber, bloodReal } from "@aimp-relay/protocol";
import type { AimpBridgeClient } from "./client.ts";
import { RuleBook } from "./rules.ts";
import { autoReply } from "./auto-reply.ts";

type Startup = "login" | "boot" | "external";
export type ServicePolicy = { address:string; from:string; since:string; until:string; startup:Startup; dist:string; proxy?:string; disabled?:boolean; revision?:string; receiver?:string };
type Job = { label:string; node:string; cli:string; data:string; until?:string; startup:Startup };
type Flags = Record<string,string>;
const farFuture = "9999-12-31T23:59:59.000Z";

export function policyFor(address:string, flags:Flags, now=Date.now()):ServicePolicy {
  const {from, until, startup="login", since=new Date(now).toISOString()}=flags;
  const dist=flags["xiaok-dist"]??"";
  const rulesOnly=flags["rules-only"]==="true";
  const end=until==="revoked"?farFuture:until;
  const installed=!dist?0:isAbsolute(dist) && existsSync(join(dist,"ai/agent.js"))?1:2;
  const status=bloodNumber("service_install",address,from??"",startup,Number(rulesOnly),installed,
    bloodReal(Date.parse(since)),bloodReal(Date.parse(end??"")),bloodReal(now));
  if(status!==1)throw Error([
    "--rules-only cannot be used with --from","provide one exact --from address","--startup login|boot|external",
    "external requires --rules-only","provide --xiaok-dist ABSOLUTE_PATH","provide valid --since and --until ISO_DATE|revoked",
  ][status-2]??"invalid_service_options");
  const proxy=flags["https-proxy"];
  if(proxy){
    const url=new URL(proxy);
    if(url.protocol!=="http:"||url.username||url.password||url.pathname!=="/"||url.search||url.hash) throw Error("expected an HTTP CONNECT proxy without credentials");
    if(!proxySupport())throw Error("this Node version lacks setGlobalProxyFromEnv");
  }
  return {address,from:from??"",since:new Date(since).toISOString(),until:new Date(end!).toISOString(),startup:startup as Startup,dist,proxy};
}

function proxySupport(){
  return (http as typeof http & {setGlobalProxyFromEnv?:()=>void}).setGlobalProxyFromEnv;
}

const xml=(value:string)=>value.replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;");
export function launchPlist(job:Job, user:string, home:string){
  const argv=[job.node,job.cli,"service","run","--data-dir",job.data];
  return `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>${xml(job.label)}</string>
${job.startup==="boot"?"<key>UserName</key><string>"+xml(user)+"</string>":""}
<key>EnvironmentVariables</key><dict><key>HOME</key><string>${xml(home)}</string></dict>
<key>ProgramArguments</key><array>${argv.map(s=>"<string>"+xml(s)+"</string>").join("")}</array>
<key>WorkingDirectory</key><string>${xml(job.data)}</string>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>10</integer>
</dict></plist>\n`;
}

function command(bin:string, args:string[], optional=false, input?:string) {
  const r=spawnSync(bin,args,{encoding:"utf8",windowsHide:true,input,timeout:45000});
  if(r.error) throw r.error;
  if(r.status!==0 && !optional) throw Error(`${bin} failed (${r.status}): ${r.stderr.slice(0,350)}`);
  return {ok:r.status===0,out:r.stdout,err:r.stderr};
}

const quote=(s:string)=>"'"+s.replaceAll("'","''")+"'";
export function scheduledTask(job:Job, action:string){
  // Node is the task process itself. No command interpreter or interactive desktop
  // is required at startup. Never pass device or owner credentials to the scheduler.
  const args='"'+job.cli+'" service run --data-dir "'+job.data+'"';
  const init=`$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$name=${quote(job.label)}
function Find-AimpTask {
  try { Get-ScheduledTask -TaskName $name -TaskPath '\\' -ErrorAction Stop }
  catch { if ($_.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound*') { throw } }
}
$t=Find-AimpTask
`;
  const stop=`if($t){
  Stop-ScheduledTask -InputObject $t
  Unregister-ScheduledTask -InputObject $t -Confirm:$false
  if(Find-AimpTask){throw "Task is still installed"}
}\n`;
  if(action==="status") return init+`if($t){$t.State.ToString()}else{'Absent'}`;
  if(action==="remove")return init+stop;
  if(action==="snapshot")return init+`if($t){
  $xml=Export-ScheduledTask -TaskName $name -TaskPath '\\'
  [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($xml))
}`;
  if(action==="restore")return init+`
$xml=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()))
if($t){Stop-ScheduledTask -InputObject $t}
Register-ScheduledTask -TaskName $name -TaskPath '\\' -Xml $xml -Force | Out-Null
Start-ScheduledTask -TaskName $name -TaskPath '\\'
`;
  if(action!=="install")throw Error("unknown service action");
  const boot=job.startup==="boot";
  const end=job.until && job.until!==farFuture ? job.until.replace(/\.\d{3}Z$/,"Z") : undefined;
  // Use the scheduler's clock, including any delay starting PowerShell. A
  // short window still starts the task immediately, with no invalid trigger.
  const watch=end && Date.parse(end)<=Date.now()+60_000 ? "" : `
$watchStart=(Get-Date).AddMinutes(1)
${end ? "if ($watchStart.ToUniversalTime() -lt [DateTimeOffset]::Parse("+quote(end)+").UtcDateTime) {" : ""}
$watch=New-ScheduledTaskTrigger -Once -At $watchStart -RepetitionInterval (New-TimeSpan -Minutes 1)
${end ? "$watch.EndBoundary="+quote(end)+"\n$triggers+=$watch\n}" : ""}`;
  return init+`
$user=[Security.Principal.WindowsIdentity]::GetCurrent().Name
$a=New-ScheduledTaskAction -Execute ${quote(job.node)} -Argument ${quote(args)} -WorkingDirectory ${quote(job.data)}
$p=New-ScheduledTaskPrincipal -UserId $user -LogonType ${boot?"S4U":"Interactive"} -RunLevel Limited
$g=New-ScheduledTaskTrigger ${boot?"-AtStartup":"-AtLogOn -User $user"}
# Scheduler restart-on-failure is not guaranteed for a task launched on demand.
# A second trigger only starts a missing process. IgnoreNew prevents overlap.
$triggers=@($g)
${watch}
$s=New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
if($t){Stop-ScheduledTask -InputObject $t}
Register-ScheduledTask -TaskName $name -TaskPath '\\' -Action $a -Settings $s -Trigger ${end ? "$triggers" : "@($g,$watch)"} -Principal $p -Force | Out-Null
Start-ScheduledTask -TaskName $name -TaskPath '\\'
`;
}

function manage(job:Job, action:string, snapshot?:string){
  // An external supervisor owns the process. Never install a timer or claim
  // that a process is running based on the existence of a policy file.
  if(job.startup==="external")return action==="status"?"external":undefined;
  if(process.platform==="win32"){
    const script=Buffer.from(scheduledTask(job,action),"utf16le").toString("base64");
    const ps=join(process.env.SystemRoot!,"System32","WindowsPowerShell","v1.0","powershell.exe");
    return command(ps,["-NoProfile","-NonInteractive","-EncodedCommand",script],false,snapshot).out.trim();
  }
  if(process.platform!=="darwin") throw Error("service currently supports macOS and Windows");
  const boot=job.startup==="boot",user=userInfo();
  if(user.uid===0)throw Error("run as the enrolled user, not root");
  const domain=boot?"system":"gui/"+user.uid;
  const dir=boot?"/Library/LaunchDaemons":join(homedir(),"Library/LaunchAgents");
  const file=join(dir,job.label+".plist");
  const run=(bin:string,args:string[],input?:string)=>boot
    ?command("/usr/bin/sudo",["-n",bin,...args],false,input):command(bin,args,false,input);
  const label=domain+"/"+job.label;
  if(action==="snapshot")return existsSync(file)?readFileSync(file,"utf8"):undefined;
  const status=command("/bin/launchctl",["print",label],true);
  if(!status.ok && !/Could not find (?:specified )?service/i.test(status.err+status.out))
    throw Error("Cannot verify launchd job: "+status.err.slice(0,250));
  if(action==="status")return status.ok?status.out.match(/state = ([^\n]+)/)?.[1]??"loaded":"absent";
  const plist=snapshot ?? launchPlist(job,user.username,user.homedir);
  // launchd removes jobs asynchronously. When the program did not change,
  // refresh policy with kickstart instead of racing a new bootstrap.
  if(action!=="remove" && status.ok && existsSync(file) && readFileSync(file,"utf8")===plist){
    run("/bin/launchctl",["kickstart","-k",label]);
    return;
  }
  if(status.ok)run("/bin/launchctl",["bootout",label]);
  if(action==="remove"){
    if(existsSync(file)){
      if(boot)run("/bin/unlink",[file]);else unlinkSync(file);
    }
    return;
  }
  if(boot){
    // The CLI runs unprivileged. Only the system-owned definition is installed
    // by the administrator. The worker runs under UserName, never as root.
    run("/usr/bin/tee",[file],plist);
    run("/bin/chmod",["644",file]);
  }else{
    mkdirSync(dir,{recursive:true,mode:0o700});
    save(file,plist);
  }
  for(let attempt=0;;attempt++){
    try {run("/bin/launchctl",["bootstrap",domain,file]);return;}
    catch(err){
      if(!bloodNumber("service_bootstrap",attempt,Number(err instanceof Error && err.message.includes("Bootstrap failed: 5"))))throw err;
      command("/bin/sleep",["1"]);
    }
  }
}

function save(file:string,body:string) {
  const temp=file+"."+randomUUID();
  writeFileSync(temp,body,{mode:0o600,flag:"wx"});
  renameSync(temp,file);
}

export function policyStillActive(file:string,revision:string) {
  try { return readPrivateText(file,"invalid_service_policy")===revision; }
  catch { return false; }
}

export async function service(client:AimpBridgeClient, action:string|undefined, flags:Flags, scheduler=manage){
  const data=realpathSync(client.store.dataDir);
  const work=()=>applyService(client,data,action??"",flags,scheduler);
  if(action==="remove" || action==="install")return withProfileControl(data,"service-admin",work);
  return work();
}

async function applyService(client:AimpBridgeClient,data:string,action:string,flags:Flags,scheduler:typeof manage){
  const file=join(data,"service.json"),log=join(data,"service.jsonl");
  const label="space.aimp.bridge."+createHash("sha256").update(data).digest("hex").slice(0,20);
  const original=existsSync(file)?readPrivateText(file,"invalid_service_policy"):undefined;
  const prev:ServicePolicy|undefined=original===undefined?undefined:privateRecord(original,"invalid_service_policy");
  // An interrupted install can leave a scheduler entry without a policy.
  const orphanBoot=process.platform==="darwin" && existsSync(join("/Library/LaunchDaemons",label+".plist"));
  const job:Job={data,label,node:process.execPath,cli:fileURLToPath(import.meta.url),startup:prev?.startup??(orphanBoot?"boot":"login")};
  const unit=bloodNumber("service_unit",action,Number(!!prev),
    prev?.disabled===undefined?0:typeof prev.disabled==="boolean"?Number(prev.disabled):2,
    Number(action==="run" && !!prev && authorizedReceiver(client,prev)),
    bloodReal(Date.parse(prev?.since??"")),bloodReal(Date.parse(prev?.until??"")),bloodReal(Date.now()));
  if(unit===0)throw Error("service install|status|remove --data-dir DIR [--startup login|boot|external (--from ADDRESS --xiaok-dist DIR | --rules-only) --until ISO_DATE|revoked]");
  if(unit===4)return;
  if(unit===6)throw Error("service enrollment changed");
  if(unit===9)throw Error("invalid_service_policy");
  if(unit===5 || unit===7){
    if(!prev || !original)throw Error("invalid_service_policy");
    console.log=(...args:unknown[])=>{
      if(existsSync(log)&&bloodNumber("service_journal",bloodReal(statSync(log).size)))renameSync(log,log+".1");
      appendFileSync(log,args.join(" ")+"\n",{mode:0o600});
    };
    if(unit===5){
      console.log(JSON.stringify({event:"expired",at:new Date().toISOString()}));return;
    }
    if(prev.proxy){
      const configure=proxySupport();
      if(!configure)throw Error("Node proxy support required");
      // Configure only this process. The model child retains its original network settings.
      const inherited={...process.env};
      try{
        for(const key of ["HTTPS_PROXY","https_proxy"])process.env[key]=prev.proxy;
        for(const key of ["NO_PROXY","no_proxy"])process.env[key]="";
        configure();
      }finally{
        for(const key of ["HTTPS_PROXY","https_proxy","NO_PROXY","no_proxy"]){
          if(inherited[key]===undefined) delete process.env[key];
          else process.env[key]=inherited[key];
        }
      }
    }
    const book=new RuleBook(data,prev,client.store.requireConfig());
    return autoReply(client,{from:prev.from,since:prev.since,until:prev.until,"xiaok-dist":prev.dist},
      ()=>policyStillActive(file,original)&&authorizedReceiver(client,prev),()=>book.read());
  }
  if(unit===8){
    const cfg=client.store.requireConfig();
    const policy={...policyFor(cfg.address,flags),revision:"receiver_"+randomUUID(),receiver:receiverStamp(client,cfg)};
    const prepare=(observed:number)=>bloodNumber("service_prepare",Number(!!prev),
      Number(prev?.startup===policy.startup),Number(policy.startup==="external"),Number(orphanBoot),observed);
    let step=prepare(0);
    job.startup=policy.startup;
    job.until=policy.until;
    let snapshot:string|undefined;
    if(step===1){
      snapshot=scheduler(job,"snapshot");
      step=prepare(1);
    }else if(step===2){
      step=prepare(/^absent$/i.test(scheduler(job,"status")??"")?1:2);
    }
    if(step===4)throw Error("remove the existing service before switching startup mode");
    if(step!==3)throw Error("remove the orphaned service before installing");
    const next=JSON.stringify(policy,null,2);
    if(!authorizedReceiver(client,policy))throw Error("service enrollment changed");
    if(original===undefined?existsSync(file):!policyStillActive(file,original))throw Error("service policy changed");
    save(file,next);
    let failure:unknown;
    let installed=false;
    try{scheduler(job,"install");installed=true;}
    catch(error){failure=error;}
    const decision=bloodNumber("service_commit",Number(policyStillActive(file,next)),
      Number(authorizedReceiver(client,policy)),Number(installed),Number(!!original),Number(!!snapshot));
    if(decision===0)throw Error("service policy changed",{cause:failure});
    if(decision!==1){
      const err=installed?Error("service enrollment changed"):failure;
      try{
        const replacement=decision===4?JSON.stringify({...policy,disabled:true}):original!;
        save(file,replacement);
        if(decision===2)scheduler(job,"restore",snapshot);
        else scheduler(job,"remove");
        if(!policyStillActive(file,replacement))throw Error("service policy changed");
        if(decision===4)unlinkSync(file);
      }catch(rollback){
        throw new AggregateError([err,rollback],"Service installation failed and rollback was incomplete: "+String(err)+" / "+String(rollback));
      }
      throw err;
    }
    RuleBook.retire(data,prev?.revision);
    console.log(JSON.stringify({label,action,log,...policy}));return;
  }
  // Revoke local permission before stopping the OS job. Preserve any newer
  // policy even if a scheduler action or manual update ran concurrently.
  const marker=unit===3?JSON.stringify({...prev,disabled:true}):undefined;
  if(marker!==undefined)save(file,marker);
  const state=scheduler(job,unit===1?"status":"remove");
  if(marker!==undefined){
    if(!policyStillActive(file,marker))throw Error("service policy changed");
    RuleBook.retire(data,prev!.revision);
    unlinkSync(file);
  }
  console.log(JSON.stringify({label,state:state||"removed",log,...prev}));
}
