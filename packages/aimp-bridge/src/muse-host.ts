import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {setTimeout as delay} from "node:timers/promises";
import {randomHex,validHostEvent} from "@aimp-relay/protocol";
import type {HostNotification} from "./host-wake.ts";
import {digest} from "./reply-store.ts";

const run=promisify(execFile);
const driver="/Applications/CuaDriver.app/Contents/MacOS/cua-driver";
const tailscale="/Applications/Tailscale.app/Contents/MacOS/Tailscale";
const app="/Applications/Muse.app";
const binary=app+"/Contents/MacOS/Muse";
const protection=[
  [app,"com.meta.endo","V9WTTPBFK9"],
  ["/Applications/CuaDriver.app","com.trycua.driver","YCK386LBJ7"],
  ["/Applications/Tailscale.app","io.tailscale.ipn.macsys","W5364U7YZB"],
] as const;

type Target={pid:number;window_id:number};
type NodePin={name:string;identity:string};
export type MuseBinding={recipient:string;sender:string;nodes:NodePin[];anchors:string[]};
type Probe={offline:boolean;observe?:boolean;seen:number[];nodes:NodePin[]};
const quietMs=30_000;
const maxFutureMs=10*60_000;
const snapshotOptions={tree_format:"elements",max_elements:6000,include_screenshot:false,since:null} as const;
type AX={role?:string;label?:string;value?:string;placeholder?:string;enabled?:boolean;
  element_token?:string;parent_index?:number;element_index?:number;selected?:boolean};
type Snapshot=Target&{app_name:string;window_title:string;total_element_count:number;returned_element_count:number;truncated:boolean;elements:AX[]};
type Log=(state:string,meta?:Record<string,string|number|boolean>)=>void;
const matches=(row:AX,r:RegExp)=>r.test(row.label??"");
const text=(row:AX)=>typeof row.value==="string"?row.value:row.label??"";
export const notice=(event:string)=>{
  if(!/^wake_[a-f0-9]{32}$/.test(event))throw Error("invalid_host_event");
  return "AIMP 唤醒通知 "+event+"。请确认云虚拟机已就绪，仅回显通知编号和本次系统 boot_id 前 8 位。不要手动收件、启动服务、处理或转发任务。";
};

type Peer={HostName?:string;DNSName?:string;ID?:string;UserID?:number;Online?:boolean;Active?:boolean;LastSeen?:string};
type Mesh={BackendState?:string;Self?:Peer;Peer?:Record<string,Peer>};
export function probeNodes(info:Mesh,names:string[]):Probe{
  const self=info.Self;
  if(info.BackendState!=="Running" || !self?.Online || !self.ID || !self.UserID ||
     names.length!==2 || names[0]===names[1])throw Error("host_presence_unavailable");
  const seen:number[]=[];
  let inactive=true;
  const now=Date.now();
  const nodes=names.map(name=>{
    if(!/^[a-z0-9-]{1,63}$/.test(name))throw Error("invalid_node_name");
    const all=Object.values(info.Peer??{}).filter(p=>p.HostName===name && p.DNSName?.split(".")[0]===name);
    const p=all[0];
    if(all.length!==1 || !p?.ID || p.UserID!==self.UserID || typeof p.Online!=="boolean" ||
       typeof p.Active!=="boolean")throw Error("host_presence_unavailable");
    const last=Date.parse(p.LastSeen??"");
    if(p.Online || p.Active || !Number.isFinite(last) || last<=0 || last>now+maxFutureMs) inactive=false;
    seen.push(last);
    return {name,identity:digest([self.ID,self.UserID,p.ID])};
  });
  if(nodes[0]!.identity===nodes[1]!.identity)throw Error("invalid_node_pair");
  const offline=inactive && seen.every(t=>t<=now-quietMs);
  // A recent or forward-dated LastSeen is not evidence of 30 seconds
  // offline. The listener can establish that interval locally instead.
  return {offline,observe:inactive&&!offline,seen,nodes};
}

function anchorRows(rows:AX[],sender:string,recipient:string){
  return [...new Set(rows.filter(r=>r.role==="AXStaticText" && text(r).includes(recipient) &&
    text(r).includes(sender)).map(r=>digest(text(r))))];
}

function checkWindow(snapshot:Snapshot,target:Target){
  const rows=snapshot?.elements;
  if(!snapshot || snapshot.app_name!=="Muse" || snapshot.window_title!=="Muse" ||
     snapshot.pid!==target.pid || snapshot.window_id!==target.window_id || snapshot.truncated!==false ||
     !Array.isArray(rows) || rows.length!==snapshot.total_element_count || rows.length!==snapshot.returned_element_count ||
     !rows.some(r=>r.role==="AXButton" && matches(r,/^(主聊天|Main chat)$/i)) ||
     rows.some(r=>["AXSheet","AXDialog","AXAlert"].includes(r.role??"") ||
       r.role==="AXButton" && matches(r,/^(移除附件|删除附件|移除文件|删除文件|移除图片|取消上传|取消编辑|取消回复|停止生成|Remove (?:attachment|file|image|photo)|Cancel (?:upload|edit|reply)|Stop generating)/i)))
    throw Error("host_window_changed");
  return rows;
}

function singleComposer(rows:AX[]){
  const inputs=rows.filter(r=>r.role==="AXTextArea");
  const input=inputs[0];
  if(inputs.length!==1 || !input?.enabled || !input.element_token)throw Error("host_composer_unavailable");
  return input;
}

function requireIdle(rows:AX[],input:AX){
  // Never infer an empty field from its label alone. A web placeholder
  // echoed as the value must also be an actual child of this composer.
  const empty=!input.value || (input.value===input.placeholder && input.element_index!==undefined &&
    rows.some(r=>r.parent_index===input.element_index && r.role==="AXStaticText" && text(r)===input.placeholder));
  if(!empty || rows.some(r=>r.role==="AXButton"&&r.enabled&&matches(r,/^(发送|发送消息|Send|Send message)$/i)))
    throw Error("host_draft_present");
}

export function checkComposer(snapshot:Snapshot,target:Target,binding:MuseBinding,expected?:string){
  const rows=checkWindow(snapshot,target);
  const anchors=anchorRows(rows,binding.sender,binding.recipient);
  if(new Set(binding.anchors.filter(x=>anchors.includes(x))).size<2)throw Error("host_conversation_changed");
  const input=singleComposer(rows);
  if(!matches(input,/^(消息|Message|Message Muse)$/i)) throw Error("host_composer_unavailable");
  if(expected===undefined)requireIdle(rows,input);
  else if(input.value!==expected)throw Error("host_text_unconfirmed");
  return input.element_token!;
}

// The optional navigation step is limited to an empty topic composer.
// A main composer without its pinned anchors must still fail closed.
function mainControl(snapshot:Snapshot,target:Target){
  const rows=checkWindow(snapshot,target);
  const input=singleComposer(rows);
  if(!matches(input,/^(?:Message in .+|在.+中发送消息|发消息到.+)$/i))return;
  requireIdle(rows,input);
  const buttons=rows.filter(r=>r.role==="AXButton" && matches(r,/^(主聊天|Main chat)$/i));
  const main=buttons[0];
  if(buttons.length!==1 || !main?.enabled || main.selected || !main.element_token)
    throw Error("host_main_chat_unavailable");
  return main.element_token;
}

async function command(executable:string,args:string[],timeout=10000){
  // No shell, no provider-specific session data, and no raw UI or command
  // output in errors. The helper can only interact with an existing window.
  try{
    const {stdout}=await run(executable,args,{timeout,maxBuffer:8*1024*1024,encoding:"utf8",
      env:{HOME:process.env.HOME,USER:process.env.USER,TMPDIR:process.env.TMPDIR,PATH:"/usr/bin:/bin",TAILSCALE_BE_CLI:"1"}});
    return stdout;
  }catch{throw Error("host_tool_unavailable");}
}

export class MuseHost{
  private readonly session="aimp-host-"+randomHex(6);
  async verify(){
    if(process.platform!=="darwin")throw Error("host_macos_required");
    for (const [bundle,id,team] of protection){
      await command("/usr/bin/codesign",["--verify","--strict",'-R=identifier "'+id+
        '" and anchor apple generic and certificate leaf[subject.OU] = "'+team+'"',bundle],20000);
    }
  }
  async presence(names:string[]){
    return probeNodes(JSON.parse(await command(tailscale,["status","--json"])),names);
  }
  private async call(action:string,args:object){
    const result=JSON.parse(await command(driver,["call",action,JSON.stringify({...args,session:this.session})],15000));
    return result.structuredContent??result.structured_content??result;
  }
  async window(){
    const list=await this.call("list_windows",{app:"com.meta.endo"});
    const wins=list.windows.filter((w:{app_name:string;title:string;layer:number;is_on_screen:boolean})=>
      w.app_name==="Muse" && w.title==="Muse" && w.layer===0 && w.is_on_screen);
    if(wins.length!==1)throw Error("host_window_unavailable");
    const {pid,window_id}=wins[0];
    if(!Number.isSafeInteger(pid)||!Number.isSafeInteger(window_id)||
      (await command("/bin/ps",["-p",String(pid),"-o","comm="])).trim()!==binary)throw Error("host_wrong_application");
    return {pid,window_id} as Target;
  }
  async read(target:Target):Promise<Snapshot>{
    return this.call("get_window_state",{...target,...snapshotOptions});
  }
  async steps(target:Target,steps:object[]):Promise<Snapshot>{
    const batch=await this.call("run_steps",{...target,delivery_mode:"background",foreground_fallback:false,
      steps,observe:snapshotOptions});
    if(!batch.ok || !batch.observation?.ok)throw Error("host_action_unconfirmed");
    return batch.observation.state;
  }
}

export async function bindMuse(sender:string,recipient:string,names:string[],host=new MuseHost()){
  await host.verify();
  const {nodes}=await host.presence(names);
  const target=await host.window(),view=await host.read(target);
  const rows=checkWindow(view,target);
  const anchors=anchorRows(rows,sender,recipient).slice(-6);
  const binding={sender,recipient,nodes,anchors};
  checkComposer(view,target,binding);
  return binding;
}

type Host=Pick<MuseHost,"verify"|"presence"|"window"|"read"|"steps">;
async function pinnedPresence(binding:MuseBinding,host:Host){
  const presence=await host.presence(binding.nodes.map(n=>n.name));
  if(digest(presence.nodes)!==digest(binding.nodes))throw Error("host_identity_changed");
  return presence;
}

export async function probeMuse(binding:MuseBinding,host:Host=new MuseHost(),locateMain=false){
  await host.verify();
  const presence=await pinnedPresence(binding,host);
  const target=await host.window();
  const snapshot=await host.read(target);
  if(locateMain && mainControl(snapshot,target))return {presence,target,needsMain:true};
  const token=checkComposer(snapshot,target,binding);
  return {presence,target,token,needsMain:false};
}

// Use monotonic time only while both node pins, inactivity flags and
// timestamps remain unchanged. Missing / implausible data never qualifies.
async function confirmedPresence(binding:MuseBinding,host:Host,event:HostNotification,valid:()=>boolean){
  const initial=await pinnedPresence(binding,host);
  if(initial.offline)return (p:Probe)=>p.offline;
  if(!initial.observe || event.expires-Date.now()<=quietMs)return;
  const stable=(p:Probe)=>Boolean((p.offline||p.observe) && digest(p.seen)===digest(initial.seen));
  const start=performance.now();
  let previous=start;
  while(previous-start<quietMs){
    if(!valid())throw Error("host_state_changed");
    await new Promise<void>(resolve=>setTimeout(resolve,3000));
    if(!valid())throw Error("host_state_changed");
    const current=await pinnedPresence(binding,host);
    const now=performance.now();
    if(!stable(current) || now-previous>10_000)return;
    previous=now;
  }
  return stable;
}

// Only one click on the unique main-chat control. Re-read during rendering
// without clicking again. No text until the pinned conversation is verified.
async function selectMain(host:Host,target:Target,binding:MuseBinding,control:string,valid:()=>boolean){
  let snapshot=await host.steps(target,[{click:{element_token:control}}]);
  for(let attempt=0; ; attempt++){
    if(!valid())throw Error("host_state_changed");
    try{return checkComposer(snapshot,target,binding);}
    catch(error){
      if(attempt>=12 || !(error instanceof Error) ||
        !["host_conversation_changed","host_composer_unavailable"].includes(error.message))throw error;
      await delay(500);
      snapshot=await host.read(target);
    }
  }
}

// No general send-text operation. Only an issued host event can reach this
// provider. The delivery button is used once, without foreground fallback.
export async function notifyMuse(binding:MuseBinding,event:HostNotification,log:Log,host:Host=new MuseHost(),
  live?:AbortSignal,locateMain=false){
  const valid=()=>!live?.aborted && validHostEvent(event,binding.recipient,binding.sender);
  if(!valid())throw Error("invalid_host_event");
  await host.verify();
  if(!valid())throw Error("host_state_changed");
  const confirmed=await confirmedPresence(binding,host,event,valid);
  if(!confirmed){log("online_or_uncertain");return;}
  if(!valid())throw Error("host_state_changed");
  const target=await host.window();
  const confirmOffline=async()=>{
    const current=await pinnedPresence(binding,host);
    if(!valid()||!confirmed(current) || digest(await host.window())!==digest(target) || !valid())
      throw Error("host_state_changed");
    return current;
  };
  const current=await confirmOffline();
  log("offline",{lastSeen:Math.max(...current.seen),localObservation:!current.offline});
  const snapshot=await host.read(target);
  const main=locateMain?mainControl(snapshot,target):undefined;
  if(!valid())throw Error("host_state_changed");
  const body=notice(event.event);
  let token:string;
  if(main){
    log("locating_main");
    await selectMain(host,target,binding,main,valid);
    await confirmOffline();
    token=checkComposer(await host.read(target),target,binding);
    log("main_verified");
  }else token=checkComposer(snapshot,target,binding);
  if(!valid())throw Error("host_state_changed");
  const typed=await host.steps(target,[{click:{element_token:token}},{type_text:{element_token:token,text:body}}]);
  // Web composers can commit their AX value one render after insertion.
  // Recheck without typing or submitting again.
  try { checkComposer(typed,target,binding,body); }
  catch(err){
    if(!(err instanceof Error && err.message==="host_text_unconfirmed"))throw err;
    await delay(350);
  }
  await confirmOffline();
  // Checking both nodes can take time. Never submit a stale draft or a
  // send control captured before the last window / presence check.
  const currentView=await host.read(target);
  const composer=checkComposer(currentView,target,binding,body);
  const buttons=currentView.elements.filter(r=>r.role==="AXButton"&&matches(r,/^(发送|发送消息|Send|Send message)$/i));
  if(buttons.length>1 || (buttons.length===1 && (!buttons[0]?.enabled || !buttons[0].element_token)))
    throw Error("host_ambiguous_send");
  // Use a snapshot-bound control, never global key events. No retry if
  // delivery is ambiguous, including timeout after the commit below.
  const button=buttons[0]?.element_token;
  if(!valid())throw Error("host_state_changed");
  log("committing");
  const sent=await host.steps(target,[button?{click:{element_token:button}}:
    {press_key:{element_token:composer,key:"return"}}]);
  const shown=(s:Snapshot)=>{
    const rows=checkWindow(s,target);
    const input=rows.find(r=>r.role==="AXTextArea");
    return !input?.value?.includes(event.event) && rows.some(r=>r.role==="AXStaticText" &&
       r.parent_index!==input?.element_index && text(r).includes(body));
  };
  if(!shown(sent)){
    await delay(900);
    if(!shown(await host.read(target)))throw Error("host_submission_unconfirmed");
  }
  log("visible");
}
