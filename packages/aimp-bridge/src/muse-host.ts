import { MacWindow, meshStatus, verifyInstalled, type Target, type Snapshot, type AX } from "./mac-window.ts";
import {setTimeout as delay} from "node:timers/promises";
import {validHostEvent} from "@aimp-relay/protocol";
import type {HostNotification} from "./host-wake.ts";
import type {NoticePair} from "./notice-pin.ts";
import {digest} from "./reply-store.ts";

const app="/Applications/Muse.app";
const binary=app+"/Contents/MacOS/Muse";
const protection=[
  [app,"com.meta.endo","V9WTTPBFK9"],
  ["/Applications/CuaDriver.app","com.trycua.driver","YCK386LBJ7"],
  ["/Applications/Tailscale.app","io.tailscale.ipn.macsys","W5364U7YZB"],
] as const;

type NodePin={name:string;identity:string};
export type MuseBinding={recipient:string;sender:string;nodes:NodePin[];anchors:string[]};
type Probe={offline:boolean;observe?:boolean;seen:number[];nodes:NodePin[]};
const quietMs=30_000;
const maxFutureMs=10*60_000;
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

// Muse changes the accessible name on unread updates. Accept only the
// observed badge in the dedicated sidebar slot, never a topic by prefix.
function mainButton(rows:AX[]){
  const buttons=rows.filter(r=>r.role==="AXButton" && matches(r,/^(主聊天(?: 未读更新)?|Main chat)$/i));
  const main=buttons[0];
  if(buttons.length!==1 || !main)return;
  if(main.label==="主聊天 未读更新"){
    const area=main.parent_index,index=rows.indexOf(main),options=rows[index-1];
    if(area===undefined || rows.filter(r=>r.role==="AXWebArea" && r.element_index===area).length!==1 ||
       options?.role!=="AXPopUpButton" || options.parent_index!==area || options.label!=="旁聊选项")return;
  }
  return main;
}

function checkWindow(snapshot:Snapshot,target:Target){
  const rows=snapshot?.elements;
  if(!snapshot || snapshot.app_name!=="Muse" || snapshot.window_title!=="Muse" ||
     snapshot.pid!==target.pid || snapshot.window_id!==target.window_id || snapshot.truncated!==false ||
     !Array.isArray(rows) || rows.length!==snapshot.total_element_count || rows.length!==snapshot.returned_element_count ||
     !mainButton(rows) ||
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

// Never count assistant quotes, substrings, descendants of the composer,
// repeated copies, or two fragments of the same message as identity.
function pinnedNotices(rows:AX[],input:AX,pair:NoticePair){
  const [first,second]=pair.events;
  const composer=input.element_index;
  if(first===second || composer===undefined || input.parent_index===undefined ||
    rows.filter(r=>r.role==="AXWebArea" && r.element_index===input.parent_index).length!==1 ||
    !mainButton(rows))return false;
  const indexes=pair.events.map(id=>{
    const matches=rows.filter(r=>r.role==="AXStaticText" && r.value==="用户消息："+notice(id));
    if(matches.length!==1)return;
    const entry=matches[0]!;
    if(entry.parent_index!==input.parent_index ||
       entry.element_index===undefined || entry.element_index>=composer)return;
    return entry.element_index;
  });
  return indexes[0]!==undefined && indexes[1]!==undefined && indexes[0]<indexes[1];
}

export function checkComposer(snapshot:Snapshot,target:Target,binding:MuseBinding,expected?:string,pair?:NoticePair){
  const rows=checkWindow(snapshot,target);
  const anchors=anchorRows(rows,binding.sender,binding.recipient);
  if(!pair && new Set(binding.anchors.filter(x=>anchors.includes(x))).size<2)throw Error("host_conversation_changed");
  const input=singleComposer(rows);
  if(!matches(input,/^(消息|Message|Message Muse)$/i)) throw Error("host_composer_unavailable");
  if(pair && !pinnedNotices(rows,input,pair))throw Error("host_conversation_changed");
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
  const main=mainButton(rows);
  if(!main?.enabled || main.selected || !main.element_token)
    throw Error("host_main_chat_unavailable");
  return main.element_token;
}

export class MuseHost extends MacWindow{
  constructor(){super("com.meta.endo","Muse",binary);}
  async verify(){await verifyInstalled([...protection]);}
  async presence(names:string[]){
    return probeNodes(await meshStatus(),names);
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

export async function probeMuse(binding:MuseBinding,host:Host=new MuseHost(),locateMain=false,pair?:NoticePair){
  await host.verify();
  const presence=await pinnedPresence(binding,host);
  const target=await host.window();
  const snapshot=await host.read(target);
  if(locateMain && mainControl(snapshot,target))return {presence,target,needsMain:true};
  const token=checkComposer(snapshot,target,binding,undefined,pair);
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
async function selectMain(host:Host,target:Target,binding:MuseBinding,control:string,valid:()=>boolean,
    proof?:()=>NoticePair){
  let snapshot=await host.steps(target,[{click:{element_token:control}}]);
  for(let attempt=0; ; attempt++){
    if(!valid())throw Error("host_state_changed");
    try{return checkComposer(snapshot,target,binding,undefined,proof?.());}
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
  live?:AbortSignal,locateMain=false,proof?:()=>NoticePair){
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
    // Re-read the approved lease and both local records before touching
    // the topic. Never fall back to the original anchors in pinned mode.
    proof?.();
    if(!valid())throw Error("host_state_changed");
    log("locating_main");
    await selectMain(host,target,binding,main,valid,proof);
    await confirmOffline();
    token=checkComposer(await host.read(target),target,binding,undefined,proof?.());
    log("main_verified");
  }else token=checkComposer(snapshot,target,binding,undefined,proof?.());
  if(!valid())throw Error("host_state_changed");
  const typed=await host.steps(target,[{click:{element_token:token}},{type_text:{element_token:token,text:body}}]);
  // Web composers can commit their AX value one render after insertion.
  // Recheck without typing or submitting again.
  try { checkComposer(typed,target,binding,body,proof?.()); }
  catch(err){
    if(!(err instanceof Error && err.message==="host_text_unconfirmed"))throw err;
    await delay(350);
  }
  await confirmOffline();
  // Checking both nodes can take time. Never submit a stale draft or a
  // send control captured before the last window / presence check.
  const currentView=await host.read(target);
  const composer=checkComposer(currentView,target,binding,body,proof?.());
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
