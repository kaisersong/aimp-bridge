import { MacWindow, meshStatus, verifyInstalled, type Target, type Snapshot, type AX } from "./mac-window.ts";
import {setTimeout as delay} from "node:timers/promises";
import {bloodNumber,bloodText,bloodReal,bloodPresence,validHostEvent,hostSchedule} from "@aimp-relay/protocol";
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
type Log=(state:string,meta?:Record<string,string|number|boolean>)=>void;
const matches=(row:AX,r:RegExp)=>r.test(row.label??"");
const text=(row:AX)=>typeof row.value==="string"?row.value:row.label??"";
export const notice=(event:string)=>{
  const text=bloodText("muse_notice",384,typeof event==="string"?event.slice(0,38):"");
  if(text==="!")throw Error("invalid_host_event");
  return text;
};

type Peer={HostName?:string;DNSName?:string;ID?:string;UserID?:number;Online?:boolean;Active?:boolean;LastSeen?:string};
type Mesh={BackendState?:string;Self?:Peer;Peer?:Record<string,Peer>};
export function probeNodes(info:Mesh,names:string[]):Probe{
  const self=info.Self;
  const present=(id:unknown)=>Number(typeof id==="string" && !!id.trim());
  if(!self || !bloodNumber("host_mesh",Number(info.BackendState==="Running"),Number(self.Online===true),
      present(self.ID),bloodReal(typeof self.UserID==="number"?self.UserID:NaN),names.length,Number(names[0]!==names[1])))
    throw Error("host_presence_unavailable");
  const seen:number[]=[];
  const facts:number[]=[];
  const now=Date.now();
  const nodes=names.map(name=>{
    const all=Object.values(info.Peer??{}).filter(p=>p?.HostName===name &&
      typeof p?.DNSName==="string" && p.DNSName.split(".")[0]===name);
    const p=all[0];
    const valid=bloodNumber("host_node",typeof name==="string"?name.slice(0,64):"",all.length,present(p?.ID),
      Number(p?.ID!==self.ID),Number(p?.UserID===self.UserID),Number(typeof p?.Online==="boolean" &&
        typeof p.Active==="boolean" && (p.LastSeen==null || typeof p.LastSeen==="string")));
    if(valid===2)throw Error("invalid_node_name");
    if(valid!==1 || !p)throw Error("host_presence_unavailable");
    const last=Date.parse(p.LastSeen??"");
    facts.push(bloodNumber("host_peer",Number(p.Online),Number(p.Active),bloodReal(last),bloodReal(now)));
    seen.push(last);
    return {name,identity:digest([self.ID,self.UserID,p.ID])};
  });
  if(nodes[0]!.identity===nodes[1]!.identity)throw Error("invalid_node_pair");
  const state=bloodPresence(facts[0]!,facts[1]!);
  // A recent or forward-dated LastSeen is not evidence of 30 seconds
  // offline. The listener can establish that interval locally instead.
  return {offline:state===2,observe:state===1,seen,nodes};
}

function anchorRows(rows:AX[],sender:string,recipient:string){
  return [...new Set(rows.filter(r=>r.role==="AXStaticText" && text(r).includes(recipient) &&
    text(r).includes(sender)).map(r=>digest(text(r))))];
}

// Only AX role/label recognition and opaque references remain on the Mac.
// Main chat, editor and send-control selection belong to the Blood guest.
function axCategory(row:AX):number{
  switch(row.role){
    case "AXButton":
      if(row.label==="主聊天 未读更新")return 2;
      if(matches(row,/^(主聊天|Main chat)$/i))return 1;
      if(matches(row,/^(移除附件|删除附件|移除文件|删除文件|移除图片|取消上传|取消编辑|取消回复|停止生成|Remove (?:attachment|file|image|photo)|Cancel (?:upload|edit|reply)|Stop generating)/i))return 5;
      if(row.enabled&&matches(row,/^(?:停止|Stop)$/i))return 6;
      if(matches(row,/^(?:重试|重新发送|Retry|Resend)$/i))return 15;
      if(matches(row,/^(发送|发送消息|Send|Send message)$/i))return row.enabled&&row.element_token?12:13;
      return 0;
    case "AXSheet":case "AXDialog":case "AXAlert":return 5;
    case "AXPopUpButton":return row.label==="旁聊选项"?3:0;
    case "AXWebArea":return 4;
    case "AXTextArea":return 11;
    case "AXMenu":case "AXProgressIndicator":return 14;
    case "AXStaticText":{
      const value=text(row);
      if(/^(?:仍在发送中|发送中[.…。]*|Still sending|Sending[.…。]*)$/i.test(value))return 7;
      if(/^(?:未确认送达|发送失败|未发送|Delivery unconfirmed|Delivery not confirmed|Send failed|Not sent)$/i.test(value))return 8;
      if(/^(?:用户消息：)?AIMP 唤醒通知 wake_[0-9a-f]{32}。/.test(value))return 9;
      if(value.startsWith("用户消息："))return 10;
      return 0;
    }
    default:return 0;
  }
}

function checkWindow(snapshot:Snapshot,target:Target,readOnly=false){
  const rows=snapshot?.elements;
  if(!Array.isArray(rows)||rows.length>6000)throw Error("host_window_changed");
  const encoded=new Uint8Array(3*rows.length);
  for(const [i,row] of rows.entries()){
    const kind=axCategory(row);
    const reference=kind===4?row.element_index:row.parent_index;
    if(reference!==undefined&&(!Number.isSafeInteger(reference)||reference<0||reference>=65535))throw Error("host_window_changed");
    const ref=reference===undefined?0:reference+1;
    encoded[i*3]=kind;
    encoded[i*3+1]=ref>>>8;
    encoded[i*3+2]=ref&255;
  }
  const pane=JSON.parse(bloodText("muse_pane",160,encoded,Number(snapshot.app_name==="Muse"),
    Number(snapshot.window_title==="Muse"),Number(snapshot.pid===target.pid),Number(snapshot.window_id===target.window_id),
    Number(snapshot.truncated===false),Number(snapshot.total_element_count===rows.length),
    Number(snapshot.returned_element_count===rows.length))) as {
      main:number;input:number;inputs:number;send:number;modal:number;block:number;pending:number};
  const main=rows[pane.main-1];
  if(!main)throw Error("host_window_changed");
  if(!readOnly&&pane.block===3)throw Error("host_history_unavailable");
  if(!readOnly&&pane.block)throw Error(pane.block===2?"host_submission_unconfirmed":"host_submission_pending");
  return {...pane,rows,main,area:rows[pane.input-1]};
}

type WindowView=ReturnType<typeof checkWindow>;
function singleComposer(view:WindowView){
  const input=view.area;
  if(!input?.enabled || !input.element_token)throw Error("host_composer_unavailable");
  return input;
}

function requireIdle(rows:AX[],input:AX){
  // Never infer an empty field from its label alone. A web placeholder
  // echoed as the value must also be an actual child of this composer.
  const placeholder=input.value===input.placeholder && input.element_index!==undefined;
  const child=placeholder && rows.some(r=>r.parent_index===input.element_index && r.role==="AXStaticText" && text(r)===input.placeholder);
  const enabled=rows.some(r=>r.role==="AXButton" && r.enabled && matches(r,/^(发送|发送消息|Send|Send message)$/i));
  if(!bloodNumber("host_idle",Number(!input.value),Number(placeholder),Number(child),Number(enabled)))
    throw Error("host_draft_present");
}

// Never count assistant quotes, substrings, descendants of the composer,
// repeated copies, or two fragments of the same message as identity.
function pinnedNotices(rows:AX[],input:AX,pair:NoticePair):"verified"|"missing"|"invalid"{
  const [first,second]=pair.events;
  const composer=input.element_index;
  const areas=input.parent_index===undefined?0:rows.filter(r=>r.role==="AXWebArea"&&r.element_index===input.parent_index).length;
  const locate=(id:string)=>{
    const userRow="用户消息："+notice(id);
    const matches=rows.filter(r=>r.role==="AXStaticText" && r.value===userRow);
    if(!matches.length)return {fact:0,at:-1};
    const entry=matches[0]!;
    const i=entry.element_index;
    const fact=bloodNumber("host_row",matches.length,Number(entry.parent_index===input.parent_index),
      Number(Number.isSafeInteger(i)),bloodReal(i ?? NaN),bloodReal(composer??NaN));
    return {fact,at:fact===1?i!:-1};
  };
  const a=locate(first),b=locate(second);
  const decision=bloodNumber("muse_scope",Number(first!==second),Number(Number.isSafeInteger(composer)),
    areas,a.fact,b.fact,Number(a.at<b.at));
  return decision===2?"verified":decision===1?"missing":"invalid";
}

function noticeRows(rows:AX[],body:string){
  return rows.filter(r=>r.role==="AXStaticText" && (r.value===body || r.value==="用户消息："+body));
}
export function checkComposer(snapshot:Snapshot,target:Target,binding:MuseBinding,expected?:string,pair?:NoticePair,
  submission?:string){
  const view=checkWindow(snapshot,target),{rows}=view,input=view.area;
  const anchors=pair?[]:anchorRows(rows,binding.sender,binding.recipient);
  // An accessibility child can echo the draft. It is never a user row.
  const copies=submission===undefined?0:noticeRows(rows,submission).filter(row=>
    input?.element_index===undefined || row.parent_index!==input.element_index).length;
  const gate=bloodNumber("muse_gate",Number(!!pair),new Set(binding.anchors.filter(x=>anchors.includes(x))).size,
    Number(!!pair && !!input && pinnedNotices(rows,input,pair)==="verified"),
    Number(!!input?.enabled && !!input.element_token),Number(!!input && matches(input,/^(消息|Message|Message Muse)$/i)),
    Number(expected!==undefined),Number(input?.value===expected),copies);
  if(gate===3)throw Error("host_conversation_changed");
  if(gate===5)throw Error("host_text_unconfirmed");
  if(gate===6)throw Error("host_submission_unconfirmed");
  if(!input || (gate!==1 && gate!==2))throw Error("host_composer_unavailable");
  if(gate===1)requireIdle(rows,input);
  return input.element_token!;
}

// The optional navigation step is limited to an empty topic composer.
// A main composer without its pinned anchors must still fail closed.
function mainControl(snapshot:Snapshot,target:Target){
  const view=checkWindow(snapshot,target),{rows}=view;
  const input=singleComposer(view);
  if(!matches(input,/^(?:Message in .+|在.+中发送消息|发消息到.+)$/i))return;
  requireIdle(rows,input);
  const main=view.main;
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
  const {rows}=checkWindow(view,target);
  const anchors=anchorRows(rows,sender,recipient).slice(-hostSchedule.anchors);
  const binding={sender,recipient,nodes,anchors};
  checkComposer(view,target,binding);
  return binding;
}

type Host=Pick<MuseHost,"verify"|"presence"|"window"|"read"|"steps">&
  Partial<Pick<MuseHost,"idle"|"undisturbed"|"inBackground">>;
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

// One read-only snapshot. Never return a token or chat content. An unresolved
// outbox entry can coexist with a verified conversation. This report never
// supplies submission authority, even when both original pins match.
export async function diagnoseMuse(binding:MuseBinding,pair:NoticePair,host:Host=new MuseHost()){
  await host.verify();
  const presence=await pinnedPresence(binding,host);
  const target=await host.window();
  let snapshot:Snapshot;
  try{snapshot=await host.read(target);}
  catch(err){
    if(err instanceof Error && err.message==="host_screen_locked"){
      return {state:"blocked",reason:err.message,offline:presence.offline,conversation:"unobserved"};
    }
    throw err;
  }
  const view=checkWindow(snapshot,target,true),{rows}=view,input=singleComposer(view);
  const atMain=matches(input,/^(消息|Message|Message Muse)$/i);
  const conversation=atMain?pinnedNotices(rows,input,pair):"unknown";
  const facts={conversation,offline:presence.offline};
  try{
    if(mainControl(snapshot,target))return {state:"needs_main",...facts};
    checkComposer(snapshot,target,binding,undefined,pair);
    return {state:"ready",...facts};
  }catch(err){
    const reason=err instanceof Error?err.message:"";
    if(!/^host_[a-z_]+$/.test(reason))throw err;
    if(bloodNumber("muse_diagnostic",Number(atMain),Number(conversation==="missing"),
      Number(reason==="host_conversation_changed")))return {state:"blocked",reason:"host_history_required",...facts};
    return {state:"blocked",reason,...facts};
  }
}

// Use monotonic time only while both node pins, inactivity flags and
// timestamps remain unchanged. Missing / implausible data never qualifies.
async function confirmedPresence(binding:MuseBinding,host:Host,event:HostNotification,valid:()=>boolean){
  const initial=await pinnedPresence(binding,host);
  const stamp=digest(initial.seen);
  const start=performance.now(),wall=Date.now();
  const stable=(p:Probe)=>Boolean((p.offline||p.observe) && digest(p.seen)===stamp);
  let previous=start,previousWall=wall,sample=initial,first=true;
  for(;;){
    if(!valid())throw Error("host_state_changed");
    const now=performance.now(),clock=Date.now();
    const action=bloodNumber("host_observation",Number(first),Number(sample.offline),
      Number(!!sample.observe),Number(digest(sample.seen)===stamp),
      bloodReal(now-start),bloodReal(now-previous),bloodReal(clock-wall),
      bloodReal(clock-previousWall),bloodReal(event.expires-clock));
    if(!action)return;
    if(action===1)return first?(p:Probe)=>p.offline:stable;
    first=false;
    previous=now;previousWall=clock;
    await new Promise<void>(resolve=>setTimeout(resolve,action));
    if(!valid())throw Error("host_state_changed");
    sample=await pinnedPresence(binding,host);
  }
}

function historyView(snapshot:Snapshot,target:Target,pair:NoticePair){
  const view=checkWindow(snapshot,target),{rows,main}=view,input=singleComposer(view);
  requireIdle(rows,input);
  if(!matches(input,/^(消息|Message|Message Muse)$/i) ||
     view.modal)
    throw Error("host_history_unavailable");
  const state=pinnedNotices(rows,input,pair);
  if(state==="invalid")throw Error("host_conversation_changed");
  return {rows,input,main,state};
}

// A missing row permits looking further up in an idle main chat. It never
// proves the destination. Both complete originals must coexist in one frame.
function historyTarget(snapshot:Snapshot,target:Target,pair:NoticePair){
  const {rows,input,main,state}=historyView(snapshot,target,pair);
  if(state==="verified")return;
  const root=rows[0],w=root?.frame,top=main.element_index,bottom=input.element_index;
  if(root?.role!=="AXWindow" || !w || !main.enabled || main.parent_index!==input.parent_index ||
     top===undefined || bottom===undefined || top>=bottom)throw Error("host_history_unavailable");
  // Use only visible text in this web area's message column. Never scroll
  // coordinates, buttons, the sidebar, a nested quote or the editor.
  const column=rows.filter(r=>{
    const f=r.frame;
    return r.role==="AXStaticText" && r.parent_index===input.parent_index && r.element_token &&
      r.element_index!==undefined && top<r.element_index && r.element_index<bottom &&
      f && bloodNumber("host_column",bloodReal(f.x),bloodReal(f.y),bloodReal(f.w),bloodReal(f.h),
        bloodReal(w.x),bloodReal(w.y),bloodReal(w.x+w.w),bloodReal(input.frame?.y??w.y+w.h-90),
        Number(!!input.frame),bloodReal(input.frame?.x??0),bloodReal(input.frame?input.frame.x+input.frame.w:0))===1;
  });
  const distance=(r:AX)=>Math.abs(r.frame!.y-(w.y+w.h*.43));
  const token=column.sort((a,b)=>distance(a)-distance(b))[0]?.element_token;
  if(!token)throw Error("host_history_unavailable");
  return {token,position:digest(column.map(r=>[r.frame,text(r)]))};
}

async function requireQuietBackground(host:Host,target:Target,finished:bigint){
  if(!await host.inBackground?.(target) || !await host.undisturbed?.(finished))
    throw Error("host_console_busy");
}

// A sender on this Mac can reset the idle timer. Wait on the *original*
// screen before any navigation, never on a newly opening conversation.
function startingView(view:Snapshot,target:Target,pair:NoticePair){
  if(!mainControl(view,target)){
    const row=historyTarget(view,target,pair);
    return row && digest(["main",row.position]);
  }
  const pane=checkWindow(view,target),{rows,main}=pane,input=singleComposer(pane);
  if(pane.modal)
    throw Error("host_history_unavailable");
  return digest(["topic",rows[0]?.frame,input.label,input.parent_index,main.label,main.parent_index]);
}

async function waitBeforeLookup(host:Host,target:Target,view:Snapshot,proof:()=>NoticePair,
    valid:()=>boolean,confirmOffline:()=>Promise<Probe>,expires:number){
  const origin=startingView(view,target,proof());
  if(!origin){
    // No lookup needed. Keep the pinned listener in the background.
    if(!await host.inBackground?.(target))throw Error("host_console_busy");
    await confirmOffline();
    const current=await host.read(target);
    if(historyView(current,target,proof()).state!=="verified")throw Error("host_conversation_changed");
    return current;
  }
  for(let waits=0; ;waits++){
    if(!valid())throw Error("host_state_changed");
    if(!host.idle || !await host.inBackground?.(target))throw Error("host_console_busy");
    const idle=await host.idle();
    if(!valid())throw Error("host_state_changed");
    const action=bloodNumber("muse_rest",waits,bloodReal(expires-Date.now()),Number(valid()),Number(idle));
    if(action===1){
      if(!valid())throw Error("host_state_changed");
      proof();
      return view;
    }
    if(!action)throw Error("host_console_busy");
    await delay(action);
    await confirmOffline();
    view=await host.read(target);
    if(startingView(view,target,proof())!==origin)throw Error("host_history_changed");
  }
}

// No titles or chat text are kept. Do not combine matches from different
// pages. Each scroll uses the latest snapshot token and the original lease.
async function findHistory(host:Host,target:Target,proof:()=>NoticePair,valid:()=>boolean,
    recheck:()=>Promise<Probe>,view:Snapshot,finished?:bigint){
  const positions=new Set<string>();
  for(;;){
    if(finished!==undefined){
      await recheck();
      view=await host.read(target);
      await requireQuietBackground(host,target,finished);
    }
    const row=historyTarget(view,target,proof());
    const action=bloodNumber("host_history",Number(valid()),Number(!row),Number(!!row && positions.has(row.position)),positions.size);
    if(action===1)return {view,finished,scrolls:positions.size};
    if(action===2)throw Error("host_history_stalled");
    if(action===3)throw Error("host_history_exhausted");
    if(action!==4 || !row)throw Error("host_state_changed");
    positions.add(row.position);
    proof();
    if(!valid())throw Error("host_state_changed");
    const after=await host.steps(target,[{scroll:{element_token:row.token,direction:"up",amount:hostSchedule.lines}}]);
    finished=process.hrtime.bigint();
    if(!valid())throw Error("host_state_changed");
    historyView(after,target,proof());
    await delay(hostSchedule.scroll);
  }
}

// Local, explicit recovery. No main-chat navigation, text entry or send
// operation is reachable here. The ordinary check never moves the viewport.
export async function locateMuseHistory(binding:MuseBinding,verify:()=>NoticePair,host:Host=new MuseHost()){
  const pin=digest(verify()),started=performance.now();
  const proof=()=>{
    const current=verify();
    if(digest(current)!==pin)throw Error("host_notice_proof_unavailable");
    return current;
  };
  const valid=()=>performance.now()-started<hostSchedule.manual;
  await host.verify();
  const target=await host.window();
  const confirm=async()=>{
    const presence=await pinnedPresence(binding,host);
    if(!valid() || digest(await host.window())!==digest(target))throw Error("host_state_changed");
    proof();
    return presence;
  };
  await confirm();
  const before=await host.read(target);
  const first=historyTarget(before,target,proof());
  await confirm();
  const view=await host.read(target);
  const row=historyTarget(view,target,proof());
  const decision=bloodNumber("muse_lookup",1,Number(!row),Number(first?.position===row?.position),
    Number(!!await host.idle?.()),Number(!!await host.inBackground?.(target)));
  if(decision===4)throw Error("host_console_busy");
  if(decision!==1 && decision!==2)throw Error("host_history_changed");
  const result=await findHistory(host,target,proof,valid,confirm,view);
  const presence=await confirm();
  const checked=await host.read(target);
  if(result.finished!==undefined)await requireQuietBackground(host,target,result.finished);
  checkComposer(checked,target,binding,undefined,proof());
  return {state:"ready",conversation:"verified",offline:presence.offline,history_scrolls:result.scrolls};
}

// Only one click on the unique main-chat control. Re-read during rendering
// without clicking again. No text until the pinned conversation is verified.
async function selectMain(host:Host,target:Target,binding:MuseBinding,control:string,valid:()=>boolean,
    proof?:()=>NoticePair,findPinnedHistory=false){
  let snapshot=await host.steps(target,[{click:{element_token:control}}]);
  const selectedAt=process.hrtime.bigint();
  let previous:string|undefined;
  for(let attempt=0; ; attempt++){
    if(!valid())throw Error("host_state_changed");
    if(findPinnedHistory){
      const view=checkWindow(snapshot,target),{rows}=view;
      if(view.inputs)requireIdle(rows,singleComposer(view));
    }
    try{
      checkComposer(snapshot,target,binding,undefined,proof?.());
      if(findPinnedHistory && !attempt)await delay(hostSchedule.render);
      return selectedAt;
    }
    catch(error){
      const reason=error instanceof Error?error.message.slice(0,64):"";
      const step=(compared=false,same=false)=>bloodNumber("muse_mount",reason,
        Number(findPinnedHistory && !!proof),attempt,Number(compared),Number(same));
      let action=step();
      if(findPinnedHistory && proof && reason==="host_conversation_changed"){
        historyView(snapshot,target,proof());
        if(action===2){
          const row=historyTarget(snapshot,target,proof());
          action=step(true,!!row && row.position===previous);
          previous=row?.position;
        }
      }else{
        previous=undefined;
      }
      if(action===1)return selectedAt;
      if(action<=2)throw error;
      await delay(action);
      if(findPinnedHistory)await requireQuietBackground(host,target,selectedAt);
      snapshot=await host.read(target);
    }
  }
}

// No general send-text operation. Only an issued host event can reach this
// provider. The delivery button is used once, without foreground fallback.
export async function notifyMuse(binding:MuseBinding,event:HostNotification,log:Log,host:Host=new MuseHost(),
  live?:AbortSignal,locateMain=false,verifyPair?:()=>NoticePair,options:{findPinnedHistory?:boolean}={}){
  const issued=digest([event,binding]);
  const valid=()=>!live?.aborted && digest([event,binding])===issued && validHostEvent(event,binding.recipient,binding.sender);
  if(!valid())throw Error("invalid_host_event");
  const search=options.findPinnedHistory===true;
  if(search && (!locateMain || !verifyPair))throw Error("host_history_requires_pinned_navigation");
  let expectedPin:string|undefined;
  const proof=verifyPair && (()=>{
    const pair=verifyPair();
    expectedPin??=digest(pair);
    if(digest(pair)!==expectedPin)throw Error("host_notice_proof_unavailable");
    return pair;
  });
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
  let snapshot=await host.read(target);
  if(search && proof)
    snapshot=await waitBeforeLookup(host,target,snapshot,proof,valid,confirmOffline,event.expires);
  const main=locateMain?mainControl(snapshot,target):undefined;
  if(!valid())throw Error("host_state_changed");
  const body=notice(event.event);
  let scrolls=0,finished:bigint|undefined;
  if(main){
    // Re-read the approved lease and both local records before touching
    // the topic. Never fall back to the original anchors in pinned mode.
    proof?.();
    if(!valid())throw Error("host_state_changed");
    log("locating_main");
    const clicked=await selectMain(host,target,binding,main,valid,proof,search);
    if(search)finished=clicked;
  }
  let view=snapshot;
  if(search && proof){
    ({view,finished,scrolls}=await findHistory(host,target,proof,valid,confirmOffline,snapshot,finished));
    if(finished!==undefined)await requireQuietBackground(host,target,finished);
  }else if(main){
    await confirmOffline();
    view=await host.read(target);
  }
  const token=checkComposer(view,target,binding,undefined,proof?.(),body);
  const history=scrolls?{history_scrolls:scrolls}:undefined;
  if(main)log("main_verified",history);
  if(search && !await host.inBackground?.(target))throw Error("host_console_busy");
  if(!valid())throw Error("host_state_changed");
  const typed=await host.steps(target,[{click:{element_token:token}},{type_text:{element_token:token,text:body}}]);
  const typedAt=process.hrtime.bigint();
  // Web composers can commit their AX value one render after insertion.
  // Recheck without typing or submitting again.
  try { checkComposer(typed,target,binding,body,proof?.(),body); }
  catch(err){
    if(!(err instanceof Error && err.message==="host_text_unconfirmed"))throw err;
    await delay(hostSchedule.render);
  }
  await confirmOffline();
  // Even when both originals were already mounted and no scroll ran, a
  // user can resume work after text insertion. Sample after the final AX
  // read and never replay a keystroke or click upon an uncertain result.
  if(search)await delay(hostSchedule.render);
  // Checking both nodes can take time. Never submit a stale draft or a
  // send control captured before the last window / presence check.
  const currentView=await host.read(target);
  if(search)await requireQuietBackground(host,target,typedAt);
  const composer=checkComposer(currentView,target,binding,body,proof?.(),body);
  const send=checkWindow(currentView,target).send;
  if(send===65535)throw Error("host_ambiguous_send");
  // No retry, including a timeout after this snapshot-bound gesture.
  const button=currentView.elements[send-1]?.element_token;
  if(!valid())throw Error("host_state_changed");
  log("committing",history);
  const sent=await host.steps(target,[button?{click:{element_token:button}}:
    {press_key:{element_token:composer,key:"return"}}]);
  // Muse can render a bare local echo with “仍在发送中” for minutes.
  // It is never an approved notice. Observe the same attempt in place.
  let observed=sent,candidate=false;
  for(let attempt=0;;attempt++){
    if(!valid())throw Error("host_submission_unconfirmed");
    const pane=checkWindow(observed,target,true),{rows,area:input}=pane;
    if(!input)throw Error("host_submission_unconfirmed");
    const hits=noticeRows(rows,body);
    const row=hits[0];
    const areas=input.parent_index===undefined?0:rows.filter(r=>r.role==="AXWebArea"&&r.element_index===input.parent_index).length;
    const status:number=bloodNumber("muse_observe",Number(matches(input,/^(消息|Message|Message Muse)$/i)),pane.block,hits.length,
      Number(row?.value===body),Number(row?.parent_index===input.parent_index),
      Number(row?.element_index!==undefined && input.element_index!==undefined && row.element_index<input.element_index),
      Number(!!proof),areas,pane.pending,Number(!!input.value&&input.value!==input.placeholder),
      attempt,Number(candidate),bloodReal(event.expires-Date.now()));
    if(status===2){
      // Keep this observation distinct from a VM boot, signed delivery or reply.
      proof?.();
      if(!valid())throw Error("host_submission_unconfirmed");
      log("visible",{evidence:"window_only",samples:2});
      return;
    }
    candidate=status===4;
    if(!candidate && status!==1)throw Error(status===3?"host_submission_pending":"host_submission_unconfirmed");
    // Do not repeat the gesture or click a retry button.
    await delay(attempt<hostSchedule.rapid?hostSchedule.quick:hostSchedule.normal);
    if(!valid())throw Error("host_submission_unconfirmed");
    observed=await host.read(target);
  }
}
