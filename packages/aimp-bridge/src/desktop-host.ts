import {bloodNumber,bloodReal,documentSnapshot,desktopProfile as profile} from "@aimp-relay/protocol";
import {homedir} from "node:os";
import {join} from "node:path";
import {setTimeout as delay} from "node:timers/promises";
import {MacWindow,verifyInstalled,type Snapshot,type Target,type AX} from "./mac-window.ts";
import {digest} from "./reply-store.ts";

const apps={
  workbuddy:{name:"WorkBuddy",id:"com.tencent.workbuddy.mac",team:"FN2V63AD2J",exe:"Electron"},
  grokbot:{name:"Grok Bot",id:"com.anysphere.sand",team:"DCNK4UB866",exe:"Grok Bot"},
  lingeebuild:{name:"金蝶灵基",id:"com.Kingdee.lingee",team:"8M8Y7973D3",exe:"金蝶灵基"},
} as const;
export type DesktopApp=keyof typeof apps;
export type DesktopBinding={app:DesktopApp;anchors:string[];foreground?:true};
export const isDesktopApp=(v:unknown):v is DesktopApp=>typeof v==="string" && Object.hasOwn(apps,v);
export function validDesktop(v:DesktopBinding){
  return !!v && isDesktopApp(v.app) && bloodNumber("service_desktop",JSON.stringify(v))===1;
}

export const ticketPattern=profile.ticket;
export const validTicket=(v:unknown):v is string=>typeof v==="string" && v.length===26 && bloodNumber("hook_ticket",v)===1;
export function desktopNotice(ticket:string) {
  if(!validTicket(ticket))throw Error("desktop_invalid_ticket");
  // Only the random ticket is interpolated. No sender text, address, titles or links.
  return profile.notice[0]+ticket+profile.notice[1];
}

function hostFor(key:DesktopApp){
  if(!isDesktopApp(key))throw Error("desktop_unknown_app");
  const app=apps[key];
  const paths=key==="workbuddy"?[join(homedir(),"Applications"),"/Applications"]:["/Applications"];
  return paths.map(root=>{
    const bundle=join(root,app.name+".app");
    const host=new MacWindow(app.id,app.name,join(bundle,"Contents","MacOS",app.exe));
    return Object.assign(host,{verify:()=>verifyInstalled([[bundle,app.id,app.team],
      ["/Applications/CuaDriver.app","com.trycua.driver","YCK386LBJ7"]])});
  });
}

type Host=Pick<MacWindow,"read"|"steps"|"window">&Partial<Pick<MacWindow,"idle"|"undisturbed">>&{verify():Promise<void>};
async function pinnedWindow(key:DesktopApp,custom?:Host){
  for(const host of custom?[custom]:hostFor(key)){
    try {
      const target=await host.window();
      await host.verify();
      return {host,target};
    } catch { /* Only the exact running signed bundle is eligible. */ }
  }
  throw Error("desktop_window_unavailable");
}

const send=/^(发送|发送消息|Send|Send message)$/i;
const mainBot=/^Grok Bot, 主 Bot(?:, 未读动态)?$/;
const working=/^(?:(?:Grok Bot|WorkBuddy|灵基|Build) )?正在(?:工作|生成|思考|执行|回复|上传|处理)(?:…|\.{3})?$/;
// Some hosts render a pending approval or question inline. The editor can
// remain enabled even though it no longer starts a fresh turn.
const pendingControl=/^(?:允许一次|仅本次允许|仅允许一次|始终允许|批准|同意本次|信任并启用|确认执行|全部跳过|中断当前执行|结束当次回复|Allow (?:once|always)|Approve|Skip all|Interrupt)(?:$|[\s，,（(])/i;
const conflict=/^(?:移除(?:附件|图片|文件|上下文|引用)|删除(?:附件|图片|文件|引用)|取消(?:上传|编辑|回复|引用|生成)|停止(?:生成|响应|任务|运行|输出|回答)?|中止生成|正在生成|正在上传|移除$|Remove (?:attachment|file|context|image|photo)|Cancel (?:upload|edit|reply)|Stop(?: generating| response| task| running)?$)/i;
const clean=(v:unknown)=>typeof v==="string"?v.replace(/^[\uFEFF\u200B\n]+/,"").replaceAll("\u00a0"," "):"";
const label=(r:AX)=>r.label??"";
const publicReasons=new Set<string>(profile.errors);
// Do not expose exception strings, editor contents, or a task ticket in logs.
export function desktopReason(err:unknown){
  return err instanceof Error && publicReasons.has(err.message)?err.message:"desktop_unavailable";
}
const body=(r:AX)=>String(r.value??r.label??"");
const only=(rows:AX[],role:string,value:string)=>rows.filter(r=>r.role===role && label(r)===value).length===1;
const unresolved=/^(?:仍在发送中|发送中[.…。]*|Still sending|Sending[.…。]*|未确认送达|发送失败|未发送|Delivery unconfirmed|Delivery not confirmed|Send failed|Not sent)$/i;
const areas={grokbot:"Grok Bot",lingeebuild:"Lingee",workbuddy:"WorkBuddy"} as const;

function rowsFor(snapshot:Snapshot,target:Target,binding:DesktopBinding,posted=false){
  if(!validDesktop(binding))throw Error("desktop_binding_invalid");
  const rows=snapshot?.elements,name=apps[binding.app].name;
  if(!Array.isArray(rows) || rows.length>6000)throw Error("desktop_window_changed");
  const blocked=rows.some(r=>!r || ["AXSheet","AXDialog","AXAlert","AXMenu"].includes(r.role??"") ||
    (r.role==="AXStaticText" && (unresolved.test(body(r)) || (!posted && working.test(body(r))))) ||
    (!posted && (r.role==="AXProgressIndicator" ||
      (["AXButton","AXPopUpButton","AXLink"].includes(r.role??"") &&
        (conflict.test(label(r)) || pendingControl.test(label(r)))))));
  if(bloodNumber("desktop_frame",Number(snapshot.app_name===name),Number(snapshot.window_title===name),
    Number(snapshot.pid===target.pid),Number(snapshot.window_id===target.window_id),Number(snapshot.truncated===false),
    Number(rows.length===snapshot.total_element_count),Number(rows.length===snapshot.returned_element_count),
    rows.length,Number(blocked))!==1)throw Error("desktop_window_changed");
  return rows;
}

const unsafeParent=new Set(["AXButton","AXTextArea","AXTextField","AXComboBox","AXMenuItem","AXLink",
  "AXPopUpButton","AXCheckBox","AXWebArea"]);
// Strip all user data. The guest follows local parent slots to an exact
// web area, distinguishes missing from ambiguous history and requires
// one complete, non-quoted observation after submission.
function evidence(rows:AX[],binding:DesktopBinding,ticket?:string){
  const map=new Map<number,number>(),tokens=new Set<string>();
  for(const [i,row] of rows.entries()){
    const id=row.element_index;
    if(id!==undefined){
      if(!Number.isSafeInteger(id) || id<0 || id>=65535 || map.has(id))return 0;
      map.set(id,i+1);
    }
    if(row.element_token){
      if(tokens.has(row.element_token))return 0;
      tokens.add(row.element_token);
    }
  }
  const notice=ticket?desktopNotice(ticket):undefined;
  const data=new Uint8Array(rows.length*6),view=new DataView(data.buffer);
  for(const [i,row] of rows.entries()){
    const start=i*6,role=row.role??"";
    data[start]=role==="AXWebArea" && row.label===areas[binding.app]?1:
      unsafeParent.has(role)?2:role==="AXStaticText"?3:0;
    view.setUint16(start+1,row.parent_index===undefined?0:map.get(row.parent_index)??65535);
    view.setUint16(start+4,row.element_index===undefined?0:row.element_index+1);
    if(ticket){
      const value=body(row);
      if(value.includes(ticket))data[start+3]=value===notice?4:5;
    }else if(role==="AXStaticText"){
      for(const value of body(row).match(/\b(?:evt_r1_[a-f0-9]{32}|msg_[a-zA-Z0-9_-]{12,100})\b/g)??[]){
        const hit=binding.anchors.indexOf(digest(value));
        if(hit>=0)data[start+3]=data[start+3]?3:hit+1;
      }
    }
  }
  return bloodNumber("desktop_evidence",data,Number(ticket!==undefined));
}

export function checkDesktop(snapshot:Snapshot,target:Target,binding:DesktopBinding,expected?:string){
  const rows=rowsFor(snapshot,target,binding);
  if(evidence(rows,binding)!==2)throw Error("desktop_chat_changed");
  return checkEditor(rows,binding,expected);
}

const editorErrors=["desktop_composer_unavailable","desktop_main_chat_required","desktop_build_required",
  "desktop_task_required","desktop_missing_draft","desktop_unconfirmed_draft","desktop_composer_busy"];

function checkEditor(rows:AX[],binding:DesktopBinding,expected?:string){
  const inputs=rows.filter(r=>r.role==="AXTextArea"),input=inputs[0];
  const raw=input?.value,text=clean(raw);
  const {app}=binding,bot=app==="grokbot",build=app==="lingeebuild";
  const area=areas[app];
  const mode=bot?only(rows,"AXHeading","Grok Bot"):build?only(rows,"AXButton","开发"):only(rows,"AXPopUpButton","默认权限");
  const secondary=bot?rows.filter(r=>r.role==="AXButton" && mainBot.test(label(r))).length===1:only(rows,"AXPopUpButton","重命名会话");
  const identity=bot?input?.label==="提示词":only(rows,"AXPopUpButton","工作区内修改");
  const hint=bot?input?.placeholder==="给 Grok Bot 发消息"?1:input?.placeholder?2:0:
    Number(/^布置开发任务[，,]/.test(input?.label??""));
  const inside=rows.some(r=>r.role==="AXWebArea" && r.label===area &&
    r.element_index!==undefined && input?.parent_index===r.element_index);
  const empty=bot?"给 Grok Bot 发消息":app==="workbuddy"?"今天帮你做些什么？@ 添加上下文，/调用技能与指令":"";
  const buttons=rows.filter(r=>r.role==="AXButton" && send.test(label(r))),button=buttons[0];
  const action=bloodNumber("desktop_editor",app,inputs.length,
    Number(input?.enabled===true && !!input.element_token && (raw==null || typeof raw==="string")),
    Number(only(rows,"AXWebArea",area)),Number(mode),Number(secondary),Number(identity),hint,Number(inside),
    expected===undefined?0:expected?2:1,Number(text===expected),Number(!text),
    Number((!text || text===empty) && (!raw || !!text || /^[\uFEFF\u200B]+$/.test(raw))),
    Number(raw==="\uFEFF" || raw==="\uFEFF\n"+empty),buttons.length,Number(button?.enabled===true),Number(!!button?.element_token));
  if(action===1)return input!.element_token!;
  if(action===2)return button!.element_token!;
  throw Error(editorErrors[action-3]??"desktop_composer_unavailable");
}

const measure=(n:number)=>bloodReal(Number.isFinite(n)?n:NaN);
const box=(f:NonNullable<AX["frame"]>)=>[measure(f.x),measure(f.y),measure(f.w),measure(f.h)] as const;

function requireUnique(rows:AX[],ticket:string,draft=false){
  const hits=rows.filter(r=>body(r).includes(ticket));
  const inputs=hits.filter(r=>r.role==="AXTextArea");
  const id=inputs[0]?.element_index;
  const children=hits.filter(r=>id!==undefined && r.role==="AXStaticText" && r.parent_index===id &&
    body(r)===body(inputs[0]!));
  if(bloodNumber("desktop_copies",Number(draft),inputs.length,children.length,hits.length)!==1)
    throw Error("desktop_duplicate_notice");
}

// A task title is not a binding. It only identifies the history pane that
// belonged to a previously verified WorkBuddy editor. Never click a sidebar
// entry or use a title in place of the two signed references.
function workPane(rows:AX[]) {
  const [root]=rows, w=root?.frame;
  const areas=rows.filter(r=>r.role==="AXWebArea" && r.label==="WorkBuddy");
  const area=areas[0]?.element_index;
  if(root?.role!=="AXWindow" || !w || area===undefined)return;
  const dividers=rows.filter(r=>r.role==="AXSplitter" && r.parent_index===area);
  const divider=dividers[0]?.frame;
  if(!divider || !Number.isFinite(divider.x))return;
  const heads=rows.filter(r=>r.role==="AXStaticText" && r.parent_index===area && r.frame &&
    r.frame.x>divider.x && r.frame.h>=12 && r.frame.y>=w.y && r.frame.y+r.frame.h<=w.y+60 && body(r).trim());
  const title=heads[0] && body(heads[0]);
  if(!title)return;
  const items=rows.filter(r=>r.role==="AXButton" && r.parent_index===area && r.enabled && r.frame &&
    r.frame.x<divider.x && r.frame.x+r.frame.w<=divider.x && label(r).startsWith(title+" "));
  const item=items[0]?.element_index;
  if(item===undefined)return;
  const matches=rows.filter(r=>r.parent_index===item && r.role==="AXStaticText" && body(r)===title);
  const f=rows.find(r=>r.role==="AXTextArea")?.frame;
  if(!f || bloodNumber("desktop_pane",areas.length,dividers.length,heads.length,title.length,items.length,
    matches.length,bloodReal(divider.x),...box(f),...box(w))!==1)return;
  const pin=digest([title,w,divider.x,heads[0]!.frame,f.x,f.w]);
  return {pin,top:w.y+88,bottom:f.y-24,left:f.x,right:f.x+f.w};
}

function historyRow(rows:AX[],pane:NonNullable<ReturnType<typeof workPane>>){
  const middle=(pane.top+pane.bottom)/2;
  const lines=rows.filter(row=>{
    const f=row.frame;
    return row.role==="AXStaticText" && row.element_token && f && f.w>=32 && f.h>=10 &&
      f.x>=pane.left && f.x+f.w<=pane.right && f.y>pane.top && f.y+f.h<pane.bottom;
  });
  return lines.sort((a,b)=>Math.abs(a.frame!.y-middle)-Math.abs(b.frame!.y-middle))[0]?.element_token;
}

// A full, ordered pair of independently answered notifications from the
// same rule may authorize looking for history, never typing or sending.
function hasNotices(rows:AX[],tickets:string[],current:string){
  const area=rows.find(r=>r.role==="AXWebArea" && r.label===areas.workbuddy)?.element_index;
  const composer=rows.find(r=>r.role==="AXTextArea")?.element_index;
  const valid=tickets.length===2 && tickets.every(validTicket);
  if(!valid)return false;
  const facts=tickets.map(ticket=>{
    const notice=desktopNotice(ticket);
    const lines=rows.filter(r=>r.role==="AXStaticText" && body(r)===notice);
    const index=lines[0]?.element_index;
    const result=bloodNumber("host_row",lines.length,
      Number(area!==undefined && lines[0]?.parent_index===area),
      Number(Number.isSafeInteger(index) && Number.isSafeInteger(composer)),bloodReal(index??NaN),bloodReal(composer??NaN));
    return {index:index??NaN,result};
  });
  const [first,second]=facts;
  return bloodNumber("desktop_prior",tickets.length,new Set(tickets).size,Number(!tickets.includes(current)),
    Number(valid),first!.result,second!.result,Number(first!.index<second!.index))===1;
}

type Pane=NonNullable<ReturnType<typeof workPane>>;
type ReadFrame=(measure?:boolean)=>Promise<Snapshot>;

// WorkBuddy virtualizes earlier messages on input. Follow the same, validated
// pane for a bounded number of scrolls. No navigation, text or submission.
// Every gesture checks a fresh frame and activity since the previous one.
async function findPair(host:Host,target:Target,binding:DesktopBinding,pane:Pane,
    current:ReadFrame,frame:Snapshot,live:()=>boolean,expected?:string,finished?:bigint){
  for(let n=0;;n++){
    const rows=rowsFor(frame,target,binding);
    const view=workPane(rows);
    checkEditor(rows,binding,expected);
    const token=view && historyRow(rows,view);
    const action=bloodNumber("desktop_seek",Number(view?.pin===pane.pin),
      Number(!expected||rows.find(r=>r.role==="AXTextArea")?.value===expected),evidence(rows,binding),Number(!!token),n);
    if(action===4)throw Error("desktop_unconfirmed_draft");
    if(action===2)return {frame,finished};
    if(action!==3 || !token)throw Error("desktop_chat_changed");
    if(!(finished===undefined ? await host.idle?.() : await host.undisturbed?.(finished)))
      throw Error("desktop_console_busy");
    if(!live())throw Error("desktop_grant_changed");
    await host.steps(target,[{scroll:{element_token:token,direction:"up",amount:profile.scroll}}],true);
    finished=process.hrtime.bigint();
    await delay(profile.waitHistory);
    frame=await current(!expected);
  }
}

// Both references come from an authenticated, already-matched pair on this device.
// A window title or a display name alone never authorizes a send.
export async function bindDesktop(app:DesktopApp,request:string,reply:string,custom?:Host){
  if(!/^evt_r1_[a-f0-9]{32}$/.test(request)||!/^msg_[a-zA-Z0-9_-]{12,100}$/.test(reply))throw Error("desktop_reference_required");
  const binding={app,anchors:[digest(request),digest(reply)]};
  const {host,target}=await pinnedWindow(app,custom);
  checkDesktop(await host.read(target),target,binding);
  return binding;
}

// Electron content-editable controls can accept an AX value while leaving
// Send disabled. Only use a point inside the freshly verified composer.
// The window image stays in memory and is never sent to a model.
function typeInEditor(snapshot:Snapshot,token:string,message:string,binding:DesktopBinding){
  const root=snapshot.elements[0],field=snapshot.elements.find(r=>r.element_token===token);
  const w=root?.frame,f=field?.frame;
  const {ui_tree_revision,screenshot_width:width,screenshot_height:height}=snapshot;
  if(!w || !f || !width || !height || !ui_tree_revision ||
      ![width,height,ui_tree_revision].every(n=>Number.isSafeInteger(n) && n>0))
    throw Error("desktop_composer_frame");
  const x=Math.round((f.x+f.w*profile.focusX-w.x)*width/w.w);
  const y=Math.round((f.y+f.h*profile.focusY-w.y)*height/w.h);
  const px=x*w.w/width+w.x,py=y*w.h/height+w.y;
  const blocked=snapshot.elements.some(r=>{
    const rect=r.frame;
    return rect && ["AXButton","AXPopUpButton","AXLink","AXTextField","AXCheckBox"].includes(r.role??"") &&
      px>=rect.x && px<=rect.x+rect.w && py>=rect.y && py<=rect.y+rect.h;
  });
  const action=bloodNumber("desktop_bounds",Number(root?.role==="AXWindow" && field?.role==="AXTextArea" &&
    snapshot.screenshot_frame_valid===true),Number(!/[\n\r\t]/.test(message)),...box(f),...box(w),
    bloodReal(width),bloodReal(height),bloodReal(x),bloodReal(y),Number(blocked));
  if(action===2)throw Error("desktop_composer_obscured");
  if(action!==1)throw Error("desktop_composer_frame");
  // Focus WorkBuddy's verified editor before entering text. Target its AX
  // token explicitly so a failed keyboard focus check prevents typing.
  if(binding.app==="workbuddy" && binding.foreground){
    return [{click:{x,y,ui_tree_revision}},{type_text:{element_token:token,text:message,literal:true}}];
  }
  return [{type_text:{x,y,text:message,literal:true,ui_tree_revision,
    ...(binding.app==="workbuddy"?{delay_ms:profile.delay}:{})}}];
}

export async function notifyDesktop(binding:DesktopBinding,ticket:string,valid:()=>Promise<boolean>,
    commit:()=>boolean,custom?:Host,previous?:()=>string[]|undefined,live=()=>true){
  try{binding=documentSnapshot(binding);}catch{throw Error("desktop_binding_invalid");}
  if(!validDesktop(binding))throw Error("desktop_binding_invalid");
  const message=desktopNotice(ticket);
  const {host,target}=await pinnedWindow(binding.app,custom);
  const current=async(measure=false)=>{
    if(!await valid()) throw Error("desktop_grant_changed");
    const w=await host.window();
    if(w.pid!==target.pid || w.window_id!==target.window_id)throw Error("desktop_window_changed");
    return host.read(target,measure);
  };
  const direct=binding.app==="grokbot";
  let initial=await current(!direct);
  const rows=rowsFor(initial,target,binding);
  const pane=binding.app==="workbuddy" && binding.foreground ? workPane(rows) : undefined;
  let scrolled:bigint|undefined;
  const proof=evidence(rows,binding);
  if(!proof)throw Error("desktop_chat_changed");
  if(proof===1){
    const prior=pane && previous?.();
    if(!pane || !prior || !hasNotices(rows,prior,ticket))
      throw Error("desktop_chat_changed");
    requireUnique(rows,ticket);
    const found=await findPair(host,target,binding,pane,current,initial,live);
    scrolled=found.finished;
    initial=found.frame;
  }
  const token=checkDesktop(initial,target,binding);
  requireUnique(initial.elements,ticket);
  const edit=direct ? [{set_value:{element_token:token,value:message}}] : typeInEditor(initial,token,message,binding);
  if(binding.foreground && !(scrolled===undefined ? await host.idle?.() : await host.undisturbed?.(scrolled)))
    throw Error("desktop_console_busy");
  if(!live())throw Error("desktop_grant_changed");
  await host.steps(target,edit,!direct && binding.foreground===true);
  const finished=process.hrtime.bigint();
  await delay(profile.waitEdit);
  const frame=await current();
  const found=pane ? await findPair(host,target,binding,pane,current,frame,live,message,finished) : {frame,finished};
  const button=checkDesktop(found.frame,target,binding,message);
  requireUnique(found.frame.elements,ticket,true);
  if(found.finished!==finished && !await host.undisturbed?.(found.finished!))throw Error("desktop_console_busy");
  // Durable before the only click. An ambiguous result never causes another send.
  if(!live() || !commit())throw Error("desktop_grant_changed");
  await host.steps(target,[{click:{element_token:button}}]);
  await delay(profile.waitSubmit);
  try{
    const after=rowsFor(await host.read(target),target,binding,true);
    if(evidence(after,binding,ticket)===3)return;
  }catch{/* A click may have succeeded even if the host is no longer readable. */}
  throw Error("desktop_unconfirmed");
}
