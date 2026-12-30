import {it,expect,vi} from "vitest";
import {bindDesktop,checkDesktop,desktopNotice,desktopReason,notifyDesktop,type DesktopApp} from "../src/desktop-host.ts";
import {digest} from "../src/reply-store.ts";
import type {AX,Snapshot} from "../src/mac-window.ts";
import {quietConsole} from "../src/mac-window.ts";

const target={pid:500,window_id:600};
const request="evt_r1_"+"ab".repeat(16),reply="msg_0123456789012_abcdef123456";
const ticket="d_"+"3a".repeat(12);
const anchors=[digest(request),digest(reply)];
const clients={workbuddy:"WorkBuddy",grokbot:"Grok Bot",lingeebuild:"金蝶灵基"};
function view(app:DesktopApp,text="",extra:AX[]=[]):Snapshot{
  const name=clients[app],g=app==="grokbot",b=app==="lingeebuild";
  const placeholder=g?"给 Grok Bot 发消息":undefined;
  const elements:AX[]=[
    {role:"AXWindow",element_index:0,frame:{x:1400,y:30,w:1200,h:900}},
    {role:"AXWebArea",label:b?"Lingee":name,element_index:1},
    {role:"AXStaticText",value:request},
    {role:"AXStaticText",value:reply},
    ...(g?[{role:"AXHeading",label:"Grok Bot"},{role:"AXButton",label:"Grok Bot, 主 Bot"}]:
      b?[{role:"AXButton",label:"开发"},{role:"AXPopUpButton",label:"重命名会话"},{role:"AXPopUpButton",label:"工作区内修改"}]:
      [{role:"AXPopUpButton",label:"默认权限"}]),
    {role:"AXTextArea",parent_index:1,enabled:true,element_token:"input",frame:{x:1700,y:830,w:600,h:50},
     label:g?"提示词":b?"布置开发任务，@ 添加上下文":"task",
     placeholder,value:text||(g?placeholder:b?"":"\ufeff\n今天帮你做些什么？@ 添加上下文，/调用技能与指令")},
    ...(!g||text?[{role:"AXButton",label:g?"发送消息":"发送",element_token:"send",enabled:!!text}]:[]),...extra,
  ];
  return {...target,window_title:name,app_name:name,elements,total_element_count:elements.length,returned_element_count:elements.length,truncated:false,
    screenshot_frame_valid:true,screenshot_width:600,screenshot_height:450,ui_tree_revision:801};
}
for(const app of Object.keys(clients) as DesktopApp[]){
  it(app+" requires a complete idle pinned chat, two verified IDs, and a unique send button",async()=>{
    const binding={app,anchors};
    const v=view(app);
    expect(checkDesktop(v,target,binding)).toBe("input");
    for(const invalid of [
      {...v,truncated:true},{...v,pid:1},{...v,window_title:"other"},{...v,total_element_count:400},
      view(app,"draft"),view(app," "),view(app,"",[{role:"AXDialog"}]),view(app,"",[{role:"AXProgressIndicator"}]),
      view(app,"",[{role:"AXTextArea"}]),view(app,"",[{role:"AXButton",label:"移除附件"}]),
      view(app,"",[{role:"AXButton",label:"停止生成"}]),view(app,"",[{role:"AXButton",label:"发送",enabled:true}]),
      ...["中断当前执行","允许一次","始终允许","全部跳过","Approve"].map(label=>
        view(app,"",[{role:"AXButton",label,enabled:true}])),
      view(app,"",[{role:"AXStaticText",value:"Grok Bot 正在工作"}]),
    ])expect(()=>checkDesktop(invalid,target,binding)).toThrow();
    for(const i of [2,3,4]){
      const changed=view(app);changed.elements[i]!.label=changed.elements[i]!.value="another chat";
      expect(()=>checkDesktop(changed,target,binding)).toThrow();
    }
    expect(()=>checkDesktop(view(app,"edited"),target,binding,"notice")).toThrow();
    expect(()=>checkDesktop(view(app,"notice",[{role:"AXButton",label:"Send"}]),target,binding,"notice")).toThrow();
    expect(()=>desktopNotice("anything else")).toThrow();
  });
  it(app+" rechecks before one click, uses only an opaque ticket and never touches other windows",async()=>{
    let screen=view(app),committed=false,checks=0;
    const steps=vi.fn(async(_target:typeof target,ops:object[])=>{
      if(!committed){
        expect(committed).toBe(false);
        expect(ops).toEqual(app==="grokbot"?[{set_value:{element_token:"input",value:desktopNotice(ticket)}}]:
          [{type_text:{x:291,y:409,text:desktopNotice(ticket),literal:true,ui_tree_revision:801,
            ...(app==="workbuddy"?{delay_ms:4}:{})}}]);
        screen=view(app,desktopNotice(ticket));
      }else{
        expect(committed).toBe(true);
        expect(ops).toEqual([{click:{element_token:"send"}}]);
        screen=view(app,"",[{role:"AXStaticText",value:desktopNotice(ticket)}]);
      }
      return screen;
    });
    const host={window:async()=>target,verify:async()=>{},read:async()=>screen,steps};
    const binding=await bindDesktop(app,request,reply,host);
    expect(binding).toEqual({app,anchors});
    await notifyDesktop(binding,ticket,async()=>!!++checks,()=>committed=true,host);
    expect(checks).toBe(2);
    expect(steps).toHaveBeenCalledTimes(2);
    expect(steps.mock.calls[0]).toHaveLength(3);
    expect(steps.mock.calls[0]?.at(2)).toBe(false);
    await expect(notifyDesktop(binding,ticket,async()=>true,()=>true,host)).rejects.toThrow("duplicate");
    expect(steps).toHaveBeenCalledTimes(2);
  });
}
it("recognizes the unread badge on the unique main Bot and requires an idle, unambiguous private chat",()=>{
  const screen=view("grokbot"),binding={app:"grokbot",anchors} as const;
  const marker=screen.elements.find(v=>v.label==="Grok Bot, 主 Bot")!;
  marker.label="Grok Bot, 主 Bot, 未读动态";
  expect(checkDesktop(screen,target,binding)).toBe("input");
  marker.label="Grok Bot, 主 Bot, 群聊";
  expect(()=>checkDesktop(screen,target,binding)).toThrow(/main_chat/);
  expect(()=>checkDesktop(view("grokbot","",[{role:"AXButton",label:"Grok Bot, 主 Bot, 未读动态"}]),target,binding)).toThrow(/main_chat/);
});
it("never submits when the grant, chat or draft changes during input",async()=>{
  const app="grokbot";
 for(const changed of ["grant","chat","draft","attachment","approval","commit"]){
    let live=true,v=view(app);
    const steps=vi.fn(async()=>{
      live=changed!=="grant";
      const label=changed==="attachment"?"移除文件":changed==="approval"?"允许一次":undefined;
      v=view(app,desktopNotice(ticket)+(changed==="draft"?" text":""),label?[{role:"AXButton",label}]:[]);
      if(changed==="chat")v.elements[4]!.label="Group";
      return v;
    });
    const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps};
    await expect(notifyDesktop({app,anchors},ticket,async()=>live,()=>changed!=="commit",host)).rejects.toThrow();
    expect(steps).toHaveBeenCalledTimes(1);
  }
});

it("never types into a missing, unscaled, obscured, out-of-window or stale composer frame",async()=>{
  for(const bad of ["missing","scale","obscured","position","revision","flag"]){
    const app="lingeebuild";
    const v=view(app,"",bad==="obscured"?[{role:"AXButton",label:"other",frame:{x:1970,y:844,w:30,h:24}}]:[]);
    const input=v.elements.find(r=>r.role==="AXTextArea")!;
    if(bad==="missing")delete input.frame;
    if(bad==="scale")v.screenshot_width=2020;
    if(bad==="position")input.frame!.y+=500;
    if(bad==="revision")delete v.ui_tree_revision;
    if(bad==="flag")v.screenshot_frame_valid=false;
    const steps=vi.fn();
    const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps};
    await expect(notifyDesktop({app,anchors,foreground:true},ticket,async()=>true,()=>true,host)).rejects.toThrow(/composer/);
    expect(steps).not.toHaveBeenCalled();
  }
});

it("requires a native empty WorkBuddy editor and refuses a blank accessibility value that can hide a draft",()=>{
  const app="workbuddy";
  for(const value of ["",undefined,"\n","\uFEFF\n","\uFEFF\uFEFF","\u200B","今天帮你做些什么？@ 添加上下文，/调用技能与指令"]){
    const v=view(app);
    v.elements.find(r=>r.role==="AXTextArea")!.value=value;
    expect(()=>checkDesktop(v,target,{app,anchors})).toThrow("desktop_composer_busy");
  }
  const cleared=view(app);
  cleared.elements.find(r=>r.role==="AXTextArea")!.value="\uFEFF";
  expect(checkDesktop(cleared,target,{app,anchors})).toBe("input");
});

it("only shares fixed diagnostic codes and distinguishes an empty editor from a partial notice",()=>{
  const app="workbuddy";
  expect(()=>checkDesktop(view(app,"\uFEFF"),target,{app,anchors},desktopNotice(ticket))).toThrow("desktop_missing_draft");
  for(const code of ["desktop_missing_draft","desktop_unconfirmed_draft","desktop_grant_changed","host_focus_unconfirmed"])
    expect(desktopReason(Error(code))).toBe(code);
  for(const value of [Error("desktop_grant_changed: "+ticket),Error(ticket),new Error("desktop_"+ticket),ticket,null])
    expect(desktopReason(value)).toBe("desktop_unavailable");
});

it("targets a single verified editor and never repairs or sends a notification missing its prefix",async()=>{
  const app="workbuddy";
  let v=view(app);
  const steps=vi.fn(async(_w:typeof target,ops:object[],foreground=false)=>{
    expect(foreground).toBe(true);
    expect(ops).toEqual([{click:{x:291,y:409,ui_tree_revision:801}},
      {type_text:{element_token:"input",literal:true,text:desktopNotice(ticket)}}]);
    v=view(app,desktopNotice(ticket).slice(17));
    return v;
  });
  const commit=vi.fn(()=>true);
  const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps,idle:async()=>true};
  await expect(notifyDesktop({app,anchors,foreground:true},ticket,async()=>true,commit,host))
    .rejects.toThrow("desktop_unconfirmed_draft");
  expect(commit).not.toHaveBeenCalled();
  expect(steps).toHaveBeenCalledTimes(1);
});

it("requires one minute of console inactivity immediately before a foreground edit",async()=>{
  const idle='      "HIDIdleTime" = 60000000000';
  expect(quietConsole(idle)).toBe(true);
  for(const value of ["",idle+"\n"+idle,idle.replace("60000000000","59999999999"),idle+"000000",idle+" garbage"])
    expect(quietConsole(value)).toBe(false);
  const steps=vi.fn();
  const host={window:async()=>target,verify:async()=>{},read:async()=>view("workbuddy"),steps,idle:async()=>false};
  await expect(notifyDesktop({app:"workbuddy",anchors,foreground:true},ticket,async()=>true,()=>true,host))
    .rejects.toThrow(/console_busy/);
  expect(steps).not.toHaveBeenCalled();
});

it("requires explicit opt-in for a foreground edit and never retries a failed edit or fronts Send",async()=>{
  for(const app of ["workbuddy","lingeebuild"] as const){
    let v=view(app);
    const steps=vi.fn(async(_w:typeof target,_ops:object[],foreground=false)=>{
      v=foreground?view(app,desktopNotice(ticket)):view(app,"",[{role:"AXStaticText",value:desktopNotice(ticket)}]);
      return v;
    });
    const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps,idle:async()=>true};
    await notifyDesktop({app,anchors,foreground:true},ticket,async()=>true,()=>true,host);
    expect(steps.mock.calls.map(c=>c[2])).toEqual([true,undefined]);
    v=view(app);steps.mockClear().mockRejectedValueOnce(Error("no edit"));
    await expect(notifyDesktop({app,anchors},ticket,async()=>true,()=>true,host)).rejects.toThrow("no edit");
    expect(steps).toHaveBeenCalledTimes(1);
    expect(steps.mock.calls[0]?.[2]).toBe(false);
  }
});
