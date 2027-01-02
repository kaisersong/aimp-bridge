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
it("rejects reference text from the editor, a conversation list or a malformed accessibility tree",()=>{
  for(const parent of ["AXTextArea","AXButton","AXTextField","AXComboBox","AXMenuItem","missing","cycle","duplicate"]){
    const s=view("workbuddy");
    const binding={app:"workbuddy",anchors} as const;
    const a=s.elements[2]!,b=s.elements[3]!;
    Object.assign(a,{element_index:14,parent_index:1});
    Object.assign(b,{element_index:15,parent_index:1});
    expect(checkDesktop(s,target,binding)).toBe("input");
    b.parent_index=12;
    const rows:AX[]=[{role:"AXGroup",element_index:12,parent_index:11}];
    if(parent==="cycle")rows[0]!.parent_index=12;
    else if(parent==="duplicate")rows.push({role:"AXGroup",element_index:14,parent_index:1},
      {role:"AXGroup",element_index:11,parent_index:1});
    else if(parent!=="missing"){
      const existing=s.elements.find(r=>r.role===parent);
      if(existing)Object.assign(existing,{element_index:11,parent_index:1});
      else rows.push({role:parent,element_index:11,parent_index:1});
    }
    s.elements.push(...rows);
    s.total_element_count=s.returned_element_count=s.elements.length;
    expect(()=>checkDesktop(s,target,binding)).toThrow("desktop_chat_changed");
  }
});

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
  for(const value of ["",idle+"\n"+idle,idle+'\n"HIDIdleTime" = ?',idle.replace("60000000000","59999999999"),idle+"000000",idle+" garbage"])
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

function taskHistory(value="",present=true,title="Fixture task",extra:AX[]=[]){
  const labels:AX[]=[
    {role:"AXButton",label:title+" 1小时前",enabled:true,element_index:11,parent_index:1,
      frame:{x:1410,y:120,w:200,h:38}},
    {role:"AXStaticText",value:title,element_index:12,parent_index:11},
    {role:"AXSplitter",element_index:13,parent_index:1,frame:{x:1640,y:30,w:3,h:900}},
    {role:"AXStaticText",value:title,element_index:14,parent_index:1,frame:{x:1650,y:38,w:200,h:28}},
    {role:"AXStaticText",value:"Older message",element_token:"history",element_index:15,parent_index:1,
      frame:{x:1770,y:440,w:340,h:25}},
  ];
  const v=view("workbuddy",value,[...labels,...extra]);
  if(!present)v.elements.splice(2,2);
  v.total_element_count=v.returned_element_count=v.elements.length;
  return v;
}

it("reacquires both original references after WorkBuddy auto-scrolls, with one edit and one click",async()=>{
  const message=desktopNotice(ticket);
  let v=taskHistory(),committed=false;
  const steps=vi.fn(async(_w:typeof target,ops:object[],front=false)=>{
    if("click"in ops[0]! && ops.length===2){
      expect(front).toBe(true);
      v=taskHistory(message,false);
    }else if("scroll"in ops[0]!){
      expect(ops).toEqual([{scroll:{element_token:"history",direction:"up",amount:7}}]);
      expect(front).toBe(true);
      expect(committed).toBe(false);
      v=taskHistory(message);
      v.elements.find(r=>r.role==="AXButton" && r.label==="发送")!.element_token="fresh";
    }else{
      expect(committed).toBe(true);
      expect(front).toBe(false);
      expect(ops).toEqual([{click:{element_token:"fresh"}}]);
      v=taskHistory("",false,"Fixture task",[{role:"AXStaticText",value:message}]);
    }
    return v;
  });
  const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps,
    idle:async()=>true,undisturbed:async()=>true};
  const valid=vi.fn(async()=>true);
  await notifyDesktop({app:"workbuddy",anchors,foreground:true},ticket,valid,()=>committed=true,host);
  expect(steps).toHaveBeenCalledTimes(3);
  expect(valid).toHaveBeenCalledTimes(3);
});

it.each(["switched","busy","partial","approval","reference missing","revoked","reused input","resized","background"])(
 "stops before submit when history verification fails (%s)", async fail=>{
  const message=desktopNotice(ticket);
  let v=taskHistory(), live=true;
  const commit=vi.fn(()=>true);
  const steps=vi.fn(async(_w:typeof target,ops:object[])=>{
    if("scroll"in ops[0]!){
      if(fail==="revoked")live=false;
      if(fail==="reused input")v=taskHistory(message+" + unsent text");
      return v;
    }
    v=taskHistory(message+(fail==="partial"?" extra":""),false,
      fail==="switched"?"Unrelated task":"Fixture task",
      fail==="approval"?[{role:"AXButton",label:"允许一次"}]:[]);
    if(fail==="resized")v.elements[0]!.frame!.w+=30;
    return v;
  });
  const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps,
    idle:async()=>true,undisturbed:async()=>fail!=="busy"};
  await expect(notifyDesktop({app:"workbuddy",anchors,foreground:fail==="background"?undefined:true},ticket,
    async()=>live,commit,host)).rejects.toThrow(/desktop_/);
  expect(commit).not.toHaveBeenCalled();
  expect(steps).toHaveBeenCalledTimes(fail==="reference missing"?4:fail==="revoked"||fail==="reused input"?2:1);
});

it("reacquires both references before entry and again after the editor scrolls away",async()=>{
  const prior="d_"+"7b".repeat(12),second="d_"+"8c".repeat(12);
  function recent(){
    const v=taskHistory("",false,"Fixture task",
      [{role:"AXStaticText",element_index:21,parent_index:1,value:desktopNotice(prior)},
       {role:"AXStaticText",element_index:22,parent_index:1,value:desktopNotice(second)}]);
    v.elements.find(r=>r.role==="AXTextArea")!.element_index=30;
    return v;
  }
  let v=recent();
  const steps=vi.fn(async(_w:typeof target,ops:object[],front=false)=>{
    if("scroll"in ops[0]!){
      expect(front).toBe(true);
      const edited=v.elements.some(r=>r.role==="AXTextArea" && r.value===desktopNotice(ticket));
      v=taskHistory(edited?desktopNotice(ticket):"");
    }else if(ops.length===2){
      expect(front).toBe(true);
      v=taskHistory(desktopNotice(ticket),false);
    }else{
      expect(front).toBe(false);
      v=taskHistory("",false,"Fixture task",[{role:"AXStaticText",value:desktopNotice(ticket)}]);
    }
    return v;
  });
  const b={app:"workbuddy",anchors,foreground:true} as const;
  const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps,
    idle:async()=>true,undisturbed:async()=>true};
  const priorRecord=vi.fn(()=>[prior,second]);
  const commit=vi.fn(()=>true);
  for(const changed of ["draft","missing","partial","quoted","wrong","same","duplicate","after input","blocked","busy",
    "only one","reversed","repeat","missing second","modified","title missing","duplicate sidebar"]){
    v=recent();
    const line=v.elements.find(r=>r.element_index===21)!;
    const editor=v.elements.find(r=>r.role==="AXTextArea")!;
    if(changed==="draft")editor.value="unsent";
    if(changed==="partial")line.value=desktopNotice(prior).slice(0,-1);
    if(changed==="quoted")line.parent_index=11;
    if(changed==="duplicate"){
      v.elements.push({...line,element_index:23});
      v.total_element_count=v.returned_element_count=v.elements.length;
    }
    if(changed==="after input")line.element_index=31;
    const saved=changed==="wrong"?"d_"+"44".repeat(12):changed==="same"?ticket:prior;
    if(changed==="modified")line.value=">"+desktopNotice(prior);
    if(changed==="missing second")v.elements.find(r=>r.element_index===22)!.value="";
    if(changed==="title missing")v.elements.find(r=>r.element_index===14)!.value="";
    if(changed==="duplicate sidebar"){
      v.elements.push({...v.elements.find(r=>r.element_index===11)!,element_index:24});
      v.total_element_count=v.returned_element_count=v.elements.length;
    }
    const proof=changed==="missing"?undefined:()=>changed==="only one"?[prior]:
      changed==="reversed"?[second,prior]:changed==="repeat"?[prior,prior]:[saved,second];
    await expect(notifyDesktop(b,ticket,async()=>changed!=="blocked",commit,
      {...host,idle:async()=>changed!=="busy"},proof)).rejects.toThrow(/desktop_/);
  }
  expect(steps).not.toHaveBeenCalled();
  expect(commit).not.toHaveBeenCalled();
  v=recent();
  await notifyDesktop(b,ticket,async()=>true,commit,host,priorRecord);
  expect(steps.mock.calls.map(([,ops])=>"scroll"in ops[0]!?"scroll":ops.length===2?"edit":"submit"))
    .toEqual(["scroll","edit","scroll","submit"]);
  expect(priorRecord).toHaveBeenCalledTimes(1);
  expect(commit).toHaveBeenCalledTimes(1);
});

it("requires two unique, ordered conversation references in the same active web area",()=>{
  const app="grokbot",binding={app,anchors} as const;
  for(const change of ["joined","reverse","repeat","foreign","split","wrong order","duplicate token"]){
    const v=view(app);
    const [a,b]=[v.elements[2]!,v.elements[3]!];
    if(change==="joined"){a.value=request+" "+reply;b.value="other";}
    if(change==="reverse"){a.value=reply;b.value=request;}
    if(change==="repeat")v.elements.push({...a});
    if(change==="foreign"||change==="split"){
      v.elements.push({role:"AXWebArea",label:"another",element_index:23});
      a.parent_index=23;
      b.parent_index=change==="split"?1:23;
    }
    if(change==="wrong order"){a.element_index=11;b.element_index=8;a.parent_index=b.parent_index=1;}
    if(change==="duplicate token")v.elements.push({role:"AXStaticText",element_token:"input"});
    v.total_element_count=v.returned_element_count=v.elements.length;
    expect(()=>checkDesktop(v,target,binding),change).toThrow(/desktop_/);
  }
});

it.each(["quote","number","duplicate","failed","sending","editor","sidebar","switched","incomplete"])(
  "does not record an unconfirmed post-click echo as visible (%s)",async fault=>{
    const app="grokbot",binding={app,anchors} as const;
    const message=desktopNotice(ticket);
    let v=view(app);
    let committed=false;
    const steps=vi.fn(async()=>{
      if(!committed){v=view(app,message);return v;}
      const line:AX={role:"AXStaticText",value:message,parent_index:1,element_index:12};
      const more:AX[]=[];
      if(fault==="quote")line.value="> "+message;
      if(fault==="number")line.value="partial "+ticket;
      if(fault==="duplicate")more.push({...line,element_index:13});
      if(fault==="failed"||fault==="sending")more.push({role:"AXStaticText",value:fault==="failed"?"Send failed":"仍在发送中"});
      if(fault==="editor"||fault==="sidebar"){
        line.parent_index=4;
        more.push({role:fault==="editor"?"AXTextField":"AXButton",element_index:4,parent_index:1});
      }
      v=view(app,"",[line,...more]);
      if(fault==="switched")v.window_title="other";
      if(fault==="incomplete")v.total_element_count++;
      return v;
    });
    const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps};
    const commit=vi.fn(()=>committed=true);
    await expect(notifyDesktop(binding,ticket,async()=>true,commit,host)).rejects.toThrow("desktop_unconfirmed");
    expect(commit).toHaveBeenCalledTimes(1);
    expect(steps).toHaveBeenCalledTimes(2);
  });

it.each(["read","idle","edit","second read"])("requires a live reservation immediately after %s",async fault=>{
  const app="workbuddy",binding={app,anchors,foreground:true} as const;
  let live=true,v=view(app),reads=0;
  const steps=vi.fn(async()=>{
    v=view(app,desktopNotice(ticket));
    if(fault==="edit")live=false;
    return v;
  });
  const host={window:async()=>target,verify:async()=>{},read:async()=>{
    reads++;
    if(fault===(reads===1?"read":"second read"))live=false;
    return v;
  },idle:async()=>{if(fault==="idle")live=false;return true;},steps};
  const commit=vi.fn(()=>true);
  await expect(notifyDesktop(binding,ticket,async()=>true,commit,host,undefined,()=>live))
    .rejects.toThrow("desktop_grant_changed");
  expect(commit).not.toHaveBeenCalled();
  expect(steps).toHaveBeenCalledTimes(fault==="read" || fault==="idle"?0:1);
});

it("cannot promote a background-only binding to foreground during inspection",async()=>{
  const app="workbuddy",binding:{app:typeof app;anchors:string[];foreground?:true}={app,anchors};
  const steps=vi.fn(async(_t:typeof target,_ops:unknown[],_front?:boolean)=>{throw Error("stop");});
  const host={window:async()=>target,verify:async()=>{},read:async()=>{
    binding.foreground=true;
    return view(app);
  },idle:async()=>true,steps};
  await expect(notifyDesktop(binding,ticket,async()=>true,()=>true,host)).rejects.toThrow("stop");
  expect(steps.mock.calls[0]?.[2]).toBe(false);
});

it("refuses a second copy already rendered outside the editor before submission",async()=>{
  const app="grokbot",binding={app,anchors} as const;
  const message=desktopNotice(ticket);
  let v=view(app);
  const steps=vi.fn(async()=>v=view(app,message,[{role:"AXStaticText",value:message,parent_index:1,element_index:7}]));
  const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps};
  const commit=vi.fn(()=>true);
  await expect(notifyDesktop(binding,ticket,async()=>true,commit,host)).rejects.toThrow("desktop_duplicate_notice");
  expect(commit).not.toHaveBeenCalled();
  expect(steps).toHaveBeenCalledTimes(1);
});

it("rejects invalid pixel targets even if AX text, tokens and document counts look correct",async()=>{
  for(const fault of ["negative","tiny","off edge","coercion"]){
    const app="lingeebuild",v=view(app);
    if(fault==="tiny"){v.screenshot_width=4;v.screenshot_height=3;}
    if(fault==="negative")v.elements[0]!.frame!.w=-1;
    if(fault==="off edge"){
      const f=v.elements.find(r=>r.role==="AXTextArea")!.frame!;
      f.y=914;f.h=16;v.screenshot_width=32;v.screenshot_height=24;
    }
    if(fault==="coercion")v.elements.find(r=>r.role==="AXTextArea")!.frame!.x="1700" as unknown as number;
    const steps=vi.fn();
    const host={window:async()=>target,verify:async()=>{},read:async()=>v,steps};
    await expect(notifyDesktop({app,anchors},ticket,async()=>true,()=>true,host),fault)
      .rejects.toThrow("desktop_composer_frame");
    expect(steps).not.toHaveBeenCalled();
  }
});
