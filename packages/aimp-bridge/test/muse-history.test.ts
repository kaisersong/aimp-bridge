import {expect,it,vi} from "vitest";
import {type HostWakeEvent} from "@aimp-relay/protocol";
import {type AX,type Snapshot,type Target} from "../src/mac-window.ts";
import {locateMuseHistory,diagnoseMuse,notice,notifyMuse,probeMuse,type MuseBinding} from "../src/muse-host.ts";
import {type NoticePair} from "../src/notice-pin.ts";
import {wakeCli} from "../src/wake-cli.ts";
import type {AimpBridgeClient} from "../src/client.ts";

vi.mock("node:timers/promises",()=>({setTimeout:vi.fn(async()=>{})}));

const target={pid:102,window_id:98};
const binding:MuseBinding={sender:"writer@alpha.aimp.space",recipient:"helper@beta.aimp.space",anchors:[],
  nodes:[{name:"vm",identity:"a"},{name:"peer",identity:"b"}]};
const pinned:NoticePair={pin:"f".repeat(64),events:["wake_"+"3".repeat(32),"wake_"+"4".repeat(32)]};
const originals=pinned.events.map(id=>"用户消息："+notice(id));
function snapshot(page:number,messages:string[],draft="",isTopic=false):Snapshot{
  const elements:AX[]=[
    {role:"AXWindow",frame:{x:0,y:0,w:1300,h:800}},
    {role:"AXWebArea"},
    {role:"AXButton",label:"主聊天",enabled:true,element_token:"main",parent_index:1},
    {role:"AXStaticText",value:"sidebar",parent_index:1,element_token:"sidebar",frame:{x:40,y:330,w:210,h:20}},
    {role:"AXStaticText",value:"quote",parent_index:3,element_token:"nested",frame:{x:560,y:350,w:190,h:30}},
    {role:"AXStaticText",value:"page "+page,parent_index:1,element_token:"row"+page,frame:{x:530,y:300,w:180,h:30}},
    ...messages.map(value=>({role:"AXStaticText",value,parent_index:1})),
    {role:"AXTextArea",label:isTopic?"在测试中发送消息":"消息",enabled:true,
      element_token:"input"+page,value:draft,parent_index:1},
    ...(draft?[{role:"AXButton",label:"发送消息",enabled:true,element_token:"send"+page}]:[]),
  ];
  elements.forEach((e,i)=>e.element_index=i);
  return {...target,app_name:"Muse",window_title:"Muse",truncated:false,total_element_count:elements.length,
    returned_element_count:elements.length,elements};
}

function fixture(startInTopic=false){
  const now=Date.now(),signal=new AbortController();
  const e:HostWakeEvent={type:"host.wake",message:"msg_"+(now-500)+"_"+"a".repeat(12),event:"wake_"+"6".repeat(32),
    sender:binding.sender,recipient:binding.recipient,queued:now-500,issued:now-100,expires:now+90_000};
  const presence={nodes:binding.nodes,offline:true,seen:[now-60000,now-70000]};
  const calls:object[][]=[],log=vi.fn(),proof=vi.fn(()=>pinned);
  let screen=snapshot(0,[], "",startInTopic),page=0;
  const state={
    next:(n:number)=>snapshot(n,n===8?originals:[originals[1]!]),
    changed:()=>{},
  };
  const host={verify:async()=>{},window:vi.fn(async()=>target),presence:vi.fn(async()=>presence),
    idle:vi.fn(async()=>true),undisturbed:vi.fn(async()=>true),inBackground:vi.fn(async()=>true),
    read:async()=>screen,
    steps:async(t:Target,steps:object[],foreground=false)=>{
      expect(t).toEqual(target);
      expect(foreground).toBe(false);
      calls.push(steps);
      const operation=steps[0]!;
      if("scroll" in operation){
        expect(steps).toEqual([{scroll:{direction:"up",element_token:"row"+page,amount:24}}]);
        screen=state.next(++page);
        state.changed();
      }else if("click" in operation && steps.length===2){
        expect(steps).toEqual([{click:{element_token:"input"+page}},{type_text:{element_token:"input"+page,text:notice(e.event)}}]);
        screen=snapshot(page,originals,notice(e.event));
      }else if(startInTopic && calls.length===1){
        expect(steps).toEqual([{click:{element_token:"main"}}]);
        screen=snapshot(0,[]);
      }else{
        expect(steps).toEqual([{click:{element_token:"send"+page}}]);
        screen=snapshot(page,[...originals,"用户消息："+notice(e.event)]);
      }
      return screen;
    }};
  return {run:()=>notifyMuse(binding,e,log,host,signal.signal,true,proof,{findPinnedHistory:true}),
    calls,host,proof,log,state,e,signal,presence};
}

it.each([false,true])("uses only background history rows, finds both originals, then submits exactly once (topic %s)",async topic=>{
  const {run,host,log,calls}=fixture(topic);
  await run();
  expect(calls).toHaveLength((topic?1:0)+8+2);
  expect(log.mock.calls.map(([s])=>s)).toEqual(topic?
    ["offline","locating_main","main_verified","committing","visible"]:["offline","committing","visible"]);
  expect(log).toHaveBeenCalledWith("committing",{history_scrolls:8});
  expect(host.idle).toHaveBeenCalled();
  expect(host.undisturbed).toHaveBeenCalled();
  expect(JSON.stringify(log.mock.calls)).not.toContain("用户消息");
});

it("keeps dry checks and existing authorization read-only when the pair is hidden",async()=>{
  const {host,calls,proof,e,log}=fixture();
  await expect(probeMuse(binding,host,true,pinned)).rejects.toThrow("host_conversation_changed");
  await expect(notifyMuse(binding,e,log,host,undefined,true,proof)).rejects.toThrow("host_conversation_changed");
  await expect(notifyMuse(binding,e,log,host,undefined,false,proof,{findPinnedHistory:true})).rejects.toThrow("requires_pinned");
  await expect(notifyMuse(binding,e,log,host,undefined,true,undefined,{findPinnedHistory:true})).rejects.toThrow("requires_pinned");
  expect(calls).toEqual([]);
});

it("only permits the option on a listener with explicit lease, navigation and pin",async()=>{
  const client={store:{dataDir:"/no-host"}} as AimpBridgeClient;
  const args:Record<string,string>={"data-dir":"/no-host","find-pinned-history":"true","locate-main":"true",
    "notice-pin":pinned.pin,"lease-file":"/no-host/lease"};
  for(const missing of ["locate-main","notice-pin","lease-file"]){
    const flags={...args};delete flags[missing];
    await expect(wakeCli(client,["listen"],flags)).rejects.toThrow("requires_pinned");
  }
  for(const cmd of ["check","notice-pin","init","authorize"]){
    await expect(wakeCli(client,[cmd],args)).rejects.toThrow("wake init");
  }
  await expect(wakeCli(client,["listen"],{...args,"find-pinned-history":"maybe"})).rejects.toThrow("wake init");
});

it.each(["activity","focus","draft","attachment","generating","alert","topic","truncated","moved","disabled","sidebar","ambiguous","stalled",
  "revoked","changed-pin","timeout","online","device","cancelled","reversed","duplicate","copied"])(
  "stops before another gesture on %s during lookup",async fault=>{
    const {state,host,signal,run,calls,proof,e,presence}=fixture();
    state.next=n=>{
      const messages=fault==="reversed"?[...originals].reverse():fault==="duplicate"?[...originals,originals[0]!]:originals;
      const s=snapshot(n,messages,fault==="draft"?"draft":"",fault==="topic");
      if(fault==="stalled")return snapshot(0,[]);
      if(fault==="attachment")s.elements[4]={role:"AXButton",label:"移除附件"};
      if(fault==="generating")s.elements[4]={role:"AXButton",label:"Stop generating"};
      if(fault==="alert")s.elements[4]={role:"AXSheet"};
      if(fault==="ambiguous")s.elements[4]={role:"AXButton",label:"主聊天"};
      if(fault==="copied")s.elements[6]!.parent_index=4;
      if(fault==="truncated")s.truncated=true;
      if(fault==="disabled")s.elements.at(-1)!.enabled=false;
      if(fault==="sidebar")return {...snapshot(n,[]),elements:snapshot(n,[]).elements.map(x=>x.element_token==="row1"?{...x,parent_index:4}:x)};
      return s;
    };
    state.changed=()=>{
      if(fault==="focus")host.inBackground.mockResolvedValue(false);
      if(fault==="activity")host.undisturbed.mockResolvedValue(false);
      if(fault==="online")host.presence.mockResolvedValue({...presence,offline:false});
      if(fault==="device")host.presence.mockResolvedValue({...presence,nodes:[]});
      if(fault==="moved")host.window.mockResolvedValue({...target,window_id:900});
      if(fault==="timeout")e.expires=Date.now()-1;
      if(fault==="cancelled")signal.abort();
      if(fault==="revoked")proof.mockImplementation(()=>{throw Error("host_notice_proof_unavailable");});
      if(fault==="changed-pin")proof.mockReturnValue({...pinned,pin:"d".repeat(64)});
    };
    await expect(run()).rejects.toThrow(/host_/);
    expect(calls).toHaveLength(1);
    expect(calls[0]![0]).toHaveProperty("scroll");
  });

it("refuses to act with active input, missing idle evidence, or a foreground app",async()=>{
  for(const reason of ["busy","missing","foreground"]){
    const {run,calls,host}=fixture();
    if(reason==="busy")host.idle.mockResolvedValue(false);
    if(reason==="foreground")host.inBackground.mockResolvedValue(false);
    if(reason==="missing")Reflect.deleteProperty(host,"idle");
    await expect(run()).rejects.toThrow("host_console_busy");
    expect(calls).toEqual([]);
  }
});

it("does not stitch two frames together, replace a pin or keep scrolling forever",async()=>{
  const {run,state,calls}=fixture();
  state.next=n=>snapshot(n,[originals[n%2]!,"用户消息："+notice("wake_"+"d".repeat(32))]);
  await expect(run()).rejects.toThrow("host_history_exhausted");
  expect(calls).toHaveLength(16);
  expect(calls.every(c=>c.length===1 && "scroll"in c[0]!)).toBe(true);
});

it("does not submit or scroll again after typing if a pinned row disappears",async()=>{
  const {run,host,calls,e}=fixture();
  const invoke=host.steps;
  host.steps=async(...args)=>{
    const s=await invoke(...args);
    if(args[1].length===2)s.elements[6]!.value="助手消息："+notice(e.event);
    return s;
  };
  await expect(run()).rejects.toThrow("host_conversation_changed");
  expect(calls).toHaveLength(9);
  expect(calls.at(-1)).toHaveLength(2);
});

it("stops on a transient draft even if the next steady view is clean",async()=>{
  const {run,host,calls}=fixture();
  const step=host.steps;
  host.steps=async(...args)=>{
    await step(...args);
    return snapshot(1,[],"typing");
  };
  await expect(run()).rejects.toThrow("host_draft_present");
  expect(calls).toHaveLength(1);
});

it("does not select a second topic or scroll an online guest",async()=>{
  const {run,host,presence,calls}=fixture(true);
  host.presence.mockResolvedValue({...presence,offline:false});
  await run();
  expect(calls).toEqual([]);
});

it("keeps the fast path for two already loaded originals",async()=>{
  const {run,calls,host}=fixture();
  host.read=vi.fn(host.read).mockResolvedValueOnce(snapshot(0,originals)).mockResolvedValueOnce(snapshot(0,originals));
  await run();
  expect(calls).toHaveLength(2);
  expect(calls[0]).toHaveLength(2);
  expect(calls.at(-1)).toEqual([{click:{element_token:"send0"}}]);
});

it("cancels the pending submit if the user takes over after text entry",async()=>{
  const {run,host,calls}=fixture();
  const step=host.steps;
  host.steps=async(...args)=>{
    const answer=await step(...args);
    if(args[1].length===2)host.inBackground.mockResolvedValue(false);
    return answer;
  };
  await expect(run()).rejects.toThrow("host_console_busy");
  expect(calls).toHaveLength(9);
  expect(calls.at(-1)).toHaveLength(2);
});

it("waits for the sender to finish using the same Mac without a second event or click",async()=>{
  const {run,state,calls,host,proof}=fixture(true);
  state.next=n=>snapshot(n,originals);
  // Selecting the main chat itself resets the physical idle timer. Only
  // request a full idle interval while the original topic is still open.
  let attempts=0;
  host.idle.mockImplementation(async()=>{
    expect(calls).toEqual([]);
    return ++attempts===3;
  });
  await run();
  expect(host.idle).toHaveBeenCalledTimes(3);
  expect(proof.mock.calls.length).toBeGreaterThan(4);
  expect(calls).toHaveLength(4);
  expect(calls.filter(c=>"scroll" in c[0]!)).toHaveLength(1);
});

it.each(["topic","main","title","window","active","draft","attachment","menu","busy","online","revoked","expired","cancelled"])(
  "makes no navigation gesture if %s changes during the idle wait",async fault=>{
    const {run,host,calls,signal,proof,presence,e,log}=fixture(true);
    host.idle.mockImplementationOnce(async()=>{
      const next=snapshot(0,[],fault==="draft"?"in progress":"",fault!=="main");
      if(fault==="topic")next.elements.at(-1)!.label="在另一话题中发送消息";
      if(fault==="title")next.window_title="other";
      if(fault==="attachment")next.elements[4]={role:"AXButton",label:"移除附件"};
      if(fault==="menu")next.elements[4]={role:"AXMenu"};
      if(fault==="busy")next.elements[4]={role:"AXProgressIndicator"};
      if(fault==="window")host.window.mockResolvedValue({...target,window_id:62});
      if(fault==="active")host.inBackground.mockResolvedValue(false);
      if(fault==="online")host.presence.mockResolvedValue({...presence,offline:false});
      if(fault==="revoked")proof.mockImplementation(()=>{throw Error("host_notice_proof_unavailable");});
      if(fault==="expired")e.expires=Date.now()-1;
      if(fault==="cancelled")signal.abort();
      host.read=async()=>next;
      return false;
    });
    await expect(run()).rejects.toThrow(/host_/);
    expect(calls).toEqual([]);
    expect(log.mock.calls.map(([name])=>name)).toEqual(["offline"]);
  });

it("does not click a topic when the remaining event budget cannot cover waiting",async()=>{
  const {run,calls,host,e}=fixture(true);
  e.expires=Date.now()+20_000;
  host.idle.mockResolvedValue(false);
  await expect(run()).rejects.toThrow("host_console_busy");
  expect(calls).toEqual([]);
});

it("selects once using the current token after waiting and lets the main pane finish loading",async()=>{
  const {run,calls,host,state}=fixture(true);
  const read=host.read,steps=host.steps;
  let frames=0;
  host.idle.mockResolvedValueOnce(false);
  host.read=async()=>{
    const s=await read();
    if(!calls.length && host.idle.mock.calls.length)s.elements[2]!.element_token="fresh";
    if(calls.length===1 && ++frames<4)return snapshot(frames,[]);
    return s;
  };
  host.steps=async(t,ops)=>{
    if(!calls.length){
      expect(ops).toEqual([{click:{element_token:"fresh"}}]);
      return steps(t,[{click:{element_token:"main"}}]);
    }
    if("scroll" in ops[0]!)expect(frames).toBeGreaterThanOrEqual(5);
    return steps(t,ops);
  };
  state.next=n=>snapshot(n,originals);
  await run();
  expect(calls).toHaveLength(4);
  expect(host.idle).toHaveBeenCalledTimes(2);
});

it.each(["activity","draft","unstable"])("stops on %s just after selecting the main chat",async fault=>{
  const {run,calls,host}=fixture(true);
  const read=host.read;
  let page=0;
  host.read=async()=>{
    if(!calls.length)return read();
    if(fault==="activity")host.undisturbed.mockResolvedValue(false);
    return snapshot(++page,[],fault==="draft"?"a draft":"",fault==="draft");
  };
  await expect(run()).rejects.toThrow(/host_/);
  expect(calls).toEqual([[{click:{element_token:"main"}}]]);
});

it("does not resume a changed main view or an expired event after waiting for the Mac",async()=>{
  for(const fault of ["changed","expired","revoked"]){
    const {run,calls,host,proof,e}=fixture();
    host.idle.mockImplementationOnce(async()=>{
      if(fault==="changed")host.read=async()=>snapshot(1,[]);
      if(fault==="expired")e.expires=Date.now()-1;
      if(fault==="revoked")proof.mockImplementation(()=>{throw Error("host_notice_proof_unavailable");});
      return false;
    });
    await expect(run()).rejects.toThrow(/host_/);
    expect(calls).toEqual([]);
  }
});

it("rejects history gestures on the right-hand panel outside the composer column",async()=>{
  const {run,calls,host}=fixture();
  const page=snapshot(0,[]);
  page.elements.find(r=>r.role==="AXTextArea")!.frame={x:350,y:720,w:410,h:30};
  page.elements.find(r=>r.element_token==="row0")!.frame={x:870,y:330,w:190,h:40};
  host.read=async()=>page;
  await expect(run()).rejects.toThrow("host_history_unavailable");
  expect(calls).toEqual([]);
});

it("keeps a main chat with both originals untouched when the user is in Muse",async()=>{
  const {run,calls,host}=fixture();
  host.read=async()=>snapshot(0,originals);
  host.inBackground.mockResolvedValue(false);
  await expect(run()).rejects.toThrow("host_console_busy");
  expect(calls).toEqual([]);
});

it.each(["pending","failed","raw","quoted","nested","duplicate","settled"])(
  "observes a single submission without mistaking a local echo for proof (%s)",async fault=>{
    const {host,e,calls,log,run}=fixture();
    const step=host.steps,read=host.read,body=notice(e.event),original="用户消息："+body;
    const presented=()=>{
      const s=snapshot(8,[...originals,...(fault==="quoted"?["引用 "+body]:
        fault==="duplicate"?[original,original]:fault==="nested"?[original]:
        fault==="raw"?[body]:fault==="failed"?[body,"未确认送达"]:[body,"仍在发送中"])]);
      if(fault==="nested")s.elements.find(r=>r.value===original)!.parent_index=3;
      return s;
    };
    let clicked=false;
    host.steps=async(t,a)=>{
      const s=await step(t,a);
      if(a.length===1 && "click" in a[0]!){clicked=true;return presented();}
      return s;
    };
    host.read=async()=>clicked&&fault!=="settled"?presented():read();
    if(fault==="settled")await run();
    else await expect(run()).rejects.toThrow(fault==="pending"||fault==="raw"?
      "host_submission_pending":"host_submission_unconfirmed");
    expect(calls.filter(c=>c.length===1&&"click" in c[0]!)).toHaveLength(1);
    expect(log.mock.calls.some(([state])=>state==="visible")).toBe(fault==="settled");
  });

it("refuses to write into a composer with a pending send on screen",async()=>{
  const {run,host,calls}=fixture();
  host.read=async()=>snapshot(0,[...originals,"仍在发送中"]);
  await expect(run()).rejects.toThrow("host_submission_pending");
  expect(calls).toEqual([]);
});

it("recognizes an uncertain user outbox row without clicking retry",async()=>{
  const {run,host,calls,e}=fixture();
  host.read=async()=>snapshot(0,[...originals,notice(e.event),"复制回复","未确认送达"]);
  await expect(run()).rejects.toThrow("host_submission_unconfirmed");
  expect(calls).toEqual([]);
});


it("reports pinned identity separately from a stalled submission without returning a token or taking action",async()=>{
  const {calls,host,e}=fixture(false);
  for(const [messages,conversation,state] of [
    [[...originals,notice(e.event),"未确认送达"],"verified","blocked"],
    [[...originals,"Still sending"],"verified","blocked"],
    [[originals[1]!],"missing","blocked"],
    [[...originals].reverse(),"invalid","blocked"],
    [originals,"verified","ready"]
  ] as const){
    host.read=async()=>snapshot(1,[...messages]);
    const result=await diagnoseMuse(binding,pinned,host);
    expect(result).toMatchObject({conversation,state,offline:true});
    expect(JSON.stringify(result)).not.toMatch(/wake_|input1|notice_pin|token|sender|recipient/);
  }
  expect(calls).toEqual([]);
});

it("leaves identity unobserved when the OS reports a locked screen",async()=>{
  const {calls,host}=fixture(false);
  host.read=async()=>{throw Error("host_screen_locked");};
  expect(await diagnoseMuse(binding,pinned,host)).toStrictEqual({
    state:"blocked",reason:"host_screen_locked",offline:true,conversation:"unobserved",
  });
  expect(calls).toEqual([]);
});

it.each(["settled-prefix","icons","detached","translated"])("never treats an unresolved outbox as a clear window (%s)",async fault=>{
  const {run,host,calls,e}=fixture();
  const message=(fault==="settled-prefix"?"用户消息：":"")+notice(e.event);
  const view=snapshot(0,[...originals,message,...(fault==="detached"?["复制","时间","分享","更多"]:[]),
    fault==="translated"?"Delivery not confirmed":"未确认送达"]);
  if(fault==="icons"){
    const i=view.elements.findIndex(r=>r.value==="未确认送达");
    view.elements.splice(i,0,...Array.from({length:5},()=>({role:"AXButton",label:"复制",parent_index:1})));
    view.elements.forEach((r,j)=>r.element_index=j);
    view.total_element_count=view.returned_element_count=view.elements.length;
  }
  host.read=async()=>view;
  await expect(run()).rejects.toThrow("host_submission_unconfirmed");
  expect(calls).toEqual([]);
});

it("does not claim a notice if the composer moved to a topic just after clicking",async()=>{
  const {run,calls,log,e,host}=fixture();
  const original=host.steps;
  host.steps=async(t,actions)=>{
    const res=await original(t,actions);
    if(actions.length===1&&"click" in actions[0]!)return snapshot(0,[...originals,"用户消息："+notice(e.event)],"",true);
    return res;
  };
  await expect(run()).rejects.toThrow("host_submission_unconfirmed");
  expect(calls.filter(c=>c.length===1&&"click" in c[0]!)).toHaveLength(1);
  expect(log.mock.calls.some(([state])=>state==="visible")).toBe(false);
});

it("distinguishes unmounted history from a wrong conversation and can recover without sending",async()=>{
  const {calls,host,proof,presence}=fixture();
  // Being online is only relevant to a send. No event is issued here.
  presence.offline=false;
  expect(await diagnoseMuse(binding,pinned,host)).toMatchObject({
    state:"blocked",conversation:"missing",reason:"host_history_required"});
  expect(calls).toHaveLength(0);
  expect(await locateMuseHistory(binding,proof,host)).toStrictEqual({
    state:"ready",conversation:"verified",offline:false,history_scrolls:8});
  expect(calls).toHaveLength(8);
  expect(calls.every(actions=>actions.length===1 && "scroll" in actions[0]!)).toBe(true);
  expect(await diagnoseMuse(binding,pinned,host)).toMatchObject({state:"ready",conversation:"verified"});
});

it.each(["foreground","draft","busy","topic","pin","pinLost","window","lease","prompt","pending","moved"])(
  "restricts manual lookup to the current background chat with both original pins (%s)",async fault=>{
    const {calls,host,proof,state}=fixture(fault==="topic");
    if(fault==="foreground")host.inBackground.mockResolvedValue(false);
    if(fault==="draft")host.read=async()=>snapshot(0,[],"draft");
    if(fault==="pending")host.read=async()=>snapshot(0,["仍在发送中"]);
    if(fault==="busy")host.idle.mockResolvedValue(false);
    if(fault==="window")host.window.mockResolvedValueOnce(target).mockResolvedValue({...target,window_id:101});
    if(fault==="pin")host.read=async()=>snapshot(0,originals.slice().reverse());
    if(fault==="pinLost")state.changed=()=>proof.mockReturnValue({...pinned,pin:"a".repeat(64)});
    if(fault==="lease")state.changed=()=>proof.mockImplementation(()=>{throw Error("host_notice_proof_unavailable")});
    if(fault==="prompt")host.undisturbed.mockResolvedValue(false);
    let page=0;
    if(fault==="moved")host.read=async()=>snapshot(++page,[]);
    await expect(locateMuseHistory(binding,proof,host)).rejects.toThrow(/host_/);
    expect(calls).toHaveLength(["prompt","pinLost","lease"].includes(fault)?1:0);
    expect(calls.every(actions=>actions.length===1 && "scroll" in actions[0]!)).toBe(true);
  });

it("keeps the manual action separate from the navigation and send options",async()=>{
  const client={store:{dataDir:"/no-host"}} as AimpBridgeClient;
  const args={"data-dir":"/no-host","notice-pin":pinned.pin,"lease-file":"/no-host/lease"};
  for(const key of ["locate-main","find-pinned-history","once","diagnostics"]){
    await expect(wakeCli(client,["find-history"],{...args,[key]:"true"})).rejects.toThrow("wake init");
  }
  await expect(wakeCli(client,["find-history"],{"data-dir":"/no-host"})).rejects.toThrow("requires_pinned");
});

import {withWakeWindow} from "../src/reply-store.ts";
import {mkdtempSync,rmSync,readdirSync,statSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
it("isolates concurrent UI controllers without holding the reservation database while scrolling",async()=>{
  const dir=mkdtempSync(join(tmpdir(),"aimp-locator-"));
  const action=vi.fn(async()=>7);
  try{
    await expect(withWakeWindow(dir,async()=>{
      await expect(withWakeWindow(dir,action)).rejects.toThrow("host_console_busy");
      expect(action).not.toHaveBeenCalled();
      throw Error("cancelled");
    })).rejects.toThrow("cancelled");
    expect(await withWakeWindow(dir,action)).toBe(7);
    expect(readdirSync(dir)).toEqual(["host-window.lock"]);
    const file=statSync(join(dir,"host-window.lock"));
    expect(file.mode&0o077).toBe(0);
    expect(file.size).toBe(0);
  }finally{rmSync(dir,{recursive:true,force:true})}
});

it.each(["rolled-back","gone","pending","changed-chat","revoked","changed-lease","stable"])(
  "never treats a single transient user row as a settled notice (%s)", async fault=>{
    const {run,calls,e,host,log,proof}=fixture();
    const steps=host.steps,read=host.read;
    let submitted=false,polls=0;
    host.steps=async(t,a)=>{
      const result=await steps(t,a);
      if(a.length===1 && "click" in a[0]!)submitted=true;
      return result;
    };
    host.read=async()=>{
      if(!submitted)return read();
      polls++;
      const body=notice(e.event),user="用户消息："+body;
      if(fault==="rolled-back")return snapshot(8,[...originals,body,"未确认送达"]);
      if(fault==="gone")return snapshot(8,originals);
      if(fault==="pending")return snapshot(8,[...originals,user,"仍在发送中"]);
      if(fault==="changed-chat")return snapshot(8,[...originals,user],"",true);
      if(fault==="revoked")proof.mockImplementation(()=>{throw Error("host_notice_proof_unavailable")});
      if(fault==="changed-lease")proof.mockReturnValue({...pinned,pin:"c".repeat(64)});
      return read();
    };
    if(fault==="stable"){
      await run();
      expect(log).toHaveBeenCalledWith("visible",{evidence:"window_only",samples:2});
    }else {
      await expect(run()).rejects.toThrow(/host_submission_|host_notice_proof_unavailable/);
      expect(log.mock.calls.some(([s])=>s==="visible")).toBe(false);
    }
    expect(polls).toBeGreaterThan(0);
    expect(calls.filter(actions=>actions.length===1 && "click" in actions[0]!)).toHaveLength(1);
    expect(log.mock.calls.filter(([s])=>s==="committing")).toHaveLength(1);
  });
it.each(["user","raw","while-typing"])("refuses a pre-existing copy of the current notice (%s)",async fault=>{
  const {run,calls,e,host}=fixture();
  const id=notice(e.event);
  if(fault==="while-typing"){
    const initial=host.read;
    host.read=async()=>calls.some(x=>x.length===2)?snapshot(8,[...originals,"用户消息："+id],id):initial();
  }else host.read=async()=>snapshot(8,[...originals,fault==="raw"?id:"用户消息："+id]);
  await expect(run()).rejects.toThrow("host_submission_unconfirmed");
  expect(calls.filter(actions=>actions.length===1 && "click" in actions[0]!)).toEqual([]);
  if(fault!=="while-typing")expect(calls).toEqual([]);
});

it.each(["user-active","menu","progress","send-parent"])(
  "uses the same final background guard with no history gesture (%s)",async fault=>{
    const {run,host,calls,log}=fixture();
    const read=host.read;
    let typed=false;
    const step=host.steps;
    host.steps=async(...args)=>{
      const result=await step(...args);
      if(args[1].length===2){
        typed=true;
        if(fault==="user-active")host.undisturbed.mockResolvedValue(false);
      }
      return result;
    };
    host.read=async()=>{
      if(!typed)return snapshot(0,originals);
      const view=await read();
      if(fault==="menu")view.elements[4]={role:"AXMenu"};
      if(fault==="progress")view.elements[4]={role:"AXProgressIndicator"};
      if(fault==="send-parent")view.elements.at(-1)!.parent_index=3;
      return view;
    };
    await expect(run()).rejects.toThrow(/host_/);
    expect(calls).toHaveLength(1);
    expect(calls[0]![1]).toHaveProperty("type_text");
    expect(log.mock.calls.map(([name])=>name)).toEqual(["offline"]);
  });

it.each(["重试","Retry","重新发送","Resend"])(
  "does not treat a notice with an unresolved %s control as a confirmed user row",async label=>{
    const {run,host,calls,log}=fixture();
    const step=host.steps;
    host.steps=async(...args)=>{
      const view=await step(...args);
      if(args[1].length===1 && "click" in args[1][0]!){
        view.elements.splice(-1,0,{role:"AXButton",enabled:true,label,element_token:"retry",parent_index:1});
        view.elements.forEach((r,i)=>r.element_index=i);
        view.total_element_count=view.returned_element_count=view.elements.length;
      }
      return view;
    };
    await expect(run()).rejects.toThrow("host_submission_unconfirmed");
    expect(calls.filter(actions=>actions.length===1&&"click" in actions[0]!)).toHaveLength(1);
    expect(JSON.stringify(calls)).not.toContain("retry");
    expect(log.mock.calls.some(([s])=>s==="visible")).toBe(false);
  });
