import {bloodNumber,bloodReal} from "@aimp-relay/protocol";
import {it,expect,vi} from "vitest";
import {once} from "node:events";
import {WebSocketServer,type WebSocket} from "ws";
import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {generateEd25519KeyPair,hostChallenge,validHostEvent, type HostWakeEvent} from "@aimp-relay/protocol";
import {checkedWakeLease,hostEndpoint,reserveNotification,watchHostEvents,type HostWakeLease} from "../src/host-wake.ts";
import {checkComposer,probeNodes,probeMuse,notifyMuse,notice,MuseHost,type MuseBinding} from "../src/muse-host.ts";
import {digest,locked} from "../src/reply-store.ts";
import {noticePair,type NoticePair} from "../src/notice-pin.ts";

const sender="origin@one.aimp.space",recipient="receiver@two.aimp.space";
const event=():HostWakeEvent=>{
  const queued=Date.now()-100;
  return {type:"host.wake",message:"msg_"+queued+"_"+"a".repeat(12),event:"wake_"+"b".repeat(32),sender,recipient,
    queued,issued:queued+20,expires:queued+60_000};
};
const target={pid:400,window_id:500};
const names=["demo-cloud","demo-core"];
const peer=(name:string,id:string)=>({HostName:name,DNSName:name+".example.net",ID:id,UserID:1,
  Online:false,Active:false,LastSeen:new Date(Date.now()-60000).toISOString()});
const mesh={Self:{ID:"host",UserID:1,Online:true},BackendState:"Running",
  Peer:{a:peer(names[0]!,"a"),b:peer(names[1]!,"b")}};
const presence=probeNodes(mesh,names);
const anchors=[sender+" "+recipient,recipient+" "+sender];
const binding:MuseBinding={sender,recipient,nodes:presence.nodes,anchors:anchors.map(digest)};
function view(value=""){
  const elements=[{role:"AXButton",label:"主聊天"},
    ...anchors.map(value=>({role:"AXStaticText",value})),
    {role:"AXTextArea",label:"消息",value,element_token:"composer",enabled:true,element_index:3},
    ...(value?[{role:"AXButton",label:"发送消息",enabled:true,element_token:"submit"}]:[])];
  return {...target,app_name:"Muse",window_title:"Muse",truncated:false,total_element_count:elements.length,
    returned_element_count:elements.length,elements};
}

it("pins an HTTPS origin, signs only the dedicated challenge domain and accepts no arbitrary event bytes",()=>{
  const cfg={sender,recipient,relay:"https://example.test"};
  expect(hostEndpoint(cfg)).toBe("wss://example.test/aimp/v1/host-wakes/"+encodeURIComponent(recipient));
  for(const relay of ["http://example.test","https://secret@example.test","https://example.test/?token","file:///tmp/x"])
    expect(()=>hostEndpoint({...cfg,relay})).toThrow();
  const c="d".repeat(64);
  expect(hostChallenge(recipient,sender,c)).not.toEqual(hostChallenge(sender,recipient,c));
  expect(()=>hostChallenge(recipient,sender,c+"?")).toThrow();
  const e=event();
  expect(validHostEvent(e,recipient,sender)).toBe(true);
  for(const change of [{body:"text"},{type:"message.new"},{message:"x"},{recipient:sender},{event:"wake_!"},
    {issued:e.queued-1},{expires:e.issued},{queued:e.queued-1},{expires:e.queued+121000}])
    expect(validHostEvent({...e,...change},recipient,sender)).toBe(false);
  expect(validHostEvent(e,recipient,sender,e.expires)).toBe(false);
});

it("consumes one event before the provider call, including lost outcomes and process restarts",()=>{
  const dir=mkdtempSync(join(tmpdir(),"aimp-host-"));
  try{
    const e=event();
    expect(reserveNotification(dir,e)).toBe(true);
    expect(reserveNotification(dir,e)).toBe(false);
    expect(reserveNotification(dir,{...e,event:"wake_"+"c".repeat(32)})).toBe(false);
  }finally{rmSync(dir,{recursive:true,force:true});}
});

it("requires both pinned peers offline and refuses ambiguous or stale local presence",()=>{
  expect(presence.offline).toBe(true);
  const replace=(part:object)=>probeNodes({...mesh,Peer:{...mesh.Peer,a:{...mesh.Peer.a,...part}}},names);
  for(const data of [{Online:true},{Active:true},{LastSeen:null},{LastSeen:new Date().toISOString()}])
    expect(replace(data).offline).toBe(false);
  expect(()=>replace({UserID:2})).toThrow();
  expect(()=>probeNodes({...mesh,Self:{...mesh.Self,Online:false}},names)).toThrow();
  expect(()=>probeNodes({...mesh,Peer:{...mesh.Peer,c:mesh.Peer.a}},names)).toThrow();
});

it("requires the bound conversation and an idle composer, never overwrites a draft or changes a window",()=>{
  expect(checkComposer(view(),target,binding)).toBe("composer");
  for(const v of [view("draft"),{...view(),pid:41},{...view(),truncated:true},{...view(),window_title:"Other"}])
    expect(()=>checkComposer(v,target,binding)).toThrow();
  expect(()=>checkComposer(view(),target,{...binding,anchors:["other"]})).toThrow();
  expect(()=>checkComposer(view("unrelated"),target,binding,"expected")).toThrow();
});

it("sends only the constant notice, without executing, fetching or replaying a task",async()=>{
  const e=event(),body=notice(e.event);
  const calls:object[][]=[],states:string[]=[];
  const host={verify:async()=>{},presence:async()=>presence,window:async()=>target,read:async()=>calls.length===2?published(view(),body):view(calls.length===1?body:""),
    steps:async(_t:typeof target,steps:object[])=>{
      calls.push(steps);
      if(calls.length===1)return view(body);
      return published(view(),body);
    }};
  await notifyMuse(binding,e,s=>states.push(s),host);
  expect(states).toEqual(["offline","committing","visible"]);
  expect(calls).toEqual([[{click:{element_token:"composer"}},{type_text:{text:body,element_token:"composer"}}],
    [{click:{element_token:"submit"}}]]);
  expect(body).not.toContain(sender);
  expect(body).not.toContain(e.message);
  calls.length=0;
  await notifyMuse(binding,e,()=>{},{...host,presence:async()=>({...presence,offline:false})});
  expect(calls).toEqual([]);
  await expect(notifyMuse(binding,e,()=>{},{...host,read:async()=>view("my draft")})).rejects.toThrow();
  expect(calls).toEqual([]);
  let sent=0;
  await expect(notifyMuse(binding,e,()=>{},{...host,read:async()=>view(sent===1?body:""),steps:async()=>{
    if(++sent===1)return view(body);
    throw Error("timeout");
  }})).rejects.toThrow("timeout");
  expect(sent).toBe(2);
  let polls=0;
  await expect(notifyMuse(binding,e,()=>{},{...host,presence:async()=>({...presence,offline:++polls<3})})).rejects.toThrow("state_changed");
  expect(calls).toHaveLength(1);
});

const lease=():HostWakeLease=>({
  state:"authorized",sender,recipient,revision:"f".repeat(32),expires:Date.now()+86400_000*29,not_before:Date.now()-2000
});

async function localHost(callback:(ws:WebSocket,attempt:number)=>void) {
  const server=new WebSocketServer({host:"127.0.0.1",port:0});
  await once(server,"listening");
  const address=server.address();
  if(!address||typeof address==="string")throw Error("local test socket unavailable");
  const {privateKeyPkcs8B64}=await generateEd25519KeyPair();
  let attempts=0;
  server.on("connection",ws=>{
    const n=++attempts;
    ws.send(JSON.stringify({type:"host.challenge",challenge:"c".repeat(64)}));
    ws.once("message",()=>callback(ws,n));
  });
  const ac=new AbortController();
  return {
    cfg:{sender,recipient,privateKeyPkcs8B64,relay:"http://127.0.0.1:"+address.port},
    ac,attempts:()=>attempts,
    close:async()=>{
      ac.abort();
      for(const client of server.clients)client.terminate();
      await new Promise<void>(resolve=>server.close(()=>resolve()));
    }
  };
}

it("binds a login listener to a single grant, route and start time",()=>{
  const pin=lease();
  expect(checkedWakeLease(pin,{sender,recipient})).toEqual(pin);
  for(const changes of [{sender:recipient},{recipient:sender},{state:"revoked"},{revision:""},
    {expires:"wrong"},{not_before:pin.expires},{not_before:-1}]){
    expect(()=>checkedWakeLease({...pin,...changes},{sender,recipient})).toThrow("invalid_host_lease");
  }
});

it("reconnects after a broken stream, ignores earlier tasks and stops on revocation",async()=>{
  const pin=lease();
  const accepted=event();
  const past={...accepted,queued:pin.not_before!-10,event:"wake_"+"1".repeat(32),
    message:"msg_"+(pin.not_before!-10)+"_"+"2".repeat(12)};
  const received:string[]=[];
  let connected=0,disconnected=0;
  const server=await localHost((ws,n)=>{
    ws.send(JSON.stringify({type:"host.ready",revision:pin.revision,expires:pin.expires}));
    if(n===1){ws.send(JSON.stringify(past));ws.close(1012);return;}
    ws.send(JSON.stringify(accepted));
    ws.close(4003);
  });
  try{
    await expect(watchHostEvents(server.cfg,{lease:pin,signal:server.ac.signal,ready:()=>connected++,
      disconnected:()=>disconnected++,event:async item=>{received.push(item.event);}})).rejects.toThrow("host_wake_unauthorized");
    expect({connected,disconnected,received}).toEqual({connected:2,disconnected:1,received:[accepted.event]});
  }finally{await server.close();}
},10_000);

it.each(["revision","expires"])("rejects a replacement %s before processing a frame sent with ready",async key=>{
  const pin=lease();
  let calls=0;
  const server=await localHost(ws=>{
    ws.send(JSON.stringify({type:"host.ready",revision:pin.revision,expires:pin.expires,
      [key]:key==="revision"?"1".repeat(32):pin.expires-60_000}));
    ws.send(JSON.stringify(event()));
  });
  try{
    await expect(watchHostEvents(server.cfg,{signal:server.ac.signal,lease:pin,ready:()=>calls++,
      event:async()=>{calls++;}})).rejects.toThrow("host_wake_unauthorized");
    expect(calls).toBe(0); expect(server.attempts()).toBe(1);
  }finally{await server.close();}
});

it("expires without connecting or re-entering reconnect backoff",async()=>{
  const server=await localHost(ws=>ws.close(1012));
  try{
    const watch={signal:server.ac.signal,event:async()=>{throw Error("unexpected")}};
    await watchHostEvents(server.cfg,{...watch,lease:{...lease(),expires:Date.now()-50}});
    expect(server.attempts()).toBe(0);
    await watchHostEvents(server.cfg,{...watch,lease:{...lease(),expires:Date.now()+700}});
    expect(server.attempts()).toBe(1);
  }finally{await server.close();}
});

it("checks that the authorization is live again immediately before submitting the notice",async()=>{
  const ac=new AbortController();
  const e=event();let steps=0;
  const host={verify:async()=>{},presence:async()=>presence,window:async()=>target,read:async()=>view(),
    steps:async()=>{steps++;ac.abort();return view(notice(e.event));}};
  await expect(notifyMuse(binding,e,()=>{},host,ac.signal)).rejects.toThrow("host_state_changed");
  expect(steps).toBe(1);
});

type WindowView=Awaited<ReturnType<MuseHost["read"]>>;
const pinned:NoticePair={pin:"a".repeat(64),events:["wake_"+"c".repeat(32),"wake_"+"d".repeat(32)]};
function recent(value=""):WindowView{
  const rows=[{role:"AXWebArea",element_index:0},{role:"AXButton",label:"主聊天",element_index:1},
    ...pinned.events.map((id,i)=>({role:"AXStaticText",element_index:2+i,parent_index:0,value:"用户消息："+notice(id)})),
    {role:"AXTextArea",label:"消息",value,enabled:true,element_index:4,parent_index:0,element_token:"composer"},
    ...(value?[{role:"AXButton",label:"发送消息",element_token:"submit",enabled:true}]:[])];
  return {...view(),elements:rows,total_element_count:rows.length,returned_element_count:rows.length};
}

it("accepts two exact original user notices only in the open main conversation",async()=>{
  const check=(s:WindowView)=>checkComposer(s,target,binding,undefined,pinned);
  expect(check(recent())).toBe("composer");
  expect(()=>checkComposer(recent(),target,binding)).toThrow();
  expect(()=>check(view())).toThrow();
  expect(()=>check(recent("unfinished"))).toThrow();
  const original=recent().elements[2]!;
  for(const patch of [{value:original.value+" "},{value:original.value!.replace("用户","助手")},
    {value:notice(pinned.events[0])},{value:recent().elements[3]!.value},{parent_index:4},{parent_index:9},
    {role:"AXGroup"},{element_index:5},{element_index:3}]){
    const s=recent();Object.assign(s.elements[2]!,patch);
    expect(()=>check(s)).toThrow();
  }
  for(const s of [addRow(recent(),original),addRow(recent(),{role:"AXButton",label:"主聊天"}),
    addRow(recent(),{role:"AXButton",label:"停止生成"}),addRow(recent(),{role:"AXButton",label:"移除附件"})])
    expect(()=>check(s)).toThrow();
  const host=uiFlow(topic());
  await expect(probeMuse(binding,host.host,false,pinned)).rejects.toThrow();
  await expect(notifyMuse(binding,event(),()=>{},host.host,undefined,false,()=>pinned)).rejects.toThrow();
  expect(host.calls).toHaveLength(0);
});

it("rechecks the two notices and the local proof before the one irreversible click",async()=>{
  const e=event(),body=notice(e.event);
  for(const fault of ["lostRow","revoked","none"]){
    const calls:object[][]=[];
    const host={verify:async()=>{},presence:async()=>presence,window:async()=>target,
      read:async()=>!calls.length?recent():calls.length===2?published(recent(),body):fault==="lostRow"?view(body):recent(body),
      steps:async(_t:typeof target,actions:object[])=>{
        calls.push(actions);
        return calls.length===1?recent(body):published(recent(),body);
      }};
    let checked=0;
    const operation=notifyMuse(binding,e,()=>{},host,undefined,false,()=>{
      if(++checked===3 && fault==="revoked")throw Error("host_notice_proof_unavailable");
      return pinned;
    });
    if(fault==="none"){await operation;expect(calls[1]).toEqual([{click:{element_token:"submit"}}]);}
    else{await expect(operation).rejects.toThrow();expect(calls).toHaveLength(1);}
    expect(checked).toBe(fault==="none"?4:3);
  }
});

it("pins the same two successful and reserved events across restarts, never rotates or crosses a lease",()=>{
  const dir=mkdtempSync(join(tmpdir(),"aimp-pair-"));
  const file=join(dir,"reply-index.sqlite");
  const t=Date.now()-500000,lease:HostWakeLease={state:"authorized",sender,recipient,revision:"a".repeat(32),
    expires:t+800000,not_before:t+30000};
  const rows:object[]=[{state:"listening",at:t,revision:lease.revision,expires:lease.expires}];
  const add=(i:number)=>{
    const id="wake_"+(i+12).toString(16).repeat(32);
    const queued=t+1000+i*140000,issued=queued+100,expires=queued+100000;
    const message="msg_"+queued+"_"+i.toString().repeat(12);
    locked(dir,db=>{
      db.exec("CREATE TABLE IF NOT EXISTS wake_log(event TEXT PRIMARY KEY,message TEXT UNIQUE,at INTEGER NOT NULL)");
      db.prepare("INSERT INTO wake_log VALUES (?,?,?)").run(id,message,issued+1);
    });
    for(const [step,state] of ["issued","offline","committing","visible"].entries())
      rows.push({event:id,message,state,at:issued+1+step,...(step===0?{queued,issued,expires}:{})});
  };
  const log=()=>rows.map(r=>JSON.stringify(r)).join("\n")+"\n";
  try{
    add(0);expect(()=>noticePair(log(),file,lease,"host")).toThrow();add(1);
    const pair=noticePair(log(),file,lease,"host");
    expect(pair.events).toEqual(pinned.events);
    const original=log();
    const records=original.trimEnd().split("\n").map(line=>JSON.parse(line));
    const navigation=records.flatMap(row=>row.state==="offline"
      ? [row,{...row,state:"locating_main"},{...row,state:"main_verified"}] : [row]);
    const encode=(history:object[])=>history.map(row=>JSON.stringify(row)).join("\n")+"\n";
    // Only two real, ordered transitions can document navigation.
    expect(noticePair(encode(navigation),file,lease,"host",pair.pin)).toEqual(pair);
    const joined=original.replace('"offline"','"offline,locating_main,main_verified"');
    const duplicate=original.replace('"state":"offline"','"st\\u0061te":"stopped","state":"offline"');
    const swapped=encode(navigation.map(r=>r.state==="locating_main"?{...r,state:"main_verified"}:r));
    for(const invalid of [joined,duplicate,swapped]) {
      expect(()=>noticePair(invalid,file,lease,"host",pair.pin)).toThrow(/proof_unavailable/);
    }
    add(2);
    expect(noticePair(log(),file,lease,"host",pair.pin)).toEqual(pair);
    expect(noticePair(log(),file,lease,"host").pin).not.toBe(pair.pin);
    expect(()=>noticePair(log(),file,lease,"other",pair.pin)).toThrow();
    for(const change of [{revision:"f".repeat(32)},{expires:t},{recipient:sender},{not_before:t}])
      expect(()=>noticePair(log(),file,{...lease,...change},"host",pair.pin)).toThrow();
    for(const text of [original.replace("committing","stopped"),original.replace("listening","disconnected"),
      original.replace("offline","other"),original.replace("msg_","x_"),original.trim(),original+original])
      expect(()=>noticePair(text,file,lease,"host",pair.pin)).toThrow();
    locked(dir,db=>db.prepare("DELETE FROM wake_log WHERE event=?").run(pair.events[0]));
    expect(()=>noticePair(log(),file,lease,"host",pair.pin)).toThrow();
  }finally{rmSync(dir,{recursive:true,force:true});}
});
function topic(text=""):WindowView{
  const elements=[
    {role:"AXButton",label:"主聊天",enabled:true,selected:false,element_token:"main"},
    {role:"AXTextArea",label:"Message in topic",enabled:true,element_token:"other",value:text},
  ];
  return {...view(),elements,total_element_count:elements.length,returned_element_count:elements.length};
}

function published(s:WindowView,body:string):WindowView{
  const input=s.elements.find(r=>r.role==="AXTextArea")!;
  const n=input.element_index!;
  s.elements.splice(n,0,{role:"AXStaticText",parent_index:input.parent_index,element_index:n,value:"用户消息："+body});
  input.element_index=n+1;
  s.total_element_count++;s.returned_element_count++;
  return s;
}

function addRow(s:WindowView,row:WindowView["elements"][number]):WindowView{
  const elements=s.elements.concat(row);
  return {...s,elements,total_element_count:elements.length,returned_element_count:elements.length};
}

function uiFlow(first:WindowView,after:WindowView=view()){
  const calls:object[][]=[];
  const e=event();
  const body=notice(e.event);
  const states:string[]=[];
  let current=first;
  const read=vi.fn(async()=>current);
  const host={verify:async()=>{},presence:async()=>presence,window:async()=>target,read,
    steps:async(_t:typeof target,steps:object[])=>{
      calls.push(steps);
      if(JSON.stringify(steps)===JSON.stringify([{click:{element_token:"main"}}]))current=after;
      else current=steps.length===2?view(body):published(view(),body);
      return current;
    }};
  return {host,calls,states,e,log:(s:string)=>{states.push(s);}};
}

it("reads a long complete window including its trailing composer and keeps every action background-only",async()=>{
  const v:WindowView=view();
  for(let i=0;i<1400;i++)v.elements.unshift({role:"AXStaticText",value:"past entry"});
  v.total_element_count=v.returned_element_count=v.elements.length;
  const host=new MuseHost();
  const invoke=vi.spyOn(host as unknown as {call:(method:string,args:object)=>Promise<unknown>},"call")
    .mockResolvedValueOnce(v).mockResolvedValueOnce({ok:true,observation:{ok:true,state:v}});
  expect(checkComposer(await host.read(target),target,binding)).toBe("composer");
  expect(checkComposer(await host.steps(target,[]),target,binding)).toBe("composer");
  const options={max_elements:6000,include_screenshot:false,since:null};
  expect(invoke).toHaveBeenNthCalledWith(1,"get_window_state",expect.objectContaining(options));
  expect(invoke).toHaveBeenNthCalledWith(2,"run_steps",expect.objectContaining({
    delivery_mode:"background",foreground_fallback:false,observe:expect.objectContaining(options)}));
  expect(()=>checkComposer({...v,truncated:true},target,binding)).toThrow("host_window_changed");
  expect(()=>checkComposer({...v,returned_element_count:1},target,binding)).toThrow("host_window_changed");
});

it("never inspects the desktop for an online recipient or indeterminate mesh",async()=>{
  for(const flag of [{Online:true},{Active:true},{LastSeen:"missing"},{LastSeen:new Date(Date.now()+900_000).toISOString()}]){
    const {host,log,e,calls,states}=uiFlow(topic());
    host.presence=async()=>probeNodes({...mesh,Peer:{...mesh.Peer,a:{...mesh.Peer.a,...flag}}},names);
    host.window=async()=>{throw Error("unexpected window probe");};
    await notifyMuse(binding,e,log,host,undefined,true);
    expect(calls).toEqual([]);
    expect(states).toEqual(["online_or_uncertain"]);
    expect(host.read).not.toHaveBeenCalled();
  }
});

it("allows a single verified main-chat selection only on opt-in, never during a passive check",async()=>{
  const {host,calls,states,e,log}=uiFlow(topic());
  await expect(notifyMuse(binding,e,log,host)).rejects.toThrow("host_conversation_changed");
  expect((await probeMuse(binding,host,true)).needsMain).toBe(true);
  expect(calls).toHaveLength(0);
  states.length=0;
  await notifyMuse(binding,e,log,host,undefined,true);
  expect(calls).toEqual([[{click:{element_token:"main"}}],
    [{click:{element_token:"composer"}},{type_text:{text:notice(e.event),element_token:"composer"}}],
    [{click:{element_token:"submit"}}]]);
  expect(states).toEqual(["offline","locating_main","main_verified","committing","visible"]);
});

it("never navigates with a draft, ambiguous control, attachment, generation, or unidentified composer",async()=>{
  const selected=topic();selected.elements[0]!.selected=true;
  const other=topic();other.elements[1]!.label="Search";
  const disabled=topic();disabled.elements[0]!.enabled=false;
  const none=topic();delete none.elements[0]!.element_token;
  for(const first of [topic("don't touch"),selected,other,disabled,none,
    {...topic(),truncated:true},{...topic(),pid:5},
    addRow(topic(),topic().elements[0]!),addRow(topic(),topic().elements[1]!),
    addRow(topic(),{role:"AXSheet"}),addRow(topic(),{role:"AXButton",label:"移除附件"}),
    addRow(topic(),{role:"AXButton",label:"Cancel upload"}),
    addRow(topic(),{role:"AXButton",label:"停止生成"}),
    addRow(topic(),{role:"AXButton",label:"Send",enabled:true})]){
    const {host,log,e,calls}=uiFlow(first);
    await expect(notifyMuse(binding,e,log,host,undefined,true)).rejects.toThrow();
    expect(calls).toHaveLength(0);
  }
});

it("uses the actual placeholder child to distinguish an idle topic from a matching draft",async()=>{
  const topicView=topic("Message in topic");
  const input=topicView.elements[1]!;
  input.placeholder=input.value; input.element_index=18;
  const placeholder={role:"AXStaticText",value:input.placeholder,parent_index:18};
  for (const v of [topicView,addRow(topicView,{...placeholder,parent_index:17})]){
    const {host,calls,e,log}=uiFlow(v);
    await expect(notifyMuse(binding,e,log,host,undefined,true)).rejects.toThrow("host_draft_present");
    expect(calls).toHaveLength(0);
  }
  const {host,calls,e,log}=uiFlow(addRow(topicView,placeholder));
  await notifyMuse(binding,e,log,host,undefined,true);
  expect(calls).toHaveLength(3);
});

it("re-reads the selected main chat and the final composer after presence checks",async()=>{
  const first=uiFlow(topic());
  first.host.read.mockResolvedValueOnce(topic()).mockResolvedValueOnce(view("new draft"));
  await expect(notifyMuse(binding,first.e,first.log,first.host,undefined,true)).rejects.toThrow("host_draft_present");
  expect(first.calls).toEqual([[{click:{element_token:"main"}}]]);
  for (const change of ["draft","conversation","attachment","disabled","ambiguous","missing-token"]){
    const {host,calls,e,log,states}=uiFlow(view());
    const final:WindowView=view(notice(e.event));
    const button=final.elements.at(-1)!;
    if(change==="disabled")button.enabled=false;
    if(change==="missing-token")delete button.element_token;
    const observed=change==="draft"?view("user draft"):change==="conversation"?topic():
      change==="attachment"?addRow(final,{role:"AXButton",label:"Remove file"}):
      change==="ambiguous"?addRow(final,button):final;
    host.read.mockResolvedValueOnce(view()).mockResolvedValueOnce(observed);
    await expect(notifyMuse(binding,e,log,host)).rejects.toThrow();
    expect(calls).toHaveLength(1);
    expect(states).toEqual(["offline"]);
  }
});

it("waits for a delayed render without repeating the main click, then uses only fresh controls",async()=>{
  const {host,calls,e,log}=uiFlow(topic(),topic());
  const ready:WindowView=view();
  ready.elements.at(-1)!.element_token="new-input";
  const final:WindowView=view(notice(e.event));
  final.elements.at(-1)!.element_token="new-send";
  host.read.mockResolvedValueOnce(topic()).mockResolvedValueOnce(view()).mockResolvedValueOnce(ready)
    .mockResolvedValueOnce(final);
  await notifyMuse(binding,e,log,host,undefined,true);
  expect(calls).toEqual([[{click:{element_token:"main"}}],
    [{click:{element_token:"new-input"}},{type_text:{element_token:"new-input",text:notice(e.event)}}],
    [{click:{element_token:"new-send"}}]]);
});

it("stops after selection if the main window, destination anchors, lease or idle composer changed",async()=>{
  for(const after of [view("draft"),{...view(),window_id:400},addRow(view(),{role:"AXDialog"})]){
    const {host,log,e,calls}=uiFlow(topic(),after);
    await expect(notifyMuse(binding,e,log,host,undefined,true)).rejects.toThrow();
    expect(calls).toHaveLength(1);
  }
  const flow=uiFlow(topic(),topic());
  const ac=new AbortController();
  const act=flow.host.steps;
  flow.host.steps=async(...args)=>{ac.abort();return act(...args);};
  await expect(notifyMuse(binding,flow.e,flow.log,flow.host,ac.signal,true)).rejects.toThrow("host_state_changed");
  expect(flow.calls).toEqual([[{click:{element_token:"main"}}]]);
  const missing=uiFlow(topic(),topic());
  missing.host.read.mockResolvedValueOnce(topic()).mockResolvedValue({...view(),truncated:true});
  await expect(notifyMuse(binding,missing.e,missing.log,missing.host,undefined,true)).rejects.toThrow("host_window_changed");
  expect(missing.calls).toHaveLength(1);
});

it("confirms a bounded clock skew by continuous local observation of the same two inactive peers",async()=>{
  vi.useFakeTimers();
  try{
    const newer={...mesh,Peer:{...mesh.Peer,a:{...mesh.Peer.a,LastSeen:new Date(Date.now()+240_000).toISOString()}}};
    const probe=()=>probeNodes(newer,names);
    const {host,calls,log,e}=uiFlow(view());
    host.presence=async()=>probe();
    const work=notifyMuse(binding,e,log,host);
    await vi.advanceTimersByTimeAsync(29_999);
    expect(host.read).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    await work;
    expect(calls).toHaveLength(2);
    for (const change of [{Active:true},{Online:true},{LastSeen:new Date().toISOString()}]){
      const flow=uiFlow(topic());
      let count=0;
      flow.host.presence=async()=>++count===3?probeNodes({...newer,Peer:{...newer.Peer,b:{...newer.Peer.b,...change}}},names):probe();
      const run=notifyMuse(binding,flow.e,flow.log,flow.host,undefined,true);
      await vi.advanceTimersByTimeAsync(31_000);
      await run;
      expect(flow.calls).toHaveLength(0);
      expect(flow.host.read).not.toHaveBeenCalled();
    }
  }finally{vi.useRealTimers();}
});

function pinnedTopic(){
  const e=event(),body=notice(e.event),calls:object[][]=[],states:string[]=[];
  let screen=topic();
  const host={verify:async()=>{},presence:async()=>presence,window:async()=>target,read:async()=>screen,
    steps:async(_target:typeof target,steps:object[])=>{
      calls.push(steps);
      if(calls.length===1)screen=recent();
      else if(calls.length===2)screen=recent(body);
      else screen=published(recent(),body);
      return screen;
    }};
  return {e,calls,states,host,log:(state:string)=>{states.push(state);}};
}

it("only reports needs_main on check and submits once after navigating with a pinned pair",async()=>{
  const {host,calls,e,states,log}=pinnedTopic();
  const proof=vi.fn(()=>pinned);
  expect((await probeMuse(binding,host,true,pinned)).needsMain).toBe(true);
  expect(calls).toEqual([]);
  await notifyMuse(binding,e,log,host,undefined,true,proof);
  expect(calls).toEqual([[{click:{element_token:"main"}}],
    [{click:{element_token:"composer"}},{type_text:{element_token:"composer",text:notice(e.event)}}],
    [{click:{element_token:"submit"}}]]);
  expect(proof).toHaveBeenCalledTimes(6); // includes final observation
  expect(states).toEqual(["offline","locating_main","main_verified","committing","visible"]);
});

it("does not navigate from an already verified main chat when navigation is permitted",async()=>{
  const {host,calls,e,states,log}=pinnedTopic();
  let screen=recent();
  host.read=async()=>screen;
  host.steps=async(_target,steps)=>{
    calls.push(steps);
    screen=calls.length===1?recent(notice(e.event)):
      published(recent(),notice(e.event));
    return screen;
  };
  expect((await probeMuse(binding,host,true,pinned)).needsMain).toBe(false);
  expect(calls).toEqual([]);
  await notifyMuse(binding,e,log,host,undefined,true,()=>pinned);
  expect(calls).toEqual([[{click:{element_token:"composer"}},
    {type_text:{element_token:"composer",text:notice(e.event)}}],[{click:{element_token:"submit"}}]]);
  expect(states).toEqual(["offline","committing","visible"]);
});

it("does not replace a hidden pinned notice with newer notices in the main chat",async()=>{
  const {host,calls,e,log}=pinnedTopic();
  const screen=recent();
  screen.elements[2]!.value="用户消息："+notice("wake_"+"e".repeat(32));
  const newer=["f","a"].map((hex,i)=>({role:"AXStaticText",parent_index:0,element_index:4+i,
    value:"用户消息："+notice("wake_"+hex.repeat(32))}));
  screen.elements[4]!.element_index=6;
  screen.elements.splice(4,0,...newer);
  screen.total_element_count=screen.returned_element_count=screen.elements.length;
  host.read=async()=>screen;
  await expect(probeMuse(binding,host,true,pinned)).rejects.toThrow("host_conversation_changed");
  await expect(notifyMuse(binding,e,log,host,undefined,true,()=>pinned)).rejects.toThrow("host_conversation_changed");
  expect(calls).toEqual([]);
});

it.each([1,2,3,4,5])("never resumes a revoked pinned navigation at proof check %i",async fault=>{
  const {host,calls,e,log}=pinnedTopic();
  let checks=0;
  await expect(notifyMuse(binding,e,log,host,undefined,true,()=>{
    if(++checks===fault)throw Error("host_notice_proof_unavailable");
    return pinned;
  })).rejects.toThrow("host_notice_proof_unavailable");
  expect(calls).toHaveLength(fault===1?0:fault<=3?1:2);
});

it("does not accept the old conversation anchors instead of both notices after selection or typing",async()=>{
  for(const fault of ["render","selected","before send"]){
    const {host,calls,e,log}=pinnedTopic();
    const read=host.read,step=host.steps;
    if(fault==="render"){
      host.steps=async(t,s)=>{await step(t,s);return view();};
      // No further valid rows are loaded. Stop at the first truncated view.
      host.read=async()=>calls.length?{...view(),truncated:true}:read();
    }else{
      host.read=async()=>calls.length===(fault==="selected"?1:2)?
        view(fault==="selected"?"":notice(e.event)):read();
    }
    await expect(notifyMuse(binding,e,log,host,undefined,true,()=>pinned)).rejects.toThrow(/host_(conversation|window)_changed/);
    expect(calls).toHaveLength(fault==="before send"?2:1);
  }
});

it("requires an idle topic, a unique main control and offline nodes even with a valid notice pin",async()=>{
  for(const first of [topic("draft"),addRow(topic(),{role:"AXButton",label:"移除附件"}),
    addRow(topic(),{role:"AXButton",label:"Main chat",enabled:true}),addRow(topic(),{role:"AXButton",label:"停止生成"})]){
    const {host,calls,e,log}=pinnedTopic();
    host.read=async()=>first;
    await expect(probeMuse(binding,host,true,pinned)).rejects.toThrow();
    await expect(notifyMuse(binding,e,log,host,undefined,true,()=>pinned)).rejects.toThrow();
    expect(calls).toEqual([]);
  }
  const {host,calls,e,log,states}=pinnedTopic();
  await notifyMuse(binding,e,log,{...host,presence:async()=>({...presence,offline:false,observe:false})},
    undefined,true,()=>pinned);
  expect(calls).toEqual([]);
  expect(states).toEqual(["online_or_uncertain"]);
});

it("accepts the exact Muse unread badge only in the unique sidebar slot",async()=>{
  const {host,calls,e,log}=pinnedTopic();
  const screen=topic();
  const main=screen.elements[0]!;
  Object.assign(main,{label:"主聊天 未读更新",parent_index:0});
  const options={role:"AXPopUpButton",parent_index:0,label:"旁聊选项"};
  screen.elements.unshift({role:"AXWebArea",element_index:0},options);
  screen.total_element_count=screen.returned_element_count=screen.elements.length;
  const read=host.read;
  host.read=async()=>calls.length?read():screen;
  for(const bad of [{label:"主聊天 未读更新 1"},{label:"主聊天 未读更新 "},{parent_index:1}]){
    const saved={...main};
    Object.assign(main,bad);
    await expect(probeMuse(binding,host,true,pinned)).rejects.toThrow();
    Object.assign(main,saved);
  }
  options.label="话题菜单";
  await expect(probeMuse(binding,host,true,pinned)).rejects.toThrow();
  options.label="旁聊选项";
  await expect(probeMuse(binding,{...host,read:async()=>addRow(screen,{role:"AXButton",label:"主聊天"})},
    true,pinned)).rejects.toThrow();
  expect((await probeMuse(binding,host,true,pinned)).needsMain).toBe(true);
  expect(calls).toHaveLength(0);
  await notifyMuse(binding,e,log,host,undefined,true,()=>pinned);
  expect(calls).toHaveLength(3);
  expect(calls[0]).toEqual([{click:{element_token:"main"}}]);
});

it("retains only the two pinned receipts past deduplication, bounded by the maximum lease",()=>{
  const dir=mkdtempSync(join(tmpdir(),"aimp-wake-window-"));
  try{
    const day=86400000;
    const pair=["wake_"+"3".repeat(32),"wake_"+"4".repeat(32)] as const;
    locked(dir,db=>{
      db.exec("CREATE TABLE wake_log(event TEXT PRIMARY KEY,message TEXT UNIQUE,at INTEGER NOT NULL)");
      [pair[0],pair[1],"expired","recent"].forEach((id,i)=>{
        db.prepare("INSERT INTO wake_log VALUES (?,?,?)").run(id,"msg"+i,Date.now()-[29,8,8,6][i]!*day);
      });
    });
    const e=event();
    expect(reserveNotification(dir,e,pair)).toBe(true);
    const kept=()=>locked(dir,db=>db.prepare("SELECT event FROM wake_log").all().map(r=>r.event).sort());
    expect(kept()).toEqual([...pair,"recent",e.event].sort());
    locked(dir,db=>db.prepare("UPDATE wake_log SET at=? WHERE event=?").run(Date.now()-31*day,pair[0]));
    expect(reserveNotification(dir,e,pair)).toBe(false);
    expect(kept()).toEqual([pair[1],"recent",e.event].sort());
    expect(reserveNotification(dir,e)).toBe(false);
    expect(kept()).toEqual(["recent",e.event].sort());
  }finally{rmSync(dir,{recursive:true,force:true});}
});

it.each(["duplicate","payload","wrong_phase","duplicate_event","outlives_grant"])(
  "does not expose a wake callback on an invalid %s control frame",async variant=>{
    const pin=lease();
    if(variant==="outlives_grant")pin.expires=Date.now()+20_000;
    let callbacks=0;
    const server=await localHost(ws=>{
      const ready=JSON.stringify({type:"host.ready",revision:pin.revision,expires:pin.expires});
      if(variant==="duplicate")ws.send(ready.replace("{",'{\"revision\":\"stale\",'));
      else if(variant==="payload")ws.send(ready.replace("{",'{\"body\":\"not a control field\",'));
      else if(variant==="wrong_phase")ws.send(JSON.stringify(event()));
      else ws.send(ready);
      const frame=JSON.stringify(event());
      ws.send(variant==="duplicate_event"?frame.replace("{",'{\"type\":\"other\",'):frame);
      ws.close(4003);
    });
    try{
      await expect(watchHostEvents(server.cfg,{signal:server.ac.signal,lease:pin,event:async()=>{callbacks++;}}))
        .rejects.toThrow("host_wake_unauthorized");
      expect(callbacks).toBe(0);
      expect(server.attempts()).toBe(1);
    }finally{await server.close()}
  });

it("validates the exact wake reply, revision, route and deadline before recording authority",()=>{
  const receipt={state:"authorized",sender,recipient,expires:5000,revision:"a".repeat(32)};
  const check=(raw:string,verb="authorize")=>bloodNumber("wake_receipt",raw,verb,sender,recipient,5000n);
  const valid=JSON.stringify(receipt);
  expect(check(valid)).toBe(1);
  expect(check(valid.replace('"sender"', '"sen\\u0064er":"other","sender"'))).toBe(0);
  for(const override of [{state:"revoked"},{sender:recipient},{expires:5001},{revision:"other"},{message:"extra"}]){
    expect(check(JSON.stringify({...receipt,...override}))).toBe(0);
  }
  expect(check('{"state":"revoked"}',"revoke")).toBe(2);
  expect(check('{"state":"revoked","other":true}',"revoke")).toBe(0);
  expect(bloodNumber("wake_grant","same-account","self",1)).toBe(1);
  expect(bloodNumber("wake_grant",receipt.revision,"link:"+receipt.revision,1)).toBe(1);
  expect(bloodNumber("wake_grant",receipt.revision,"link:"+receipt.revision,0)).toBe(0);
  expect(bloodNumber("wake_grant","bad","link:bad",1)).toBe(0);
});

it("keeps long leases within the timer range and caps reconnect delay",()=>{
  const delay=(mode:number,t:number)=>bloodNumber("wake_timer",mode,bloodReal(t));
  expect([-1,0,1,500,86400000,30*86400000].map(t=>delay(0,t))).toEqual([0,0,1,500,86400000,86400000]);
  expect([0,1000,2000,4000,8000,16000,32000,60000].map(t=>delay(1,t))).toEqual([1000,2000,4000,8000,16000,32000,60000,60000]);
});

it("requires a typed live local identity and two distinct remote node identities",()=>{
  for(const local of [{Online:"false"},{ID:33},{UserID:"1"},{ID:" "},{UserID:-1},{UserID:0.1}]){
    const bad={...mesh,Self:{...mesh.Self,...local},Peer:{
      a:{...mesh.Peer.a,UserID:local.UserID??1},b:{...mesh.Peer.b,UserID:local.UserID??1},
    }};
    expect(()=>probeNodes(bad as any,names)).toThrow("host_presence_unavailable");
  }
  for(const part of [{ID:"host"},{ID:35},{ID:" "},{DNSName:7},{LastSeen:2024}]){
    const bad={...mesh,Peer:{...mesh.Peer,a:{...mesh.Peer.a,...part}}};
    expect(()=>probeNodes(bad as any,names)).toThrow("host_presence_unavailable");
  }
  expect(()=>probeNodes({...mesh,Peer:{...mesh.Peer,b:{...mesh.Peer.b,ID:"a"}}},names)).toThrow("invalid_node_pair");
});

it("does not infer continuous idleness across a wall-clock jump while observing the VM",async()=>{
  vi.useFakeTimers();
  try{
    const skewed={...mesh,Peer:{...mesh.Peer,a:{...mesh.Peer.a,LastSeen:new Date(Date.now()+240_000).toISOString()}}};
    const flow=uiFlow(view());
    flow.host.presence=async()=>probeNodes(skewed,names);
    const work=notifyMuse(binding,flow.e,flow.log,flow.host);
    await vi.advanceTimersByTimeAsync(3000);
    vi.setSystemTime(Date.now()+15000);
    await vi.advanceTimersByTimeAsync(30_000);
    await work;
    expect(flow.host.read).not.toHaveBeenCalled();
    expect(flow.calls).toHaveLength(0);
  }finally{vi.useRealTimers();}
});

it("keeps the original host event fixed through the offline probes",async()=>{
  const flow=uiFlow(view());
  flow.host.presence=async()=>{flow.e.event="wake_"+"c".repeat(32);return presence;};
  await expect(notifyMuse(binding,flow.e,flow.log,flow.host)).rejects.toThrow("host_state_changed");
  expect(flow.calls).toHaveLength(0);
});

it("only interpolates a canonical wake ID into the authorized text",()=>{
  const id="wake_"+"d".repeat(32);
  expect(notice(id)).toBe("AIMP 唤醒通知 "+id+"。请确认云虚拟机已就绪，仅回显通知编号和本次系统 boot_id 前 8 位。不要手动收件、启动服务、处理或转发任务。");
  for(const bad of [id+" ",id+"\n",id.slice(0,-1),id.toUpperCase(),id+"a","",id.replace("d","某")])expect(()=>notice(bad)).toThrow("invalid_host_event");
});
