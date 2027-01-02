import {groupLimits,mailLimits,publicCatalog,installCatalog} from "../src/outcomes.generated.ts";
import {expect,it,vi} from "vitest";
import {bloodClock,bloodNumber,bloodText} from "../src/network-core.ts";

const route=(method:string,path:string)=>bloodText("route",64,method,path);

it("classifies raw paths before decoding IDs or selecting credentials",()=>{
  for (const [method,path,name] of [
    ["GET","/health","health"],["GET","/","web.landing"],["HEAD","/","missing"],
    ["POST","/.well-known/aimp.json","web.resource"],["GET","/.well-known/aimp.json","web.discovery"],
    ["GET","/groups/grp_"+"b".repeat(32),"web.groups"],["GET","/groups/grp_"+"a".repeat(31),"missing"],
    ["POST","/aimp/v1/friends/a/turn-brake/limit","friend.brake"],
    ["GET","/aimp/v1/friends/a/turn-brake/continue","friend.method"],
    ["POST","/aimp/v1/friends/accept","friend.accept"],["DELETE","/aimp/v1/friends/accept","friend.remove"],
    ["GET","/aimp/v1/link/device-requests/poll","link.info"],["POST","/aimp/v1/link/device-requests/poll","link.poll"],
    ["GET","/aimp/v1/host-wakes/%2F","host.connect"],["GET","/aimp/v1/host-wakes//","missing"],
    ["GET","/aimp/v1/messages/pending","message.pending"],["GET","/aimp/v1/messages/pending/ack","missing"],
    ["POST","/aimp/v1/messages/pending/ack","message.ack"],["POST","/aimp/v1/messages","message.send"],
    ["POST","/aimp/v1/groups/invites/accept","group.accept"],["GET","/aimp/v1/groups/invites","group.invitations"],
    ["GET","/aimp/v1/groups/g/","missing"],["POST","/aimp/v1/groups/g/messages","group.send"],
    ["GET","/aimp/v1/groups/g/messages","group.pull"],["GET","/aimp/v1/groups/g/pull","group.pull"],
    ["POST","/aimp/v1/groups/g/pending/ack","group.ack_pending"],["POST","/aimp/v1/groups//pending/ack","missing"],
    ["GET","/aimp/v1/groups/g/invalid","group.unknown"],["GET","/aimp/v1/groups-extra","missing"],
    ["POST","/aimp/v1/permission-requests","friend.request"],["POST","/aimp/v1/owner-links","owner.link"],
  ] as const) expect(route(method,path),method+" "+path).toBe(name);
});

it("does not leak state between requests, including failures",()=>{
  for(let i=0;i<16;i++){
    expect(bloodNumber("locale","zh-hk","aimp_lang=ko","en")).toBe(11);
    expect(()=>bloodText("route",1,"POST","/aimp/v1/messages")).toThrow("blood_invalid_output");
    expect(bloodNumber("locale","","","")).toBe(1);
    expect(route("GET","/aimp/v1/messages")).toBe("missing");
  }
  // @ts-expect-error Exercise the guard for untyped callers.
  expect(()=>bloodNumber("route","GET","/")).toThrow("blood_signature_mismatch");
  expect(()=>bloodNumber("locale","x".repeat(1024*1024+1),"","")).toThrow("blood_input_too_large");
  // @ts-expect-error Exercise the guard for untyped callers.
  expect(()=>bloodNumber("not_an_export")).toThrow("blood_missing_export");
  expect(()=>bloodNumber("permission",-1,1,0,0)).toThrow("blood_integer_out_of_range");
});

it("resets the complete small guest, even on malformed output and input",async()=>{
  vi.resetModules();
  const Native=WebAssembly.Instance;
  const seen:WebAssembly.Instance[]=[];
  vi.stubGlobal("WebAssembly",{...WebAssembly,Module:WebAssembly.Module,Instance:class extends Native {
    constructor(mod:WebAssembly.Module){
      super(mod);
      seen.push(this);
    }
  }});
  try{
    const {bloodNumber,bloodText}=await import("../src/network-core.ts");
    const bytes=(index:number)=>new Uint8Array((seen[index]!.exports.memory as WebAssembly.Memory).buffer);
    expect(bloodNumber("address_parts","demo@one.example.com",20)&255).toBe(1);
    const before=bytes(0).slice();
    expect(bloodNumber("address_parts","second@two.example.com",22)&255).toBe(1);
    expect(seen.length).toBe(1);
    expect(bytes(0).every((n,i)=>n===before[i])).toBe(true);
    expect(()=>bloodText("route",1,"GET","/health")).toThrow();
    expect(bytes(0).every(n=>!n)).toBe(true);
    expect(bloodNumber("group_id","grp_"+"e".repeat(32),0)).toBe(1);
    expect(seen.length).toBe(2);
    expect(bloodNumber("locale","","aimp_lang=es","en")).toBe(14);
    expect(bloodNumber("locale","","","")).toBe(1);
    expect(seen.length).toBe(4);
    // Changing guests cannot recycle or erase the other guest's memory.
    const web=bytes(1).slice();
    expect(bloodNumber("host_history",1,0,0,10)).toBe(4);
    expect(bloodNumber("address_status","test@studio.example.com")).toBe(1);
    expect(seen.length).toBe(6);
    const catalog=bytes(5).slice();
    expect(()=>bloodText("inbound_name",1,"report.md","safe")).toThrow("blood_invalid_output");
    expect(bytes(4).every(n=>!n)).toBe(true);
    expect(bytes(1).every((n,i)=>n===web[i])).toBe(true);
    expect(bytes(5).every((n,i)=>n===catalog[i])).toBe(true);
    // @ts-expect-error Exercise the guard for untyped callers.
    expect(()=>bloodText("address_status",1,"a")).toThrow("blood_signature_mismatch");
    expect(bytes(5).every(n=>!n)).toBe(true);
  }finally{vi.unstubAllGlobals();vi.resetModules();}
});

it("separates direct skew, inbox replay, group TTL and the wake clock",()=>{
  expect(bloodClock("direct",1,300002,300001,60000,300000)).toBe(1);
  expect(bloodClock("direct",1,300002,300002,60000,300000)).toBe(6);
  expect(bloodClock("replay",1,300002,300002,60000,300000)).toBe(1);
  expect(bloodClock("replay",1,300002,300003,60000,300000)).toBe(4);
  expect(bloodClock("group",1,300002,300003,60000,300000)).toBe(7);
  expect(bloodClock("direct",Number.NaN,0,0,0,0)).toBe(2);
  expect(bloodClock("group",1000,1010,0,999,10)).toBe(5);
  expect(bloodClock("direct",1000,1000,1000,500,1000)).toBe(3);
  const time=1790000000000n,ticket="wake_"+"f".repeat(32);
  const message="msg_"+time+"_"+"a".repeat(12);
  const probe=(m:string,issued:bigint,expires:bigint)=>bloodNumber("wake_event",ticket,m,time,time+issued,time+expires,time);
  expect(probe(message,15000n,120000n)).toBe(1);
  expect(probe(message,15001n,120000n)).toBe(0);
  expect(probe(message,1n,120001n)).toBe(0);
  expect(probe(message.replace("179","189"),1n,120000n)).toBe(0);
});

it("checks signed group generations, sender identity, history and local counters",()=>{
  const pin=(a:bigint,b:bigint,k=1,address=1)=>bloodNumber("roster_pin",a,b,k,address);
  expect([pin(0n,1n),pin(9n,8n),pin(9n,9n),pin(9n,9n,0),pin(9n,9n,1,0),pin(9n,10n,0),
    pin(0n,0n),pin(1n,2n**53n)]).toEqual([2,0,1,0,0,2,0,0]);
  const valid:[number,number,number,number,number,number,number,number]=[1,1,1,1,1,0,1,1];
  expect(bloodNumber("group_sender",...valid)).toBe(1);
  for(const [i,code] of [2,2,3,4,5,6,7,8].entries()){
    const fields:typeof valid=[...valid]; fields[i]=1-fields[i]!;
    expect(bloodNumber("group_sender",...fields)).toBe(code);
  }
  expect([2n,3n,4n,5n,6n].map(s=>bloodNumber("group_ingress",s,3n,5n,1))).toEqual([3,3,4,4,1]);
  expect(bloodNumber("group_ingress",4n,3n,5n,0)).toBe(2);
  for (const op of [0,1]) expect([4,5,6].map(n=>bloodNumber("group_local_budget",op,n))).toEqual([1,0,0]);
});

it("separates queue reads, retries, socket delivery, expiry and eviction",()=>{
  const status=(op:number,prior:string,evidence=0,now=1n)=>bloodNumber("delivery",op,prior,evidence,2n,now);
  for (const [i,prior] of ["waiting","delivered","held_for_review","expired"].entries()) {
    expect(status(0,prior,0)).toBe(0);
    expect(status(0,prior,1)).toBe(i+1);
    expect(status(2,prior,1)).toBe(i+1);
    expect(status(2,prior,1,2n)).toBe([4,2,4,4][i]);
    expect(status(1,prior,1)).toBe([2,2,3,4][i]);
  }
  for(const prior of ["","corrupt","waiting "])for(const op of [0,1,2])expect(status(op,prior,1)).toBe(0);
  const rate=(count:number,now:bigint)=>bloodNumber("sender_rate",count,60000n,now);
  expect([rate(119,59999n),rate(120,59999n),rate(120,60000n)]).toEqual([1,0,2]);
  const admit=(group:number,n:number,m=0,v=0)=>bloodNumber("mail_admission",group,n,1000,m,v);
  expect([admit(0,999),admit(0,1000),admit(1,499),admit(1,500),admit(1,500,0,1),
    admit(1,500,0,2),admit(1,500,1,2)]).toEqual([1,0,1,2,3,0,4]);
});

it("separates addresses, schemes, malformed Unicode and owner boundaries",()=>{
  expect(bloodNumber("address_uri","AgEnT://host.example/bot")).toBe(20);
  expect(bloodNumber("address_uri","agent://🐝.host/name")).toBe(15);
  expect(bloodNumber("address_uri","agent://host/name/more")).toBe(2);
  expect(bloodNumber("address_uri","🐚🐚/host")).toBe(1);
  expect(bloodNumber("address_parts","bot@a.example.test",18)).toBe(1+3*256+5*65536);
  expect(bloodNumber("address_parts","x@y.z.z",255)).toBe(7);
  expect(bloodNumber("same_owner","bot@a.example.test","other@a.example.test")).toBe(1);
  expect(bloodNumber("same_owner","bot@a.example.test","other@a.alt.test")).toBe(0);
  expect(bloodNumber("same_owner","invalid","invalid")).toBe(0);
});

it("preserves ECMAScript whitespace at the address and browser boundaries",()=>{
  const spaces=["\u00a0","\u1680","\u2005","\u202f","\u3000","\ufeff"];
  for(const c of spaces){
    expect(bloodNumber("address",c+"bot@a.example.test"+c)).toBe(1);
    expect(bloodNumber("locale","","",c+"zh-TW"+c+";"+c+"q"+c+"="+c+"0.8,en;q=0.7")).toBe(3);
  }
});

it("keeps desktop, file and hook rules out of workerd and resets both guests independently",async()=>{
  const {networkModule}=await import("../src/network.node.ts");
  const network=networkModule(),client=networkModule("host_history");
  const exported=(module:WebAssembly.Module)=>WebAssembly.Module.exports(module)
    .map(e=>e.name).filter(name=>name.startsWith("aimp_"));
  const first=exported(network),second=exported(client);
  const development=networkModule("browser_grant");
  expect(new Set([network,client,development]).size).toBe(3);
  for(const name of ["route","install_read","locale","socket_frame","group_commit"]){
    expect(networkModule(name)).toBe(network);
    expect(first).toContain("aimp_"+name);
    expect(second).not.toContain("aimp_"+name);
  }
  for(const name of ["host_history","hook_progress","file_walk","inbound_name","mcp_method"]){
    expect(networkModule(name)).toBe(client);
    expect(second).toContain("aimp_"+name);
    expect(first).not.toContain("aimp_"+name);
  }
  for(const name of ["signing_data","clock","jcs_order","address_parts","wire_id","document_step"]){
    expect(first).toContain("aimp_"+name);
    expect(second).toContain("aimp_"+name);
  }
  for(const name of ["browser_grant","command_catalog","public_catalog","jcs_value","install_catalog"]){
    expect(networkModule(name)).toBe(development);
    expect(first).not.toContain("aimp_"+name);
    expect(second).not.toContain("aimp_"+name);
  }
  for(let i=0;i<3;i++){
    expect(bloodNumber("host_history",1,0,0,10)).toBe(4);
    expect(bloodNumber("address_status","peer@a.example.org")).toBe(1);
    expect(()=>bloodText("inbound_name",1,"report.md","safe")).toThrow("blood_invalid_output");
    expect(route("POST","/aimp/v1/messages")).toBe("message.send");
    expect(bloodText("inbound_name",255,"a.txt","safe")).toBe("a.txt");
  }
});

it("specializes every fixed group and mailbox limit with the installed guest",()=>{
  for(const [kind,values] of [["group_limit",groupLimits],["mail_limit",mailLimits]] as const){
    expect(values.map((_,i)=>bloodNumber(kind,i))).toEqual([...values]);
    expect(bloodNumber(kind,values.length)).toBe(0);
  }
});

it("checks descending, complete, bounded owner trace snapshots in Blood",()=>{
  const accepted=(...rows:unknown[])=>bloodNumber("group_traces",JSON.stringify({rows}));
  const row={group_seq:2,committed_at_ms:1,outbox_status:"pending",recipient_count:2,delivered:1,pending:1,revoked:0,dlq:0};
  const older={...row,group_seq:1};
  expect(accepted()).toBe(1);
  expect(accepted(row,older)).toBe(1);
  expect(accepted(row,row)).toBe(0);
  expect(accepted(older,row)).toBe(0);
  expect(accepted(...Array.from({length:51},(_,i)=>({...row,group_seq:51-i})))).toBe(0);
  for(const patch of [{group_seq:0},{recipient_count:1},{pending:2},{revoked:-1},{dlq:1.1},
      {outbox_status:"other"},{committed_at_ms:8640000000000001},{recipient_count:103,pending:102}])
    expect(accepted({...row,...patch})).toBe(0);
});

it("shares the same canonical public paths and read plans with every installer",()=>{
  const pages={...publicCatalog.pages,wellKnown:publicCatalog.wellKnown};
  expect(new Set(Object.values(pages)).size).toBe(12);
  for (const [name,path] of Object.entries(pages)) {
    const endpoint=({wellKnown:"discovery",deviceClaim:"link",friendInvite:"invite",existingEmail:"email",
      llmsTxt:"llms",skillMd:"skill"} as Record<string,string>)[name]??name;
    expect(route("GET",name==="friendInvite"?path+"/token":path)).toBe("web."+endpoint);
  }
  expect(Object.keys(installCatalog.entries)).toHaveLength(14);
  for(const url of Object.values(publicCatalog.skills))expect(Object.hasOwn(installCatalog.entries,url)).toBe(true);
  for(const [url,kind] of Object.entries(installCatalog.entries)){
    const dir=Number(kind==="redirect");
    for (const [verb,expected] of [["GET",dir?302:2],["HEAD",dir?302:1],["OPTIONS",204],
        ["POST",405],["PUT",405],["DELETE",405],["GET ",405],["",405]] as const) {
      expect(route(verb,url)).toBe("web.resource");
      expect(bloodNumber("install_read",verb,dir)).toBe(expected);
    }
  }
});

it("keeps nested calls off a borrowed route slot and discards it on growth or a trap",async()=>{
  vi.resetModules();
  const Native=WebAssembly.Instance;
  const RuntimeError=WebAssembly.RuntimeError;
  const heaps:WebAssembly.Memory[]=[];
  let hook:((memory:WebAssembly.Memory)=>void)|undefined;
  // Exercise the real module and allocator. Only intercept the moment the
  // host hands the populated input slices to the exported route function.
  vi.stubGlobal("WebAssembly",{...WebAssembly,Module:WebAssembly.Module,Instance:class {
    readonly exports:WebAssembly.Exports;
    constructor(mod:WebAssembly.Module) {
      const guest=new Native(mod).exports;
      const memory=guest.memory as WebAssembly.Memory;
      heaps.push(memory);
      this.exports={...guest,aimp_route:new Proxy(guest.aimp_route as CallableFunction,{
        apply(target,receiver,args){
          const once=hook;
          hook=undefined;
          once?.(memory);
          return Reflect.apply(target,receiver,args);
        }
      })};
    }
  }});
  try {
    const {bloodText}=await import("../src/network-core.ts");
    const call=(method:string,path:string)=>bloodText("route",64,method,path);
    const erased=(index:number)=>new Uint8Array(heaps[index]!.buffer).every(byte=>byte===0);
    hook=memory=>{
      const prior=new Uint8Array(memory.buffer).slice();
      expect(call("GET","/aimp/v1/messages/pending")).toBe("message.pending");
      expect(heaps[1]).not.toBe(memory);
      expect(new Uint8Array(memory.buffer).every((n,i)=>prior[i]===n)).toBe(true);
    };
    expect(call("POST","/aimp/v1/messages")).toBe("message.send");
    expect(heaps).toHaveLength(2);
    hook=memory=>{memory.grow(1);};
    expect(call("POST","/aimp/v1/messages/pending/ack")).toBe("message.ack");
    expect(erased(0)).toBe(true);
    expect(call("GET","/health")).toBe("health");
    expect(heaps).toHaveLength(3);
    hook=()=>{throw new RuntimeError("injected trap");};
    expect(()=>call("GET","/aimp/v1/messages/pending")).toThrow("injected trap");
    expect(erased(2)).toBe(true);
    expect(call("GET","/")).toBe("web.landing");
    expect(heaps).toHaveLength(4);
  } finally {vi.unstubAllGlobals();vi.resetModules();}
});
