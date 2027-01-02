import {readFileSync} from "node:fs";
import {focuses} from "../src/joint-wire.ts";
import {bloodNumber,mcpRegistry,outboundActs} from "@aimp-relay/protocol";
import {it, expect} from "vitest";
import {verifiedModule} from "./bridge-oracle.ts";

const native = verifiedModule(new Uint8Array(readFileSync(new URL("../blood/bridge.wasm",import.meta.url))));
function nativeCode(request:object, readOnly:number) {
  const bytes = Buffer.from(JSON.stringify(request));
  const engine = new WebAssembly.Instance(native).exports as WebAssembly.Exports & {
    memory: WebAssembly.Memory;
    __wasm_call_ctors?():void;
    blood_alloc(size:number,alignment:number):number;
    aimp_method(ptr:number,len:number,readOnly:number):number;
  };
  engine.__wasm_call_ctors?.();
  const ptr=engine.blood_alloc(bytes.length,16);
  new Uint8Array(engine.memory.buffer,ptr,bytes.length).set(bytes);
  return engine.aimp_method(ptr,bytes.length,readOnly);
}

it("agrees on visibility and mandatory denials before native handoff and full MCP execution",()=>{
  for(const name of ["aimp_send","aimp_file_send","aimp_inbox","aimp_status","unknown"]) {
    for (const readonly of [0,1]) for (const redirect of [0,1]) {
      const deny=readonly===1 && ["aimp_send","aimp_file_send"].includes(name);
      const request={jsonrpc:"2.0",id:1,method:"tools/call",params:{name,arguments:redirect?{relay_url:null}:{}}};
      const result=nativeCode(request,readonly);
      expect(result).toBe(redirect?7:deny?6:9);
      expect(bloodNumber("mcp_visible",name,readonly)).toBe(Number(!deny));
      for(const mode of [0,1,2,4]){
        const action=bloodNumber("mcp_call",name,readonly,redirect,0,mode,0,1,1);
        if(redirect || deny) expect(action).toBe(result);
        else expect([6,7]).not.toContain(action);
      }
    }
  }
});

it("requires the enrolled desktop and an identified RPC to act on a task",()=>{
  for(let scope=0;scope<8;scope++)for(const pinned of [0,1])for(const id of [0,1])for(const rpc of [0,1]){
    expect(bloodNumber("mcp_call","aimp_inbox",0,0,1,scope,pinned,id,rpc))
      .toBe(scope===4 && !pinned && id && rpc ? 11 : 8);
  }
  expect(bloodNumber("mcp_call","aimp_send",0,0,0,0,0,0,1)).toBe(10);
  expect(bloodNumber("mcp_call","aimp_file_send",0,0,0,1,0,1,0)).toBe(9);
});

it("isolated file and joint sessions expose no shared resources",()=>{
  expect(bloodNumber("mcp_method","initialize",1)).toBe(11);
  expect(bloodNumber("mcp_method","resources/list",1)).toBe(12);
  for(const action of ["subscribe","unsubscribe","read","future-method"]){
    expect(bloodNumber("mcp_method","resources/"+action,1)).toBe(13);
  }
  for(const method of ["initialize","resources/list","ping","notifications/initialized","tools/list"]){
    expect(bloodNumber("mcp_method",method,0)).toBe(nativeCode({jsonrpc:"2.0",method,id:method.startsWith("notifications/")?undefined:1},0));
  }
});

it("keeps descriptions, allowed properties, tracking and joint choices tied to the compiled policy",()=>{
  expect(mcpRegistry).toHaveLength(6);
  for(const [mode,tools] of mcpRegistry.entries()){
    expect(tools.length).toBe(4);
    expect(new Set(tools.map(t=>t.name)).size).toBe(4);
    for(const tool of tools){
      const fields=tool.inputSchema.properties as Record<string,{enum?:readonly string[]}>;
      expect(tool.inputSchema.additionalProperties).toBe(false);
      expect(fields).not.toHaveProperty("relay_url");
      if(mode===4)expect(Object.keys(fields)).toEqual(["ticket"]);
      if(mode<4 && tool.name==="aimp_send"){
        expect(fields.act?.enum).toEqual(outboundActs);
        expect("wait_id" in fields).toBe(mode%2===1);
        expect("task_id" in fields).toBe(mode>=2);
      }
      if(mode===5 && tool.name==="aimp_send"){
        expect(fields.focus_a?.enum).toEqual(Object.keys(focuses));
        expect(fields.focus_b?.enum).toEqual(Object.keys(focuses));
      }
    }
  }
});

it("requires a single MCP transport with desktop tracking and no desktop socket at startup",()=>{
  for(const files of [0,1])for(const joint of [0,1])for(const desktop of [0,1,2])
    for(const pinned of [0,1])for(const tracking of [0,1])for(const socket of [0,1]){
      const mode=bloodNumber("mcp_session",files,joint,desktop,pinned,1,tracking,socket);
      const valid=files+joint+desktop<=1 && (!pinned || files+joint+desktop===0) &&
        (!desktop || !!tracking && !socket);
      expect(mode>=1 && mode<=4).toBe(valid);
      if(valid)expect(mode).toBe(files?2:joint?3:desktop?4:1);
    }
});
