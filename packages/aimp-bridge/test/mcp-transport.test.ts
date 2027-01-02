import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {afterEach,beforeEach,expect,it,vi} from "vitest";
import {BridgeStore} from "../src/store.ts";
import {handleMcpRequest,startMcpHttpServer, type JsonRpcRequest, type McpHttpServerHandle} from "../src/mcp-server.ts";

let store:BridgeStore;
let server:McpHttpServerHandle;
const rpc={jsonrpc:"2.0",id:1,method:"resources/subscribe",params:{uri:"aimp://inbox"}};
const ping={jsonrpc:"2.0",id:"你好",method:"ping"};
beforeEach(async()=>{
  store=new BridgeStore(mkdtempSync(join(tmpdir(),"aimp-mcp-")));
  server=await startMcpHttpServer(store,{port:0,enableWs:false});
});
afterEach(async()=>{
  await server.close();
  vi.restoreAllMocks();
  rmSync(store.dataDir,{recursive:true,force:true});
});
function post(body:string|Buffer,type="application/json",accept="application/json") {
  const token="Bearer "+server.authToken;
  return fetch(server.url,{method:"POST",body:typeof body==="string"?body:new Uint8Array(body),
    headers:{authorization:token,"content-type":type,accept}});
}
it("opens the advertised IPv6 loopback address and checks the exact local authority",async()=>{
  const v6=await startMcpHttpServer(store,{host:"::1",port:0,enableWs:false});
  try {
    expect(v6.url).toBe("http://[::1]:"+v6.port+"/mcp");
    const same=new URL(v6.url).origin;
    const health=new URL("/health",v6.url);
    expect((await fetch(health,{headers:{Origin:same}})).status).toBe(200);
    expect((await fetch(health,{headers:{Origin:"http://127.0.0.1:"+v6.port}})).status).toBe(403);
    expect((await fetch(v6.url,{method:"POST",headers:{authorization:"Bearer "+v6.authToken,
      "content-type":"application/json"},body:JSON.stringify(ping)})).status).toBe(200);
  } finally {await v6.close()}
});

it("rejects non-JSON media types before parsing and accepts real UTF-8 and SSE",async()=>{
  for(const type of ["application/jsonp","application/json-text","application/json, text/html","application/json; charset=latin1"]){
    expect((await post(JSON.stringify(rpc),type)).status).toBe(415);
    expect(server.runtime.state.subscribedResources.size).toBe(0);
  }
  const response=await post(JSON.stringify(ping),'Application/JSON; charset="UTF-8"',"text/event-stream");
  expect(response.headers.get("content-type")).toContain("text/event-stream");
  expect(await response.text()).toContain('"id":"你好"');
  const both=await post(JSON.stringify(ping),"application/json;charset=utf-8","text/event-stream, application/json");
  expect(both.headers.get("content-type")).toContain("application/json");
});

it("rejects ambiguous or undecodable bodies without copying input into errors",async()=>{
  for(const body of [
    '{"jsonrpc":"2.0","id":1,"method":"ping","m\\u0065thod":"resources/subscribe","params":{"uri":"aimp://inbox"}}',
    '{"jsonrpc":"2.0","id":1,"method":"resources/subscribe","params":{"uri":null,"uri":"aimp://inbox"}}',
    '{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}',
    Buffer.concat([Buffer.from('{"ignored":"'),Buffer.from([0xff]),Buffer.from('",'+JSON.stringify(rpc).slice(1))]),
    '{"secret":"private-parse-excerpt",',
  ]) {
    const response=await post(body);
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({jsonrpc:"2.0",id:null,error:{code:-32700,message:"Parse error"}});
    expect(server.runtime.state.subscribedResources.size).toBe(0);
  }
});

it("validates the envelope before reads, subscriptions, tool calls or cancellation",async()=>{
  const state=server.runtime.state;
  const read=vi.spyOn(store,"loadInbox");
  for(const input of [null,[],true,{}, {...rpc,id:undefined},{...rpc,id:null},{...rpc,id:3.5},
    {...rpc,id:false},{...rpc,id:{private:"do-not-echo"}},{...rpc,id:Number.MAX_SAFE_INTEGER+1},
    {...rpc,jsonrpc:"1.0"},{...rpc,result:{}},{...rpc,error:null},{...rpc,params:[]},
    {...rpc,method:"tools/call",params:{name:"aimp_inbox",arguments:[]}},
    {...rpc,method:"resources/read",id:undefined},
  ]) {
    const expected={jsonrpc:"2.0",id:null,error:{code:-32600,message:"Invalid Request"}};
    expect(await handleMcpRequest(input as JsonRpcRequest,store,state)).toEqual(expected);
    const response=await post(JSON.stringify(input));
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual(expected);
    expect(state.subscribedResources.size).toBe(0);
    expect(read).not.toHaveBeenCalled();
  }
  const controller=new AbortController();
  state.observers!.set(7,controller);
  const stop={jsonrpc:"2.0",method:"notifications/cancelled",params:{requestId:7}};
  expect((await post(JSON.stringify({...stop,id:5}))).status).toBe(400);
  expect(controller.signal.aborted).toBe(false);
  expect((await post(JSON.stringify(stop))).status).toBe(202);
  expect(controller.signal.aborted).toBe(true);
  expect((await post(JSON.stringify(rpc))).status).toBe(200);
  expect(state.subscribedResources.has("aimp://inbox")).toBe(true);
});
