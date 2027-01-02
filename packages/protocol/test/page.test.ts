import {it,expect} from "vitest";
import {readRequestBody,readWireText,readObjectPage,bloodText,bloodNumber} from "../src/index.ts";

const block=1024*1024;
const local="agent@alice.example.net";
const peer="desk@bob.example.net";
const id="msg_1234_ab12";
const active={id,envelope:id,status:"waiting",to:local};
const hint={id,sender_address:peer};

it("uses complete object boundaries, never a quote or array delimiter inside a string",async()=>{
  const prefix='{"messages":['+Array(6).fill('{"v":"'+"x".repeat(160000)+'"},').join('')+'{"tail":"';
  const tail='😀\\""}, {"friends":[{":"}';
  for (let i=-4;i<12;i++){
    const start=prefix+"y".repeat(block-prefix.length-i);
    const raw=start+JSON.stringify(tail).slice(1,-1)+'"}],"reconfirm":[{"id":"ok"}]}';
    const response=await readObjectPage<{messages:{tail:string}[]}>(new Response(raw));
    expect(response?.messages.at(-1)?.tail.endsWith(tail)).toBe(true);
  }
});

it("rejects duplicate properties even inside a late row or separate outer field",async()=>{
  const rows=Array(24).fill(JSON.stringify({v:"群组😀".repeat(5200)}));
  const prefix='{"messages":['+rows.join(',')+',';
  const data=prefix+'{"id":"a"}]}';
  const valid=await readObjectPage<{messages:unknown[]}>(new Response(data));
  expect(valid?.messages).toHaveLength(25);
  for (const suffix of ['{"id":"a","\\u0069d":"b"}]}','{}],"\\u006dessages":[]}',
    '{"envelope":{"from":1,"from":2}}]}','{}],"bad":"\\ud800"}','{}],"bad":true,"bad":false}']){
    expect(await readObjectPage(new Response(prefix+suffix))).toBeNull();
  }
  expect(await readObjectPage(new Response(new Uint8Array([123,34,255,34,58,49,125])))).toBeNull();
});

it("separates current deliveries from ambiguous repair hints in both directions",()=>{
  const page=(rows:unknown[],hints:unknown[],reconcile="local")=>
    bloodText("mail_page",256,JSON.stringify({address:local,rows,hints,reconcile}));
  expect(page([active],[hint])).toBe(":1:0");
  expect(page([], [hint])).toBe("::1");
  expect(page([], [hint],"")).toBe("::0");
  expect(page([],[hint,hint])).toBe("::00");
  expect(page([{id}],[hint])).toBe(":0:0");
  expect(page([{...active,id:"other"}],[hint])).toBe(":0:0");
  expect(page([active,active],[hint])).toBe("!");
  expect(page([{...active,id:"other"},active],[hint])).toBe("!");
  expect(page([{...active,to:peer}],[hint])).toBe(":0:0");
  expect(page([null],[{...hint,sender_address:"bad"},null])).toBe(":0:00");
  const size=bloodNumber("mail_limit",10);
  expect(size).toBe(100);
  expect(()=>page(Array(size+1).fill(active),[])).toThrow();
});

it("bounds original receipt bytes and does not rely on cancellation completing",async()=>{
  let stopped=0;
  const body=new ReadableStream<Uint8Array>({
    pull(c){c.enqueue(new Uint8Array([1,2,3]));},
    cancel(){stopped++;return new Promise(()=>{});}
  });
  expect(await readWireText(new Response(body),8)).toBeNull();
  expect(stopped).toBe(1);
  expect(body.locked).toBe(false);
  for(const size of [1,2,1023,1024,4096]){
    const expected="x".repeat(size);
    const chunks=new ReadableStream({start(c){
      for(let i=0;i<size;i++)c.enqueue(new Uint8Array([120]));
      c.close();
    }});
    expect(await readWireText(new Response(chunks),size)).toBe(expected);
    expect(await readWireText(new Response(expected+"!"),size)).toBeNull();
  }
  expect(await readWireText(new Response(Uint8Array.from([0xc0,0x80])))).toBeNull();
  const broken=new ReadableStream({start(c){c.enqueue(new Uint8Array([123]));c.error(new Error("lost"));}});
  expect(await readWireText(new Response(broken))).toBeNull();
  expect(broken.locked).toBe(false);
});

const streaming=(stream:ReadableStream<Uint8Array>,declared?:string)=>new Request("https://test.invalid",{
  method:"POST",body:stream,duplex:"half",headers:declared===undefined?{}:{"content-length":declared},
} as RequestInit);
it.each([
  ["host.authorize",2048,1],["auth.login",16384,2],["message.send",262144,3],
  ["message.ack",1048576,3],["group.send",1048576,3],["control",1048576,3]
] as const)("enforces %s at the byte boundary even with missing or misleading length",async(route,limit,refusal)=>{
  const raw="a".repeat(limit-4)+"😀";
  const bytes=new TextEncoder().encode(raw);
  const chunks=new ReadableStream<Uint8Array>({start(c){
    c.enqueue(bytes.slice(0,-2));c.enqueue(bytes.slice(-2));c.close();
  }});
  expect(await readRequestBody(streaming(chunks,String(limit)),route)).toEqual({ok:true,text:raw});
  for(const declared of [undefined,"1",String(limit+1),"10000000000000000000000000000000000000"]){
    let pulls=0,cancel=0;
    const s=new ReadableStream<Uint8Array>({
      pull(c){pulls++;c.enqueue(pulls===1?bytes:Uint8Array.of(123));},
      cancel(){cancel++;return new Promise(()=>{});}
    },{highWaterMark:0});
    expect(await readRequestBody(streaming(s,declared),route)).toEqual({ok:false,refusal});
    expect(pulls).toBe(declared && declared!=="1" ? 0 : 2);
    expect(cancel).toBe(pulls===0?0:1);
    expect(s.locked).toBe(false);
  }
});

it("does not repair invalid signed UTF-8, strip a BOM or turn a failed read into an empty body",async()=>{
  const read=(r:Request)=>readRequestBody(r,"message.send");
  expect(await read(new Request("https://test.invalid"))).toEqual({ok:true,text:""});
  const bom=new Request("https://test.invalid",{method:"POST",body:"\uFEFF{}"});
  expect(await read(bom)).toEqual({ok:true,text:"\uFEFF{}"});
  const malformed=Uint8Array.from([34,0xc0,0x80,34]);
  expect(await read(new Request("https://test.invalid",{method:"POST",body:malformed}))).toEqual({ok:false,refusal:0});
  const broken=streaming(new ReadableStream({start(c){c.error(new Error("offline"));}}));
  expect(await read(broken)).toEqual({ok:false,refusal:0});
});
