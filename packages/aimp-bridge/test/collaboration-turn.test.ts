import {EventEmitter} from "node:events";
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {test,expect,vi,afterEach} from "vitest";
import {fork} from "node:child_process";
import {runCollaborationTurn,TextTurnTimeout,xiaokTurn} from "../src/xiaok-turn.ts";

vi.mock("node:child_process",()=>({fork:vi.fn()}));
afterEach(()=>{ vi.clearAllMocks(); vi.restoreAllMocks(); vi.useRealTimers(); });

function start(until=Date.now()+1_800_000) {
  const log=vi.spyOn(console,"log").mockImplementation(()=>{});
  vi.useFakeTimers();
  const child=Object.assign(new EventEmitter(),{exitCode:null,signalCode:null,kill:vi.fn(),send:vi.fn()});
  vi.mocked(fork).mockReturnValue(child as unknown as ReturnType<typeof fork>);
  const result=xiaokTurn("/test","private-input",undefined,{id:"test",step:"draft",attempt:1,until});
  const update=(thinkingChars:number,textChars=0)=>child.emit("message",{kind:"progress",thinkingChars,textChars});
  return {result,child,update,log};
}

test("a stream with new content survives 150s without logging any text",async()=>{
  const {result,child,update,log}=start();
  for (let n=1;n<=2;n++) { vi.advanceTimersByTime(95_000); update(n); }
  expect(child.kill).not.toHaveBeenCalled();
  update(2,8);
  child.emit("message","private-output");
  expect(await result).toBe("private-output");
  expect(log).toHaveBeenCalledTimes(1);
  const record=log.mock.calls[0]![0];
  expect(JSON.parse(record)).toMatchObject({reason:"complete",firstMs:95000,firstTextMs:190000});
  expect(record).not.toContain("private");
  expect(JSON.stringify(vi.mocked(fork).mock.calls[0]?.[1])).not.toContain("private");
  expect(vi.getTimerCount()).toBe(0);
});

test("empty or duplicate progress cannot hide an idle timeout or release a late answer",async()=>{
  const {result,child,update,log}=start();
  update(10);
  vi.advanceTimersByTime(100_000);
  update(10); update(1); update(NaN);
  vi.advanceTimersByTime(20_000);
  child.emit("message","late");
  await expect(result).rejects.toBeInstanceOf(TextTurnTimeout);
  expect(child.kill).toHaveBeenCalledOnce();
  expect(JSON.parse(log.mock.calls[0]![0]).reason).toBe("idle");
});

test("even constant reasoning is capped and leaves a reporting window",async()=>{
  const {result,update,log}=start(Date.now()+250_000);
  for (let n=1;n<=11;n++) { vi.advanceTimersByTime(20_000); update(n); }
  await expect(result).rejects.toBeInstanceOf(TextTurnTimeout);
  expect(JSON.parse(log.mock.calls[0]![0]).reason).toBe("deadline");
});

test("never starts a request with no time to report",async()=>{
  const {result}=start(Date.now()+10_000);
  await expect(result).rejects.toBeInstanceOf(TextTurnTimeout);
  expect(fork).not.toHaveBeenCalled();
});

test("bounded custom model, strict completion and zero tools in isolated xiaok runtime",async({onTestFinished})=>{
  const dist=mkdtempSync(join(tmpdir(),"test-aimp-stream-"));
  onTestFinished(()=>rmSync(dist,{force:true,recursive:true}));
  for(const dir of ["utils","ai/runtime"])mkdirSync(join(dist,dir),{recursive:true});
  const write=(name:string,content:string)=>writeFileSync(join(dist,name),content);
  write("package.json",'{"type":"module"}');
  write("utils/config.js","export function loadConfig(){return {}}");
  write("ai/runtime/provider-conversation-authorization.js",`
    export function streamStatelessSideCallProviderConversation({adapter,messages,tools,options}){
      if(tools.length || !options.requireCompleteResponse || options.maxOutputTokens!==4096)throw Error("unsafe");
      return adapter.test(messages[0].content[0].text);
    }`);
  write("ai/models.js",`
    export function createAdapter(){
      const model="DeepSeek-V4.1-Example";
      return {
        getHarnessProfileId:()=>"generic-openai",
        harnessContext:{identity:{protocol:"openai_legacy",providerType:"custom",wireModel:model}},
        client:{withOptions:opts=>opts,fetch:(url,init)=>JSON.parse(init.body)},
        async *test(input){
          const req=this.client.fetch("https://example.invalid/v1/chat/completions",
            {method:"POST",body:JSON.stringify({model,reasoning_effort:"high"})});
          if(req.thinking?.type!=="disabled"||req.reasoning_effort)throw Error("unbounded");
          yield {type:"thinking",delta:"private"};
          if(input==="tool") yield {type:"tool_use"};
          if(input==="bad-delta")yield {type:"text",delta:55};
          if(input==="bad-output")yield {type:"text",delta:String.fromCharCode(0)};
          if(input==="oversized")yield {type:"text",delta:"x".repeat(4097)};
          yield {type:"text",delta:"answer"};
          if(input!=="truncated") yield {type:"done"};
          if(input==="late-error")throw Error("incomplete");
        }
      }
    }`);
  const progress=vi.fn();
  expect(await runCollaborationTurn(dist,"ok",progress)).toBe("answer");
  expect(progress).toHaveBeenCalledWith({kind:"progress",thinkingChars:7,textChars:6});
  expect(JSON.stringify(progress.mock.calls)).not.toMatch(/private|answer/);
  for (const input of ["tool","truncated","late-error","bad-delta","bad-output","oversized"])
    await expect(runCollaborationTurn(dist,input,progress)).rejects.toThrow();
});

test("never extends the idle timer on regressing, fractional or oversized progress",async()=>{
  const {result,child,update}=start();
  await vi.advanceTimersByTimeAsync(60_000);
  update(2,3);
  await vi.advanceTimersByTimeAsync(115_000);
  update(1,4);update(3,2);update(3.1,4);update(4,4097);
  const rejection=expect(result).rejects.toBeInstanceOf(TextTurnTimeout);
  await vi.advanceTimersByTimeAsync(5_001);
  await rejection;
  expect(child.kill).toHaveBeenCalledOnce();
});

test("invalid private IPC output cannot release a completed response",async()=>{
  for(const payload of ["control"+String.fromCharCode(0),"x".repeat(4097),{kind:"answer",text:"not text"}]){
    const {result,child}=start();
    child.emit("message",payload);
    await expect(result).rejects.toThrow("xiaok_turn_failed");
    vi.restoreAllMocks();
    vi.useRealTimers();
  }
});
