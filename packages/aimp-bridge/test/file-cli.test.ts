import { afterEach, expect, it, vi } from "vitest";
import { bloodText,bloodNumber } from "@aimp-relay/protocol";
import { fileCli } from "../src/file-cli.ts";
import { BridgeStore } from "../src/store.ts";

const previous = process.exitCode;
afterEach(() => {
  process.exitCode = previous;
  vi.restoreAllMocks();
});

it.each([
  ["send", "--policy", "lan-only", "--policy", "auto"],
  ["send", "--policy", "auto", "--only", "lan"],
  ["send", "--file", "a.txt", "--file", "b.txt", "--policy", "private-only"],
  ["send", "--file", "a.txt", "--card", "peer.json"],
  ["prepare", "--card", "a.json", "--file", "a.txt"],
  ["prepare", "--card", "a.json", "--file", "a.txt", "--policy", "auto", "--cloud", "-"],
  ["prepare-fetch", "--card", "a.json", "--key", "key.pem", "--file", "a.txt"],
  ["preflight", "--file", "a.txt", "--policy", "invalid"],
  ["fetch", "--card", "a.json", "--key", "key.pem", "--cloud", "-"],
  ["card", "--from", "a.json", "--out", "b.json", "--cert", "c.crt"],
])("rejects ambiguous or missing policy flags before reading credentials (%s)", async (...args) => {
  const key = vi.spyOn(BridgeStore.prototype, "requireKeyPair");
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  await fileCli(args);
  expect(process.exitCode).toBe(2);
  expect(key).not.toHaveBeenCalled();
  expect(JSON.parse(log.mock.calls[0]![0])).toMatchObject({status:"blocked", reason:"usage"});
});

it.each([
  ["serve","--card","missing","--key","key","--only","r2"],
  ["serve","--card","a","--card","b","--key","key"],
  ["fetch","--card","a","--key","key","--id","bad"],
  ["status","--cloud","credentials","--id","../no"],
  ["status","--cloud","credentials"],
  ["preflight","--policy","auto","--cloud","credentials","--file","a.txt"],
  ["send","--policy","auto","--file","a.txt","--card",""],
  ["card","--policy","auto","--from","sender","--cert","cert","--out","preview","--port","65536"],
  ["send","--policy","auto","--file","a.txt",...Array.from({length:33},(_,i)=>["--card","card"+i]).flat()],
])("rejects an incomplete or invalid %s plan before reading cards, keys or cloud files",async(...args)=>{
  const log=vi.spyOn(console,"log").mockImplementation(()=>{});
  await fileCli(args);
  expect(process.exitCode).toBe(2);
  expect(JSON.parse(log.mock.calls[0]![0])).toMatchObject({status:"blocked",reason:"usage"});
});

it.each([
  ["identity",{out:"+"},0,{}],
  ["card",{from:"+",cert:"+",out:"+",policy:"auto"},0,{port:47531}],
  ["card",{from:"+",cert:"+",out:"+",policy:"private-only",port:"65535"},0,{port:65535}],
  ["serve",{card:"+",key:"+",only:"tailscale"},1,{only:"tailscale"}],
  ["preflight",{card:"+",file:"+",cloud:"-",policy:"auto"},32,{loadCloud:true}],
  ["prepare",{card:"+",file:"+",cloud:"+",policy:"auto"},2,{}],
  ["prepare-fetch",{card:"+",key:"+",id:"+"},1,{}],
  ["send",{card:"+",file:"+",policy:"lan-only"},1,{}],
  ["fetch",{card:"+",key:"+",id:"+"},1,{}],
  ["status",{id:"+",cloud:"+"},0,{loadCloud:true}],
] as const)("keeps a valid %s command without copying a path into the interpreter", (action,opts,cards,fields)=>{
  const options={...opts,json:"+","state-dir":"+","data-dir":"+"};
  const encoded=JSON.stringify(options);
  const plan=(pos:number,dup:number)=>JSON.parse(bloodText("file_command",192,action,encoded,pos,dup,cards));
  expect(plan(1,0)).toEqual({action,policy:"policy" in opts?opts.policy:"auto",port:47531,loadCloud:false,...fields});
  expect(plan(2,0)).toEqual({});
  expect(plan(1,1)).toEqual({});
});
it("preserves non-zero file status exits until the receiver receipt is verified",()=>{
  for(const cmd of ["send","fetch","status","preflight"]){
    for(const state of ["ready","waiting","received","receipt_pending","unreachable","pending","blocked",""]){
      const success=state==="received"||["preflight","send"].includes(cmd)&&["ready","waiting"].includes(state);
      expect(bloodNumber("file_exit",cmd,state)).toBe(success?0:2);
    }
  }
});
