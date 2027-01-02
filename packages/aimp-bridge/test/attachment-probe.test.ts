import {afterEach,expect,it,vi} from "vitest";
import {idOf,type Edge,type Grid,type Slot} from "../src/attachments/contract.ts";
import {Files,initialFiles,type Engine} from "../src/attachments/runtime.ts";

vi.mock("node:timers/promises",()=>({setTimeout:vi.fn(async()=>{})}));
afterEach(()=>vi.restoreAllMocks());

const edge:Edge={from:"b",to:"k",route:"tailscale"};
const unavailable=(code:string,stage="probe",route="tailscale")=>({
  status:"unreachable",reason:"paths_exhausted",attempts:[{stage,code,route,detail:"private"}],
});
const ready={status:"ready",route:"tailscale"};
type Decision=Awaited<ReturnType<Engine["sendFiles"]>>["results"][number];

function fixture(decisions:Decision[],mode:Grid["mode"]="verify"){
  const peer=(name:Slot)=>({address:name+"@example.test",deviceId:name,publicKeyB64:""});
  const g:Grid={id:"unit",peers:{k:peer("k"),a:peer("a"),b:peer("b")},routes:["tailscale","r2"],
    mode,inputs:[],lan:"all",start:Date.now(),until:Date.now()+60_000};
  const f=initialFiles(),key=idOf(edge);
  f.cards[key]={signature:"signed",value:{type:"aimp-file-card/1",sender:g.peers.b,receiver:g.peers.k,cert:"",
    port:1234,lan:[],tailscale:["100.64.0.1"],expires:g.until,policy:"private-only"}};
  f.materials.b={csv:{name:"test.csv",sha256:"a".repeat(64),size:39}};
  const authorize=vi.fn(async()=>{});
  let cursor=0;
  const sendFiles:Engine["sendFiles"]=async(ctx,cards,_file,dryRun,ticket)=>{
    expect(dryRun).toBe(true);
    expect(ctx.only).toBe(edge.route);
    expect(ctx.cloud).toBeUndefined();
    expect(ctx.lease).toBeUndefined();
    expect(cards).toEqual([f.cards[key]]);
    expect(ticket.sha256).toBe(f.materials.b!.csv!.sha256);
    expect(authorize).toHaveBeenCalledTimes(cursor+1);
    return {results:[decisions[cursor++]!],cloudUploads:0};
  };
  const live=vi.fn(()=>true);
  const persist=vi.fn();
  const files=new Files({store:{},engine:{sendFiles} as Engine},"unused",g,"b",f,live,persist);
  return {g,f,key,authorize,live,persist,probe:()=>files.reachable(edge,authorize),calls:()=>cursor};
}

it("recovers from a transient verification probe and retains no raw diagnostics or claims",async()=>{
  const x=fixture([unavailable("timeout"),ready]);
  await expect(x.probe()).resolves.toBe(true);
  expect(x.calls()).toBe(2);
  expect(x.persist).toHaveBeenCalledTimes(2);
  expect(x.f.probes).toEqual({[x.key]:["timeout","ready"]});
  expect([x.f.admitted,x.f.claims,x.f.leases,x.f.sent]).toEqual([{},{},{},{}]);
});

it("caps probes, rechecks authorization and honors the remaining job deadline",async()=>{
  const d=unavailable("tailscale_unavailable");
  const x=fixture([d,d,d,ready]);
  await expect(x.probe()).resolves.toBe(false);
  expect(x.calls()).toBe(3);
  const y=fixture([d,ready]);
  y.authorize.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("authorization_changed"));
  await expect(y.probe()).rejects.toThrow("authorization_changed");
  expect(y.calls()).toBe(1);
  const z=fixture([d,ready]);
  z.g.until=Date.now()+100;
  await expect(z.probe()).resolves.toBe(false);
  expect(z.calls()).toBe(1);
});

it("does not probe again after denial, unknown errors or an unavailable endpoint in automatic mode",async()=>{
  for(const reason of ["identity_mismatch","expired","denied","integrity_failed","auth_unavailable","unknown"]){
    const x=fixture([unavailable("timeout"),{status:"blocked",reason},ready]);
    await expect(x.probe()).rejects.toThrow(reason);
    expect(x.calls()).toBe(2);
  }
  // An authorization timeout is indeterminate. It cannot authorize a
  // fallback even if the adapter misclassified it as route exhaustion.
  const auth=fixture([unavailable("timeout","authorize"),ready]);
  await expect(auth.probe()).rejects.toThrow("auth_unavailable");
  expect(auth.calls()).toBe(1);
  for(const decision of [unavailable("timeout","probe","lan"),
    unavailable("arbitrary_private_error"),unavailable("tailscale_stopped"),{status:"unreachable",reason:"paths_exhausted"}]){
    const x=fixture([decision,ready]);
    await expect(x.probe()).resolves.toBe(false);
    expect(x.calls()).toBe(1);
    expect(JSON.stringify(x.f.probes)).not.toContain("private");
  }
  const auto=fixture([unavailable("timeout"),ready],"auto");
  await expect(auto.probe()).resolves.toBe(false);
  expect(auto.calls()).toBe(1);
  const absent=fixture([ready]);
  delete absent.f.cards[absent.key];
  await expect(absent.probe()).resolves.toBe(false);
  expect(absent.calls()).toBe(0);
});

it("never treats an authorization or integrity failure as a reason to fall back",async()=>{
  for(const reason of ["denied","expired","auth_unavailable","integrity_failed","identity_mismatch"]){
    const x=fixture([unavailable(reason),ready],"auto");
    await expect(x.probe()).rejects.toThrow(reason);
    expect(x.calls()).toBe(1);
    expect(x.f.claims).toEqual({});
  }
});
it("does not retain a successful probe obtained after the grant became inactive",async()=>{
  const x=fixture([ready]);
  x.live.mockReturnValueOnce(true).mockReturnValueOnce(true).mockReturnValue(false);
  await expect(x.probe()).rejects.toThrow("blocked");
  expect(x.f.probes?.[x.key]??[]).not.toContain("ready");
});
it("does not repeat a spent probe budget on resume",async()=>{
  const x=fixture([ready]);
  x.f.probes={[x.key]:["timeout","timeout","timeout"]};
  await expect(x.probe()).resolves.toBe(false);
  expect(x.calls()).toBe(0);
});

it("refuses ambiguous exhaustion in automatic mode, even when a later route would work",async()=>{
  for(const result of [unavailable("unrecognized_client_error"),unavailable("timeout","probe","lan"),
    {status:"unreachable",reason:"paths_exhausted"}]){
    const x=fixture([result,ready],"auto");
    await expect(x.probe()).rejects.toThrow("probe_rejected");
    expect(x.calls()).toBe(1);
    expect(x.f.probes).toBeUndefined();
  }
});

it("reauthorizes an interrupted route proposal without downgrading a successful observation",async()=>{
  const x=fixture([],"auto");
  x.f.probes={[x.key]:["ready"]};
  await expect(x.probe()).resolves.toBe(true);
  expect(x.calls()).toBe(0);
  expect(x.authorize).toHaveBeenCalledOnce();
  x.authorize.mockRejectedValueOnce(new Error("authorization_changed"));
  await expect(x.probe()).rejects.toThrow("authorization_changed");
  expect(x.calls()).toBe(0);
  x.f.probes={[x.key]:["paths_exhausted"]};
  await expect(x.probe()).rejects.toThrow("probe_rejected");
});
