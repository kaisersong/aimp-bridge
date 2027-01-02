import {afterEach,expect,it,vi} from "vitest";
import {bloodNumber} from "@aimp-relay/protocol";
import {MessageSubmissionError} from "../src/client.ts";
import {keys,type Grid} from "../src/attachments/contract.ts";
import {wrap,unwrap,decodeLetter,purpose,type WireEnvelope,submitControl} from "../src/attachments/wire.ts";

vi.mock("node:timers/promises",()=>({setTimeout:vi.fn(async()=>{})}));
afterEach(()=>vi.restoreAllMocks());

function fixture(errors:unknown[],until=Date.now()+60_000){
  const issues:string[]=[];
  let i=0;
  const post=vi.fn(async()=>{
    if(i<errors.length)throw errors[i++];
    return "msg_123_abc";
  });
  const authorize=vi.fn(async()=>{});
  const run=()=>submitControl(until,post,authorize,code=>issues.push(code));
  return {issues,post,authorize,run};
}

it("limits submission recovery to transient transport failures under the same authority",async()=>{
  const unavailable=new MessageSubmissionError(503,"private remote response");
  const timeout=new DOMException("private host","TimeoutError");
  const reset=new TypeError("fetch failed",{cause:Object.assign(new Error(),{code:"ECONNRESET"})});
  const ok=fixture([unavailable,timeout]);
  await expect(ok.run()).resolves.toBe("msg_123_abc");
  expect(ok.issues).toEqual(["control_unavailable","control_timeout"]);
  expect(ok.authorize).toHaveBeenCalledTimes(2);
  const down=fixture([reset,reset,reset]);
  await expect(down.run()).rejects.toThrow("control_network");
  expect(down.post).toHaveBeenCalledTimes(3);
  expect(down.authorize).toHaveBeenCalledTimes(2);
  const expired=fixture([unavailable],Date.now()+100);
  await expect(expired.run()).rejects.toThrow("control_unavailable");
  expect(expired.post).toHaveBeenCalledTimes(1);
  const revoked=fixture([unavailable]);
  revoked.authorize.mockRejectedValueOnce(new Error("authorization_changed"));
  await expect(revoked.run()).rejects.toThrow("authorization_changed");
  expect(revoked.post).toHaveBeenCalledTimes(1);
});

it("never replaces an unknown submission, invalid receipt, rejected signature or conflicting identity",async()=>{
  for(const [e,code] of [
    [new MessageSubmissionError(409,"idempotency_conflict"),"control_conflict"],
    [new MessageSubmissionError(403,"invalid_signature"),"control_denied"],
    [new MessageSubmissionError(202,"invalid_receipt"),"uncertain_control"],
    [new MessageSubmissionError(400,"invalid_envelope"),"uncertain_control"],
    [new Error("enrollment_changed"),"control_denied"],
    [new TypeError("fetch failed",{cause:Object.assign(new Error(),{code:"CERT_HAS_EXPIRED"})}),"uncertain_control"],
    [new Error("private"),"uncertain_control"],
  ] as const){
    const d=fixture([e]);
    await expect(d.run()).rejects.toThrow(code);
    expect(d.issues).toEqual([code]);
    expect(d.post).toHaveBeenCalledTimes(1);
    expect(d.authorize).not.toHaveBeenCalled();
  }
  const invalid=fixture([]);
  invalid.post.mockResolvedValueOnce("not a valid receipt");
  await expect(invalid.run()).rejects.toThrow("uncertain_control");
  expect(invalid.post).toHaveBeenCalledTimes(1);
});

it("never joins an unexpected comma or empty property into a valid permission shape",()=>{
  expect(keys({"ackGet,ackPut":"x",get:"a",put:"b"},"ackGet,ackPut,get,put")).toBe(false);
  expect(keys({"":42},"")).toBe(false);
  expect(keys({},"")).toBe(true);
  expect(keys({get:"a",put:"b",ackGet:"c",ackPut:"d"},"ackGet,ackPut,get,put")).toBe(true);
});

it("rejects a control message for the opposite role and surplus private fields at the source",async()=>{
  const grid={id:"1".repeat(32)} as Grid;
  await expect(wrap(grid,"k","a","hello",{cert:"public"})).rejects.toThrow();
  await expect(wrap(grid,"a","k","hello",{cert:"public",goal:"private"})).rejects.toThrow();
});

it("validates the role and body independently of the sender implementation",async()=>{
  const g={id:"2".repeat(32)} as Grid;
  const {body,threadId}=await wrap(g,"a","k","hello",{cert:"public"});
  const letter=decodeLetter({payload:{body,thread_id:threadId}} as WireEnvelope);
  expect(await unwrap(g,letter,"")).toEqual({cert:"public"});
  const data=letter.data.replace('"cert":"public"','"cert":"public","extra":1');
  expect(data).not.toBe(letter.data);
  await expect(unwrap(g,{...letter,data},"")).rejects.toThrow();
  const fake=body.replace('"from":"a","job"', '"from":"k","job"').replace('"to":"k"}','"to":"a"}');
  expect(()=>decodeLetter({payload:{body:fake,thread_id:threadId.replace("_a_k_","_k_a_")}} as WireEnvelope)).toThrow();
});

it("selects the public decoder only for the introduction in the correct direction",()=>{
  for(const from of ["k","a","b"])for(const to of ["k","a","b"])for(const stage of [...purpose,"unknown"]){
    const allowed=from!==to&&(["open","plan","finish","stop"].includes(stage)?from==="k":
      ["hello","proof","failure"].includes(stage)?to==="k":stage!=="unknown");
    const expectMode=allowed?(stage==="open"||stage==="hello"?1:2):0;
    expect(bloodNumber("control_layout",stage,from,to,"",0)).toBe(expectMode);
    expect(bloodNumber("control_layout",stage,from,to,"",1)).toBe(0);
    expect(bloodNumber("control_layout",stage,from,to,"unexpected",1)).toBe(0);
  }
});
