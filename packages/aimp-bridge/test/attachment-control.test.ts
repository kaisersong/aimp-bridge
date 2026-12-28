import {afterEach,expect,it,vi} from "vitest";
import {MessageSubmissionError} from "../src/client.ts";
import {submitControl} from "../src/attachments/wire.ts";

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
