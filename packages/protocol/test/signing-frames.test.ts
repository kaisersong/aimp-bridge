import {expect,it} from "vitest";
import {validateApprovalObject,validHostEvent,approvalObjectHashInput,hostChallenge,fileSigningBytes,signedPrefixes,
  bloodSessionBytes,canonicalize,envelopeSigningBytes,groupEnvelopeSigningBytes,
  groupReceiptSigningBytes,groupRosterSigningBytes,httpReqSigningBytes,wsAuthSigningBytes,
  linkPollSigningBytes} from "../src/index.ts";

// Freeze the public 0.9.0 projections independently of the compiled module.
// Include extra unsigned fields so a same-version roundtrip cannot mask drift.
it("matches all four canonical document domains byte for byte",()=>{
  const vectors=[
    ["envelope",envelopeSigningBytes,"aimp_relay,from,to,sender_key_id,sent_at,expires_at,nonce,idempotency_key,content_type,payload_hash"],
    ["group-envelope",groupEnvelopeSigningBytes,"scope,aimp_relay,group_id,group_address,sender_membership_id,sender_agent,sender_key_id,idempotency_key,sent_at,expires_at,mentions,body_sha256,sig_alg"],
    ["group-receipt",groupReceiptSigningBytes,"group_id,group_seq,membership_version,msg_sha256,committed_at,sig_alg"],
    ["group-roster",groupRosterSigningBytes,"group_id,membership_version,issued_at,members,sig_alg"],
  ] as const;
  for(const [domain,sign,fields] of vectors){
    const doc=Object.fromEntries(fields.split(",").map(key=>[key,key==="members"?[{agent:"🧪",version:3}]:key+"纸|✉\n"]));
    const expected=Buffer.from("AIMP-RELAY/1/"+domain+"\0"+canonicalize(doc));
    const encoded=sign({...doc,sig:"not signed",unknown:42,payload:{text:"ignored"}} as never);
    expect(Buffer.from(encoded)).toEqual(expected);
    encoded.fill(0);
    expect(Buffer.from(sign(doc as never))).toEqual(expected);
  }
});

it("keeps request framing and names unambiguous for existing callers",()=>{
  const bytes=(s:string)=>Buffer.from("AIMP-RELAY/1/"+s);
  expect(Buffer.from(linkPollSigningBytes("a.test","code",101))).toEqual(bytes("link-poll\0a.test|code|101"));
  expect(Buffer.from(wsAuthSigningBytes("me","id",102,"n"))).toEqual(bytes("ws-auth\0me|id|102|n"));
  expect(Buffer.from(httpReqSigningBytes("get","/messages?a=1&b=%23",103,"n","sum")))
    .toEqual(bytes("http-req\0GET|/messages?a=1&b=%23|103|n|sum"));
  expect(()=>bloodSessionBytes(7,"unknown")).toThrow();
  expect(()=>bloodSessionBytes(0,"{}","wrong")).toThrow();
});

it("binds approvals, host challenges and private records to independent v1 domains",()=>{
  const approval={schema_version:"1",task_ref:"例",action_type:"read",target:["a"],
    amount:"none",irreversibility:"reversible",artifacts:[],payload:{a:"\n"},constraints:{}};
  expect(Buffer.from(approvalObjectHashInput(approval as never))).toEqual(
    Buffer.from("AIMP/1/approval\0"+canonicalize(approval)));
  const challenge="ab".repeat(32);
  expect(Buffer.from(hostChallenge("to","from",challenge))).toEqual(
    Buffer.from('AIMP-RELAY/1/host-wake\0["to","from","'+challenge+'"]'));
  expect(Buffer.from(fileSigningBytes({b:42,a:"例"},{type:"stored",id:1}))).toEqual(
    Buffer.from('AIMP-FILE/1\0{"signer":{"a":"例","b":42},"value":{"id":1,"type":"stored"}}'));
  expect(()=>fileSigningBytes({},undefined)).toThrow("invalid_file_record");
  expect([signedPrefixes.attachment,signedPrefixes.collaboration,signedPrefixes.joint])
    .toEqual(["AIMP-ATTACH/1\n","AIMP-COLLAB/1\n","AIMP-COLLAB/2\n"]);
});

it("never treats inherited or absent data as part of a signed authorization",()=>{
  const valid={schema_version:"1",task_ref:"job",action_type:"pay",target:["vendor"],
    amount:{amount:"1",currency:"EUR"},irreversibility:"irreversible",artifacts:[],payload:{},constraints:{}};
  expect(validateApprovalObject(valid).ok).toBe(true);
  for (const obj of [Object.create(valid),{...valid,amount:Object.create(valid.amount)},
    {...valid,extra:undefined},{...valid,target:new Array(1)},
    Object.defineProperty({...valid},"task_ref",{value:"hidden",enumerable:false})]) {
    expect(validateApprovalObject(obj).ok).toBe(false);
    expect(()=>approvalObjectHashInput(obj)).toThrow("Invalid ApprovalObject");
  }
});

it("validates a host event like an original WebSocket frame, including hidden data",()=>{
  const now=2000000000000, recipient="a", sender="b";
  const event={type:"host.wake",event:"wake_"+"a".repeat(32),message:"msg_"+now+"_"+"c".repeat(12),
    queued:now,issued:now,expires:now+120000,sender,recipient};
  const check=(e:unknown)=>validHostEvent(e,recipient,sender,now);
  expect(check(event)).toBe(true);
  for(const bad of [{body:undefined},{body:null},{body:""},{sender:undefined},{issued:""+now},
    {queued:new Number(now)},{expires:now+120001},{type:undefined,toJSON:()=>event}]) {
    expect(check({...event,...bad})).toBe(false);
  }
});

it("validates and signs one data-only approval tree without invoking accessors",()=>{
  const valid={schema_version:"1",task_ref:"job",action_type:"read",target:["document"],
    amount:"none",irreversibility:"reversible",artifacts:[],payload:{note:"local"},constraints:{}};
  let calls=0;
  const slot={enumerable:true,get(){calls++;return "read";}};
  for(const obj of [Object.defineProperty({...valid},"action_type",slot),
    {...valid,target:Object.defineProperty(["x"],0,slot)},
    {...valid,payload:{deep:Object.defineProperty({},"note",slot)}},
    {...valid,payload:{toJSON(){calls++;return {};}}},
    {...valid,payload:{when:new Date(0)}}]){
    expect(validateApprovalObject(obj).ok).toBe(false);
    expect(()=>approvalObjectHashInput(obj as never)).toThrow("Invalid ApprovalObject");
  }
  expect(calls).toBe(0);
  const checked=validateApprovalObject(valid);
  valid.target[0]="modified";
  valid.payload.note="changed";
  expect(checked.ok && checked.value.target[0]).toBe("document");
  expect(checked.ok && checked.value.payload.note).toBe("local");
});
