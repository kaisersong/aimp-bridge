import {generateKeyPairSync,sign} from "node:crypto";
import {fileSigningBytes} from "@aimp-relay/protocol";
import {expect,it} from "vitest";
import {digest,hash,keyOf,lifetime,slots,tickets,validateGrid,type Grid,type Intent,type Peers,type Proof,
  type Receipt,type Review,type Slot} from "../src/attachments/contract.ts";
import {report,reviewed,rows,validateReports,validateReview,type Evidence} from "../src/attachments/evidence.ts";
import {initialFiles} from "../src/attachments/runtime.ts";

function fixture(selected=false,mutate?:(i:Intent,to:Slot)=>void){
  const keys=slots.map(()=>generateKeyPairSync("ed25519"));
  const peers=Object.fromEntries(slots.map((s,i)=>[s,{
    address:"test@"+s+".example",deviceId:"dev_"+String(i+1).repeat(32),
    publicKeyB64:Buffer.from(keys[i]!.publicKey.export({format:"jwk"}).x!,"base64url").toString("base64")
  }])) as Peers;
  const start=Date.now();
  const g:Grid={id:"1".repeat(32),start,until:start+lifetime,peers,lan:"all",
    inputs:selected?["txt","md"]:[],routes:["lan","tailscale","r2"]};
  const work=tickets(g);
  const files={k:initialFiles(),a:initialFiles(),b:initialFiles()};
  const reviews:Record<Slot,Review[]>={k:[],a:[],b:[]};
  const evidence:Evidence={reports:{},reviews,checks:{}};
  let order=0;
  for(const t of work){
    const {from,to,kind,route}=t;
    const id=(++order).toString(16).padStart(32,"0");
    const intent:Intent={type:"aimp-file/1",version:1,card:hash(from+"-"+to+"-"+route),route,
      name:from+"."+kind,id,sha256:hash(from+"."+kind),size:123,
      media:kind==="png"?"image/png":"application/octet-stream",expires:g.until-1};
    mutate?.(intent,to);
    const value:Receipt["value"]={type:"stored",id:intent.id,digest:digest(intent),saved:start+500};
    const signature=sign(null,fileSigningBytes(peers[to],value),keys[slots.indexOf(to)]!.privateKey).toString("base64");
    const proof:Proof={intent,receipt:{value,signature},
      ...(route==="tailscale"?{path:"direct"}:route==="r2"?{messageId:"msg_1_"+id}:{})};
    files[from].receipts[keyOf(t)]=proof;
    files[from].sent[keyOf(t)]={intent};
    files[to].stored[keyOf(t)]=proof;
    const review:Review=reviews[to].find(r=>r.from===from)??{from,by:to,ids:[],digests:{},analysis:"单独核对了原始资料。"};
    if(!review.ids.length)reviews[to].push(review);
    review.ids.push(intent.id);
    review.digests[kind]=intent.sha256;
  }
  for(const slot of slots)evidence.reports[slot]=report(g,slot,files[slot],evidence);
  return {g,work,reviews,files,evidence};
}

it.each([true,false])("requires the signed receipt, matching storage and an attributed review for every route (%s)",selected=>{
  const {g,evidence,work,reviews,files}=fixture(selected);
  validateGrid(g,g.peers);
  expect(work.length).toBe(selected?12:36);
  expect(validateReports(g,evidence)).toBe(digest({reports:evidence.reports,reviews}));
  for(const t of work)expect(reviewed(t,reviews[t.to],files[t.from])).toBe(true);
  expect(rows(g,files.k,evidence).every(r=>r.status==="received")).toBe(true);
  const t=work[0]!,id=keyOf(t),sender=evidence.reports[t.from]!,receiver=evidence.reports[t.to]!;
  const proof=sender.sent[id]!;
  receiver.stored[id]=hash("unrelated");
  expect(()=>validateReports(g,evidence)).toThrow("receiver_mismatch");
  proof.receipt.signature=Buffer.alloc(64).toString("base64");
  receiver.stored[id]=digest(proof);
  expect(()=>validateReports(g,evidence)).toThrow("bad_signature");
});

it("rejects distinct content for the same source across fully countersigned transfers",()=>{
  const {g,evidence}=fixture(true,(intent,to)=>{if(to==="a")intent.sha256=hash("other")});
  expect(()=>validateReports(g,evidence)).toThrow("different_source");
});
it("does not accept unrequested acknowledgements or extra reviewers in the final digest",()=>{
  const {g,evidence,reviews}=fixture(true);
  evidence.reports.a!.results.b=hash("unrequested");
  expect(()=>validateReports(g,evidence)).toThrow("invalid_report");
  delete evidence.reports.a!.results.b;
  Object.assign(reviews,{other:[]});
  expect(()=>validateReports(g,evidence)).toThrow("invalid_report");
});

it("requires unique IDs per reviewer across senders and rejects unsafe or mistagged analysis",()=>{
  const {g,reviews}=fixture();
  const first=reviews.a[0]!,second=reviews.a[1]!;
  for(const bad of [{by:"b"},{extra:true},{digests:{...first.digests,json:hash("wrong kind")}},
    {analysis:"A\u200bB"},{analysis:"a".repeat(1201)},{analysis:"\ud800"},{analysis:"password=test"}]){
    expect(()=>validateReview(g,"a",[{...first,...bad},second] as Review[])).toThrow("invalid_analysis");
  }
  second.ids[0]=first.ids[0]!;
  expect(()=>validateReview(g,"a",reviews.a)).toThrow("invalid_analysis");
});
it("binds the analysis to the original bytes before issuing the sender's report",()=>{
  const {g,work,reviews,files,evidence}=fixture(true);
  const t=work[0]!,r=reviews[t.to][0]!;
  r.digests[t.kind]=hash("changed after review");
  expect(reviewed(t,reviews[t.to],files[t.from])).toBe(false);
  expect(()=>report(g,t.from,files[t.from],evidence)).toThrow("missing_analysis");
  expect(()=>validateReports(g,evidence)).toThrow("evidence_mismatch");
});
