import {bloodNumber} from "@aimp-relay/protocol";
import {excerpt,filterAdvice,localData} from "./local.js";
import {canonical,check,digest,keyOf,slots,tickets,verifyProof,
  type Grid,type Proof,type Review,type Row,type Slot,type Ticket} from "./contract.js";
import type {FileState} from "./runtime.js";
import type {RemoteCheck} from "./storage.js";

export type Completion={
  sent:Record<string,Proof>;
  stored:Record<string,string>;
  results:Record<string,string>;
};
export type Evidence={reports:Partial<Record<Slot,Completion>>;reviews:Partial<Record<Slot,Review[]>>;checks:Record<string,RemoteCheck>};

type Decision={ok?:boolean;error?:string;stored?:Completion["stored"];results?:Completion["results"]};
function evaluate(mode:1|2|3|4,input:object):Decision{
  const data=JSON.stringify(input);
  const prohibited=Number(/\p{Cf}/u.test(data));
  return JSON.parse(localData("evidence",Buffer.from(data),8192,mode,prohibited).toString("utf8"));
}
function hashReviews(reviews:Evidence["reviews"]){
  const hashes:Record<string,string>={};
  for(const slot of slots){
    const list=reviews[slot];
    if(Array.isArray(list))for(const row of list)if(row)hashes[slot+"-"+row.from]=digest(row);
  }
  return hashes;
}
export function report(g:Grid,me:Slot,f:FileState,v:Evidence):Completion{
  const received=Object.fromEntries(Object.entries(f.stored).map(([key,p])=>[key,digest(p)]));
  const outcome=evaluate(2,{work:tickets(g),me,received,sent:f.receipts,reviews:v.reviews,reviewHashes:hashReviews(v.reviews)});
  check(outcome.stored&&outcome.results,outcome.error??"invalid_report");
  return {stored:outcome.stored,results:outcome.results,sent:f.receipts};
}
export function validateReview(g:Grid,by:Slot,data:Review[]){
  check(evaluate(1,{work:tickets(g),by,reviews:data}).ok,"invalid_analysis");
}
export function validateReports(g:Grid,e:Evidence){
  const work=tickets(g),proofHashes:Record<string,string>={};
  for(const t of work){
    const key=keyOf(t);
    const proof=e.reports[t.from]?.sent?.[key];
    if(proof)proofHashes[key]=digest(proof);
  }
  const records={reports:e.reports,reviews:e.reviews};
  const outcome=evaluate(3,{work,...records,proofHashes,reviewHashes:hashReviews(e.reviews)});
  check(outcome.ok,outcome.error??"invalid_report");
  // Do not issue the final digest until every original signed object
  // also authenticates against the named recipient's public key.
  for(const t of work)verifyProof(g,t,e.reports[t.from]!.sent[keyOf(t)]!);
  return digest(records);
}
export function rows(g:Grid,f:FileState,v:Evidence):Row[]{
  const list:Row[]=[];
  for(const t of tickets(g)){
    const k=keyOf(t);
    const candidates=[f.receipts[k],v.reports[t.from]?.sent[k],f.stored[k],f.sent[k]];
    const index=bloodNumber("attach_row",Number(!!candidates[0]),Number(!!candidates[1]),
      Number(!!candidates[2]),Number(!!candidates[3]));
    if(!index)continue;
    const p=candidates[index-1]!;
    const {id,name,sha256,size}=p.intent;
    list.push({...t,id,name,sha256,size,path:p.path,messageId:p.messageId,
      saved:("receipt" in p?(p as Proof).receipt.value.saved:undefined),status:(["received","received","stored","sent"] as const)[index-1]!});
  }
  return list;
}
export function recordResult(t:Ticket,p:Proof){
  return {key:keyOf(t),bytes:p.intent.size,sha256:p.intent.sha256,receipt:canonical(p.receipt)};
}
export function reviewed(t:Ticket,by:Review[],f:FileState){
  return evaluate(4,{work:[t],reviews:by,intent:f.sent[keyOf(t)]?.intent}).ok===true;
}

export const roleLabels={k:"小K",a:"A",b:"B"} as const;

// Each excerpt is taken verbatim from one verified review. Never let the
// synthesis turn pick a speaker or rewrite a quote. Full text stays in reviews.
export function reviewExcerpt(r:Pick<Review,"from"|"by"|"analysis">){
  return roleLabels[r.by]+" 核对 "+roleLabels[r.from]+" 原文节选「"+excerpt(r.analysis)+"」";
}

export function independentAdvice(text:string){
  const keep=filterAdvice(text);
  if(keep===undefined)return text;
  return [keep,"已省略转述各方意见的语句，意见归属以原文为准。"].filter(Boolean).join("\n");
}
