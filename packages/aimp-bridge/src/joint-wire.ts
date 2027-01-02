import {signedPrefixes,bloodNumber,bloodText} from "@aimp-relay/protocol";
import { createHash } from "node:crypto";
import { redactOutboundSecrets } from "./security.ts";

export const jointPrefix=signedPrefixes.joint;
export const digest=(s:string)=>createHash("sha256").update(s).digest("hex");
export const jointThread=(id:string,slot:string)=>"collab_"+id+"_"+slot;
export const slots=["a","b"] as const;
export type Slot=(typeof slots)[number];
export const opposite=(slot:Slot):Slot=>slot==="a"?"b":"a";
export const packetId=(id:unknown):id is string=>typeof id==="string" && id.length<=128 &&
  bloodNumber("packet_name",id)===1;
export const validText=(text:unknown,max:number):text is string=>typeof text==="string" && text.length<=max &&
  bloodNumber("joint_text",text,max)===1 && !redactOutboundSecrets(text).redactedCount;

// Only an index into this list crosses the host trust boundary. The host
// selects the division; it cannot add a file, an invented source or routing.
export const focuses={
  scope:"任务范围、需求边界与必须明确的条件",
  correctness:"关键判断的正确性、可能误判的场景和纠正方式",
  risks:"风险、授权边界、失败情形与人工确认要求",
  verification:"验证证据、证据缺口、可复现检查和验收标准",
  implementation:"实施方案、依赖和可行性",
  delivery:"交付决策、阻断项、放行条件及回退措施",
  alternatives:"可选方案、取舍和反例",
  users:"用户视角、具体操作及易懂的提示语",
} as const;
export type Focus=keyof typeof focuses;
export type Plan={focus_a:Focus;focus_b:Focus};
export function taskFor(focus:Focus) {
  return "只负责"+focuses[focus]+"。依据原始资料给出具体意见，区分事实、推断和建议。保留分歧，明确结论和理由。";
}

export function jointContext(id:string,coordinator:string,a:string,b:string,project:string,goal:string,
  until:number,hashA:string,hashB:string) {
  return digest(JSON.stringify([2,id,coordinator,a,b,project,goal,until,hashA,hashB]));
}

export function frame(coordinator:string,project:string,packet:object) {
  return jointPrefix+JSON.stringify({coordinator,project,...packet});
}

export function readFrame(body:string,coordinator:string,project:string) {
  if (!body.startsWith(jointPrefix) || !validText(body,4000)) return;
  try {
    const value=JSON.parse(body.slice(jointPrefix.length));
    if (value.coordinator!==coordinator || value.project!==project) return;
    const {coordinator:_,project:_tag,...data}=value;
    if (frame(coordinator,project,data)!==body) return;
    return data;
  } catch { return; }
}

export type CrossReferences={
  draft_id:string;peer_draft_id:string;review_id:string;peer_review_id:string;
  peer_draft_hash:string;review_hash:string;
};
export type JointResult={
  id:string;slot:Slot;kind:"result";context:string;draft:string;review:string;revision:string;refs:CrossReferences;
};
export type JointFailure={
  id:string;slot:Slot;kind:"failure";context:string;step:"draft"|"review"|"result";
  code:"timeout"|"model_error"|"invalid_output";attempt:1|2;
};
export function reviewsDraft(review:string,draft:string,minQuote=8) {
  const compact=(s:string)=>s.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]/gu,"");
  return bloodNumber("review_quote",Buffer.from(compact(draft),"utf16le"),
    Buffer.from(compact(review),"utf16le"),minQuote)===1;
}

export function readOutcome(body:string, coordinator:string, project:string, id:string,slot:Slot,context:string):
  JointResult|JointFailure|undefined {
  const x=readFrame(body,coordinator,project);
  if (!x)return;
  const outcome=bloodNumber("joint_outcome",JSON.stringify(x),id,slot,context);
  if(outcome===1)return x as JointFailure;
  if(outcome!==2 || !reviewsDraft(x.review,x.draft) ||
      [x.draft,x.review,x.revision].some(text=>redactOutboundSecrets(text).redactedCount)) return;
  return x as JointResult;
}

export function reciprocal(a:JointResult,b:JointResult) {
  const evidence=({id,slot,context,refs,draft,review}:JointResult)=>({
    id,slot,context,refs,draftHash:digest(draft),reviewHash:digest(review),
  });
  return bloodNumber("reciprocal",JSON.stringify({a:evidence(a),b:evidence(b)}))===1;
}

// Only verified routing data goes into the evidence table. A result contains
// the comment its author *received*, but review_id names the one they *sent*.
// Never ask a model to reconstruct directions from the order of the replies.
export function jointEvidence(scope:{self:string;a:string;b:string},
  participants:Record<Slot,{assignment:string;result:string;outcome:JointResult}>) {
  if (!reciprocal(participants.a.outcome,participants.b.outcome)) return;
  const {self,a,b}=scope;
  const records=Object.fromEntries(slots.map(slot=>{
    const {assignment,result,outcome:{refs}}=participants[slot];
    return [slot,{assignment,result,draft:refs.draft_id,review:refs.review_id}];
  }));
  const table=bloodText("joint_table",16384,JSON.stringify({self,a,b,records}));
  return table==="!"?undefined:table;
}
