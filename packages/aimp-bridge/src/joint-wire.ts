import { createHash } from "node:crypto";
import { redactOutboundSecrets } from "./security.ts";

export const jointPrefix="AIMP-COLLAB/2\n";
export const digest=(s:string)=>createHash("sha256").update(s).digest("hex");
export const jointThread=(id:string,slot:string)=>"collab_"+id+"_"+slot;
export const slots=["a","b"] as const;
export type Slot=(typeof slots)[number];
export const opposite=(slot:Slot):Slot=>slot==="a"?"b":"a";
export const projectPattern=/^[a-zA-Z0-9_-]{1,64}$/;
export const packetId=(id:unknown):id is string=>typeof id==="string" && /^msg_[0-9]+_[0-9a-z]+$/.test(id) && id.length<=128;
export const validText=(text:unknown,max:number):text is string=>typeof text==="string" && text.trim().length>0 &&
  text.length<=max && !/[\u0000-\u0008\u000b-\u001f\u007f]/.test(text) && !redactOutboundSecrets(text).redactedCount;
export const exactKeys=(data:object,names:string)=>Object.keys(data).sort().join(",")===names;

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
  const source=compact(draft), answer=compact(review);
  if (answer.length<15 || answer===source || !source) return false;
  const n=Math.min(minQuote,source.length);
  for (let i=0;i<=source.length-n;i++) {
    if (answer.includes(source.slice(i,i+n))) return true;
  }
  return false;
}

export function readOutcome(body:string, coordinator:string, project:string, id:string,slot:Slot,context:string):
  JointResult|JointFailure|undefined {
  const x=readFrame(body,coordinator,project);
  if (!x || x.id!==id || x.slot!==slot || x.context!==context) return;
  if (x.kind==="failure" && exactKeys(x,"attempt,code,context,id,kind,slot,step") &&
      ["timeout","model_error","invalid_output"].includes(x.code) && ["draft","review","result"].includes(x.step) &&
      (x.attempt===2 || (x.attempt===1 && x.code!=="timeout"))) return x as JointFailure;
  if (x.kind!=="result" || !exactKeys(x,"context,draft,id,kind,refs,review,revision,slot") ||
      !validText(x.draft,1100) || !validText(x.review,800) || !validText(x.revision,1400) ||
      x.draft.trim()===x.revision.trim() || !reviewsDraft(x.review,x.draft)) return;
  const r=x.refs;
  if (!r || !exactKeys(r,"draft_id,peer_draft_hash,peer_draft_id,peer_review_id,review_hash,review_id") ||
      ![r.draft_id,r.peer_draft_id,r.review_id,r.peer_review_id].every(packetId) ||
      new Set([r.draft_id,r.peer_draft_id,r.review_id,r.peer_review_id]).size!==4 ||
      ![r.peer_draft_hash,r.review_hash].every(h=>typeof h==="string" && /^[a-f0-9]{64}$/.test(h))) return;
  return x as JointResult;
}

export function reciprocal(a:JointResult,b:JointResult) {
  const matches=(own:JointResult,peer:JointResult)=>own.refs.draft_id===peer.refs.peer_draft_id &&
    own.refs.review_id===peer.refs.peer_review_id && own.refs.peer_draft_hash===digest(peer.draft) &&
    own.refs.review_hash===digest(peer.review);
  return a.slot==="a" && b.slot==="b" && a.context===b.context && a.id===b.id && matches(a,b) && matches(b,a);
}

// Only verified routing data goes into the evidence table. A result contains
// the comment its author *received*, but review_id names the one they *sent*.
// Never ask a model to reconstruct directions from the order of the replies.
export function jointEvidence(scope:{self:string;a:string;b:string},
  participants:Record<Slot,{assignment:string;result:string;outcome:JointResult}>) {
  const rows:string[]=[];
  const seen=new Set<string>();
  if (!reciprocal(participants.a.outcome,participants.b.outcome)) return;
  for(const phase of ["分工","初稿","互评","修订回传"] as const) {
    for(const slot of slots) {
      const {assignment,result,outcome}=participants[slot];
      const peer=opposite(slot);
      const from=phase==="分工"?scope.self:scope[slot];
      const to=phase==="分工"?scope[slot]:phase==="修订回传"?scope.self:scope[peer];
      const id=phase==="分工"?assignment:phase==="初稿"?outcome.refs.draft_id:
        phase==="互评"?outcome.refs.review_id:result;
      if (!packetId(id) || seen.has(id) || /[|\r\n]/.test(from+to)) return;
      seen.add(id);
      rows.push(["",phase,from,to,id,""].join("|"));
    }
  }
  return ["|阶段|发送方|接收方|消息编号|","|---|---|---|---|",...rows].join("\n");
}
