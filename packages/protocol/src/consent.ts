import { bloodNumber, bloodText } from "./network-core.ts";

import { consentOutcomes as decisions } from "./outcomes.generated.ts";
export {consentLimits} from "./outcomes.generated.ts";
type Plans = typeof decisions;
type Action = keyof Plans[0] | keyof Plans[1];
type ConsentEffect = Plans[0][keyof Plans[0]] | Plans[1][keyof Plans[1]];
export type ConsentPlan = {
  ok:true; action:Action; status:ConsentEffect["status"]; effect:ConsentEffect; data:Record<string,unknown>; reason:string;
};
export function consentApplied(plan:ConsentPlan,decisions:number,writes=0) {
  return bloodNumber("consent_applied",decisions,writes,plan.effect.writes)===1;
}
type Refused = {ok:false; error:string};

export function planConsent(kind:"permission"|"owner", raw:string, actor:string, device=""): ConsentPlan | Refused {
  // The original JSON goes to an isolated guest. Never accept an action the
  // host decoder interprets differently. No credentials or requests are cached.
  try {
    if (/[\uD800-\uDFFF]/u.test(raw)) return {ok:false,error:"invalid_json"};
    if(kind!=="permission" && kind!=="owner")return {ok:false,error:"invalid_request"};
    const action=bloodText("consent",48,Number(kind==="owner"),raw,actor,device);
    const allowed:Readonly<Record<string,ConsentEffect>>=decisions[kind==="owner"?1:0];
    if (!Object.hasOwn(allowed,action)) return {ok:false,error:action};
    const effect=allowed[action]!;
    const data=JSON.parse(raw) as Record<string,unknown>;
    if (data.action!==action) return {ok:false,error:"invalid_json"};
    const approved=action as Action;
    return {ok:true,action:approved,status:effect.status,effect:{...effect},data,
      reason:typeof data.reason==="string" ? data.reason.trim() : ""};
  } catch { return {ok:false,error:"invalid_json"}; }
}

// Prompts never submit anything. Role, freshness and selected row are
// evaluated in the same policy module as the matching mutation receipt.
export function consentPrompt(kind:"permission"|"owner",input:object):number {
  try { return bloodNumber("consent_prompt",JSON.stringify({...input,kind,now:Date.now()})); }
  catch { return 0; }
}
export function consentReceipt(kind:"permission"|"owner",action:string,id:string|undefined,row:unknown):number {
  try { return bloodNumber("consent_receipt",JSON.stringify({kind,action,id,row,now:Date.now()})); }
  catch { return 0; }
}
