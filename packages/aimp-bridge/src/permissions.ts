import { bloodText, consentPrompt, parseFederatedAddress, planConsent, type PermissionTier } from "@aimp-relay/protocol";
import { confirmLocal } from "./confirm-local.ts";
import { proposalRoute, taskGate } from "./preflight.ts";
import type { AimpBridgeClient } from "./client.ts";

export interface PermissionRequest {
  id: string;
  owner_handle: string;
  friend_handle: string;
  agent_id: string;
  reason: string;
  tier: "L2"|"L3";
  status: "pending"|"accepted"|"declined"|"withdrawn"|"expired"|"lowered";
  expires_at: number;
}

export type BilateralRequest = {
  id:string; requester_handle:string; requester_agent:string; recipient_handle:string; recipient_agent:string;
  tier:"L2"|"L3"; outbound_tier:"L1"|"L2"|"L3"; return_tier:"L1"|"L2"|"L3";
  status:"pending"|"accepted"|"withdrawn"|"declined"|"expired"|"invalidated";
  reason:string; expires_at:number;
};

export type PermissionAction =
  | {action:"request_both";peer:string;agent:string;return_agent:string;outbound_tier:PermissionTier;return_tier:PermissionTier;tier:"L2"|"L3";reason:string}
  | {action:"accept_both"|"decline_both"|"withdraw_both";id:string}
  | {action:"request";peer:string;agent:string;tier:"L2"|"L3";reason:string}
  | {action:"accept"|"decline"|"withdraw";id:string}
  | {action:"lower";peer:string;agent:string;tier:"L1"|"L2"};

const usage="permissions [list | request-both HANDLE AGENT L2|L3 --reason TEXT | request HANDLE AGENT L2|L3 --reason TEXT | accept-both|decline-both|withdraw-both ID | accept|decline|withdraw ID | lower HANDLE AGENT L1|L2]";
const labels={L1:"仅沟通",L2:"提案与交付",L3:"执行请求仍需本机审批"};
const newLevel=(current:PermissionTier,wanted:PermissionTier)=>bloodText("consent_tier",2,current,wanted);

export function pairSummary(r:BilateralRequest,domain:string) {
  const a=r.requester_handle, b=r.recipient_handle;
  const goal=r.tier;
  return [
    "双向协作 · 至少 "+goal+" · "+labels[goal],
    "@"+a+" → "+r.recipient_agent+"@"+b+"."+domain+"  "+r.outbound_tier+" → "+newLevel(r.outbound_tier,goal),
    "@"+b+" → "+r.requester_agent+"@"+a+"."+domain+"  "+r.return_tier+" → "+newLevel(r.return_tier,goal),
    "用途 "+JSON.stringify(r.reason),
  ].join("\n");
}

// Only the local terminal handles the consent action. An MCP preview cannot submit it.
export async function permissions(client:AimpBridgeClient, self:string, args:string[], reason?:string,
  confirm=confirmLocal({})) {
  const [action="list",target,agent,tier]=args;
  const verb=bloodText("consent_command",32,0,action,args.length,Number(reason!==undefined));
  if(verb==="invalid")throw Error(usage);
  const cfg=client.store.requireConfig(), me=parseFederatedAddress(cfg.address);
  if (me.handle!==self) throw Error("enrollment_changed");
  const gate=taskGate(client,me.normalized);
  const data=await client.listFriends(gate.relay,gate.check);
  gate.current();
  const {friends,own_agents}=data;
  const requests=friends.flatMap(f=>f.permission_requests??[]);
  const pairs=friends.flatMap(f=>f.bilateral_requests??[]);
  if(verb==="list"){
    for(const a of own_agents??[]) {
      if (a.address!==me.normalized)
        console.log("同账号 ↔ "+a.address,a.tier,labels[a.tier]);
    }
    for(const f of friends){
      console.log(f.handle, f.status, f.owner_link?.status==="active" ? "本人关联" : "");
      for(const a of f.my_exposed_agents??[]) console.log("  "+f.handle+" → "+a.address, a.tier, labels[a.tier]);
      for(const a of f.peer_exposed_agents??[]) {
        const route=proposalRoute(data,me.normalized,a.address);
        console.log("  "+self+" → "+a.address, a.tier, labels[a.tier]);
        console.log("  发任务 "+(route.outbound_tier??"未知")+" · 收结果 "+(route.return_tier??"未共享或未知")+" · "+
          (route.proposal_round_trip?"往返权限满足，自动处理需另行启用":"无法确认任务往返"));
      }
    }
    for(const r of requests) console.log(r.status,r.id,r.friend_handle+" → "+r.agent_id+"@"+r.owner_handle,r.tier,JSON.stringify(r.reason),new Date(r.expires_at).toISOString());
    for(const r of pairs) console.log(r.status,r.id,pairSummary(r,me.domain),new Date(r.expires_at).toISOString());
    return;
  }
  let input:PermissionAction;
  let summary:string;
  const paired=verb.endsWith("_both");
  const addr=agent+"@"+target+"."+me.domain;
  const request=verb==="request" || verb==="request_both";
  const route=request && (tier==="L2" || tier==="L3")
    ? proposalRoute(data,me.normalized,addr,tier) : undefined;
  const choose=()=>consentPrompt("permission",{actor:self,action,target,agent,tier,reason,argc:args.length,
    bilateral:data.bilateral_v1===true ? "enabled" : "",rows:request ? [] : paired ? pairs : requests,
    outbound:route?.outbound_tier,back:route?.return_tier,state:route?.bilateral?.status});
  const decision=choose();
  if (decision<10) {
    const messages:Record<number,string>={
      4:"Relay 未提供双向授权，未进行任何变更",5:"未申请。请核对双向共享、现有等级及待处理申请",
      6:"无需申请或对方尚未共享该 Agent",7:"无此待处理双向申请，请刷新 permissions",8:"无此待处理申请，请刷新 permissions",
    };
    throw Error(messages[decision] ?? usage);
  }
  if (decision>=16 && paired) {
    const r=pairs[decision-16]!;
    input={action:verb as "accept_both"|"decline_both"|"withdraw_both",id:r.id};
    summary=pairSummary(r,me.domain);
  } else if (decision>=16) {
    const r=requests[decision-16]!;
    input={action:action as "accept"|"decline"|"withdraw",id:r.id};
    summary=r.friend_handle+" → "+r.agent_id+"@"+r.owner_handle+" "+r.tier+" "+labels[r.tier]+" "+JSON.stringify(r.reason);
  } else if (decision===12) {
    input={action:"request_both",peer:target!,agent:agent!,return_agent:me.agentName,tier:tier as "L2"|"L3",
      reason:reason!.trim(),outbound_tier:route!.outbound_tier!,return_tier:route!.return_tier!};
    summary=pairSummary({requester_handle:self,requester_agent:me.agentName,recipient_handle:target!,
      recipient_agent:agent!,...input,id:"",status:"pending",expires_at:0},me.domain);
  } else if (decision===11) {
    input={action:"request",peer:target!,agent:agent!,tier:tier as "L2"|"L3",reason:reason!.trim()};
    summary=self+" → "+addr+" "+input.tier+" "+labels[input.tier]+" "+JSON.stringify(input.reason);
  } else if (decision===10) {
    input={action:"lower",peer:target!,agent:agent!,tier:tier as "L1"|"L2"};
    summary=target+" → "+agent+"@"+self+" "+input.tier+" "+labels[input.tier];
  } else throw Error(usage);
  const plan=planConsent("permission",JSON.stringify(input),self,me.agentName);
  if (!plan.ok || plan.action!==input.action || verb!==input.action) throw Error(usage);
  const row=()=>JSON.stringify((paired?pairs:requests)[decision-16]);
  const selected=row();
  const scope=paired?"双方各自授权对方账号下所有设备访问上列 Agent。双方确认后生效，保留更高等级。":"仅此方向，适用于申请账号下所有设备。";
  await confirm(action,summary+"\n"+scope+"不会自动执行任务。");
  gate.current();
  if(choose()!==decision || selected!==row())
    throw Error(paired?"无此待处理双向申请，请刷新 permissions":"无此待处理申请，请刷新 permissions");
  const result=await client.changePermission(input,gate);
  gate.current();
  console.log(JSON.stringify(result));
}
