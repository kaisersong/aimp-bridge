import { parseFederatedAddress, type PermissionTier } from "@aimp-relay/protocol";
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
const idPattern=/^[a-f0-9]{32}$/;
const reasonOK=(s:string|undefined)=>!!s?.trim() && s.length<=120 && !/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(s);
const newLevel=(current:PermissionTier,wanted:PermissionTier)=>current>wanted?current:wanted;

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
  const cfg=client.store.requireConfig(), me=parseFederatedAddress(cfg.address);
  if (me.handle!==self) throw Error("enrollment_changed");
  const gate=taskGate(client,me.normalized);
  const data=await client.listFriends(gate.relay,gate.check);
  gate.current();
  const {friends,own_agents}=data;
  const [action="list",target,agent,tier]=args;
  const requests=friends.flatMap(f=>f.permission_requests??[]);
  const pairs=friends.flatMap(f=>f.bilateral_requests??[]);
  if(action==="list" && args.length<=1 && reason===undefined){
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
  const paired=action.endsWith("-both");
  if (paired && data.bilateral_v1!==true) throw Error("Relay 未提供双向授权，未进行任何变更");
  if(action==="accept-both"||action==="decline-both"||action==="withdraw-both"){
    const r=pairs.find(x=>x.id===target && x.status==="pending" && x.expires_at>Date.now() &&
      (action==="withdraw-both"?x.requester_handle:x.recipient_handle)===self);
    if (!r || !idPattern.test(r.id) || args.length!==2 || reason!==undefined) throw Error("无此待处理双向申请，请刷新 permissions");
    input={action:action==="accept-both"?"accept_both":action==="decline-both"?"decline_both":"withdraw_both",id:r.id};
    summary=pairSummary(r,me.domain);
  }else if(action==="accept"||action==="decline"||action==="withdraw"){
    const r=requests.find(x=>x.id===target && x.status==="pending" && x.expires_at>Date.now() && (action==="withdraw"?x.friend_handle:x.owner_handle)===self);
    if(!r || !idPattern.test(r.id) || args.length!==2 || reason!==undefined) throw new Error("无此待处理申请，请刷新 permissions");
    input={action,id:r.id};
    summary=r.friend_handle+" → "+r.agent_id+"@"+r.owner_handle+" "+r.tier+" "+labels[r.tier]+" "+JSON.stringify(r.reason);
  }else if(args.length===4 && target && agent && (action==="request-both" || action==="request") &&
    (tier==="L2"||tier==="L3") && reasonOK(reason)) {
    const addr=agent+"@"+target+"."+me.domain;
    if(parseFederatedAddress(addr).normalized!==addr)throw Error(usage);
    const route=proposalRoute(data,me.normalized,addr,tier);
    if (paired) {
      if(!("bilateral" in route) || !route.bilateral || route.bilateral.status!=="local_confirmation_required" ||
          !route.outbound_tier || !route.return_tier) throw Error("未申请。请核对双向共享、现有等级及待处理申请");
      input={action:"request_both",peer:target,agent,return_agent:me.agentName,tier,reason:reason!.trim(),
        outbound_tier:route.outbound_tier,return_tier:route.return_tier};
      summary=pairSummary({requester_handle:self,requester_agent:me.agentName,recipient_handle:target,
        recipient_agent:agent,...input,id:"",status:"pending",expires_at:0},me.domain);
    } else {
      if (!route.outbound_tier || route.outbound_tier>=tier) throw Error("无需申请或对方尚未共享该 Agent");
      input={action:"request",peer:target,agent,tier,reason:reason!.trim()};
      summary=self+" → "+addr+" "+tier+" "+labels[tier]+" "+JSON.stringify(input.reason);
    }
  }else if(args.length===4 && target && agent && action==="lower" && (tier==="L1"||tier==="L2") && reason===undefined){
    input={action,peer:target,agent,tier};
    summary=target+" → "+agent+"@"+self+" "+tier+" "+labels[tier];
  }else throw new Error(usage);
  const scope=paired?"双方各自授权对方账号下所有设备访问上列 Agent。双方确认后生效，保留更高等级。":"仅此方向，适用于申请账号下所有设备。";
  await confirm(action,summary+"\n"+scope+"不会自动执行任务。");
  gate.current();
  console.log(JSON.stringify(await client.changePermission(input,gate)));
}
