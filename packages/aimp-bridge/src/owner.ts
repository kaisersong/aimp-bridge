import { apiPaths } from "@aimp-relay/protocol";
import { candidates } from "./reply-access.ts";
import {activeEnrollment, commandOptions} from "./cli-options.ts";
import {consentResponse} from "./consent-reply.ts";
import { bloodNumber,bloodText,consentPrompt,parseFederatedAddress,planConsent } from "@aimp-relay/protocol";
import type { AimpBridgeClient } from "./client.ts";
import { confirmLocal } from "./confirm-local.ts";

const usage = "owner list | request HANDLE | accept|withdraw|decline|revoke ID";

// This path is deliberately separate from MCP and never accepts a code as a flag.
export async function owner(client: AimpBridgeClient, args: string[], flags: Record<string,string>,
  confirm = confirmLocal(flags)) {
  const [action="list", target] = args;
  if(commandOptions("owner",flags,args.length)!==1) throw Error(usage);
  const verb=bloodText("consent_command",32,1,action,args.length,0);
  if(verb==="invalid")throw Error(usage);
  const cfg = client.store.requireConfig();
  const current=activeEnrollment(client.store,cfg);
  const self = parseFederatedAddress(cfg.address).handle;
  const assertCurrent=()=>{if(!current())throw Error("账号已变化，操作已取消")};
  if(self!==cfg.handle)throw Error("enrollment_changed");
  const {friends,own_agents} = await client.listFriends(cfg.relayUrl,current);
  assertCurrent();
  const contacts=friends.filter(f=>bloodNumber("owner_contact",f.status,f.handle,Number(f.handle===self))===1);
  if (verb==="list") {
    console.log(JSON.stringify({self,address:cfg.address,own_agents,...candidates({own_agents,friends},cfg.address),contacts:contacts.map(f=>({
      handle:f.handle, owner_link:f.owner_link, incoming:f.my_exposed_agents, outgoing:f.peer_exposed_agents,
    }))}));
    return;
  }
  const choose=()=>consentPrompt("owner",{action,target,actor:self,
    contacts:contacts.map(({handle,status,owner_link})=>({handle,status,owner_link}))});
  const plan=choose();
  if (plan<16) throw Error([usage,"请先确认双方为好友，再用 owner list 核对关联",
    "已有关联或申请，请用 owner list 核对","当前账号无法执行此关联操作"][plan] ?? usage);
  const peer=contacts[plan-16];
  if (!peer || !target) throw Error(usage);
  const selected=JSON.stringify(peer);
  const summary = "本人账号关联 "+action+"  @"+self+" ↔ @"+peer.handle+"\n"+
    (action==="request" || action==="accept"
      ? "仅关联本人控制的账号。双方已共享的 Agent 默认双向 L3。执行请求仍需本机审批，自动处理需单独启用。配对码只能在本人另一账号输入。"
      : "取消关联或申请后，按原有好友授权通信。");
  const code = await confirm(action,summary, action==="accept" ? "请输入另一账号显示的 12 位配对码" : undefined);
  assertCurrent();
  if(choose()!==plan || selected!==JSON.stringify(peer))throw Error("当前账号无法执行此关联操作");
  const body = action==="request" ? {action,peer:peer.handle} :
    action==="accept" ? {action,id:target,code} : {action,id:target};
  const operation=planConsent("owner",JSON.stringify(body),self);
  if (!operation.ok || operation.action!==action)
    throw Error(action==="accept" ? "配对码无效" : usage);
  const res = await client.signedFetch("POST",apiPaths.ownerLink,body,cfg.relayUrl,current);
  const receipt=await consentResponse(res,"owner",self,action,target,assertCurrent);
  if(!receipt.ok){
    if(res.ok)throw Error("无法确认关联结果，请用 owner list 核对");
    const reason=receipt.reason??"owner_link_failed";
    const hint = reason==="owner_link_unavailable"
      ? "，请用 owner list 核对好友和待处理申请，并确认双方都已验证邮箱。可用 device-email status 查看本账号的状态。"
      : "";
    throw Error(reason+" HTTP "+res.status+hint);
  }
  const result=receipt.value;
  const {id,status} = result;
  console.log(JSON.stringify(receipt.pairing ? {id,status,code:result.code,expires_at:result.expires_at} : {id,status}));
}
