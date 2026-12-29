import { candidates } from "./reply-access.ts";
import { parseFederatedAddress } from "@aimp-relay/protocol";
import type { AimpBridgeClient } from "./client.ts";
import { confirmLocal } from "./confirm-local.ts";

const usage = "owner list | request HANDLE | accept|withdraw|decline|revoke ID";
const idPattern = /^[a-f0-9]{32}$/;
const codePattern = /^[a-f0-9]{12}$/;

// This path is deliberately separate from MCP and never accepts a code as a flag.
export async function owner(client: AimpBridgeClient, args: string[], flags: Record<string,string>,
  confirm = confirmLocal(flags)) {
  const [action="list", target] = args;
  if (args.length > 2 || Object.keys(flags).some(k=> !["data-dir","confirm-stdin"].includes(k))) throw Error(usage);
  const cfg = client.store.requireConfig();
  const self = parseFederatedAddress(cfg.address).handle;
  const {friends,own_agents} = await client.listFriends(cfg.relayUrl);
  const contacts = friends.filter(f=>f.status==="active" && f.handle!==self);
  if (action === "list" && !target) {
    console.log(JSON.stringify({self,address:cfg.address,own_agents,...candidates({own_agents,friends},cfg.address),contacts:contacts.map(f=>({
      handle:f.handle, owner_link:f.owner_link, incoming:f.my_exposed_agents, outgoing:f.peer_exposed_agents,
    }))}));
    return;
  }
  if (!target || !["request","accept","decline","withdraw","revoke"].includes(action)) throw Error(usage);
  const peer = contacts.find(f => action === "request" ? f.handle === target : f.owner_link?.id === target);
  if (!peer || !/^[a-z0-9-]{1,63}$/.test(peer.handle)) throw Error("请先确认双方为好友，再用 owner list 核对关联");
  const link = peer.owner_link;
  if (action === "request") {
    if (link) throw Error("已有关联或申请，请用 owner list 核对");
  } else {
    if (!link || !idPattern.test(target)) throw Error(usage);
    if (action === "revoke" ? link.status!=="active" :
        link.status!=="pending" || link.requester!==(action==="withdraw"?self:peer.handle) ||
        !(link.expires_at && link.expires_at > Date.now())) throw Error("当前账号无法执行此关联操作");
  }
  const summary = "本人账号关联 "+action+"  @"+self+" ↔ @"+peer.handle+"\n"+
    (action==="request" || action==="accept"
      ? "仅关联本人控制的账号。双方已共享的 Agent 默认双向 L3。执行请求仍需本机审批，自动处理需单独启用。配对码只能在本人另一账号输入。"
      : "取消关联或申请后，按原有好友授权通信。");
  const code = await confirm(action,summary, action==="accept" ? "请输入另一账号显示的 12 位配对码" : undefined);
  if (action==="accept" && !codePattern.test(code)) throw Error("配对码无效");
  const current = client.store.requireConfig();
  if (current.deviceId!==cfg.deviceId || current.address!==cfg.address || current.relayUrl!==cfg.relayUrl)
    throw Error("账号已变化，操作已取消");
  const body = action==="request" ? {action,peer:peer.handle} :
    action==="accept" ? {action,id:target,code} : {action,id:target};
  const res = await client.signedFetch("POST","/aimp/v1/owner-links",body,cfg.relayUrl);
  const result = await res.json().catch(()=>null) as {id?:string;status?:string;code?:string;expires_at?:number;error?:string}|null;
  if (!res.ok) {
    const reason = typeof result?.error==="string" && /^[a-z_]{1,80}$/.test(result.error) ? result.error : "owner_link_failed";
    const hint = reason==="owner_link_unavailable"
      ? "，请用 owner list 核对好友和待处理申请，并确认双方都已验证邮箱。可用 device-email status 查看本账号的状态。"
      : "";
    throw Error(reason+" HTTP "+res.status+hint);
  }
  if (!result?.id || !idPattern.test(result.id) || !result.status ||
      (action!=="request" && result.id!==target) ||
      (action==="accept" && result.status!=="active") ||
      (action==="request" && (result.status!=="pending" || !codePattern.test(result.code??"") || !result.expires_at)))
    throw Error("无法确认关联结果，请用 owner list 核对");
  const {id,status} = result;
  console.log(JSON.stringify(action==="request" ? {id,status,code:result.code,expires_at:result.expires_at} : {id,status}));
}
