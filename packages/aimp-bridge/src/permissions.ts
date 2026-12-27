import { createInterface } from "node:readline/promises";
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

export type PermissionAction =
  | {action:"request";peer:string;agent:string;tier:"L2"|"L3";reason:string}
  | {action:"accept"|"decline"|"withdraw";id:string}
  | {action:"lower";peer:string;agent:string;tier:"L1"|"L2"};

// No MCP entrypoint: the local user must see the exact direction, Agent and tier.
export async function permissions(client:AimpBridgeClient, self:string, args:string[], reason?:string){
  const {friends,own_agents}=await client.listFriends();
  const [action="list",target,agent,tier]=args;
  const labels={L1:"仅沟通",L2:"提案与交付",L3:"执行请求仍需本机审批"};
  const requests=friends.flatMap(f=>f.permission_requests??[]);
  if(action==="list"){
    for(const a of own_agents??[]) {
      if (a.address!==client.store.requireConfig().address)
        console.log("同账号 ↔ "+a.address,a.tier,labels[a.tier]);
    }
    for(const f of friends){
      console.log(f.handle, f.status, f.owner_link?.status==="active" ? "本人关联" : "");
      for(const a of f.my_exposed_agents??[]) console.log("  "+f.handle+" → "+a.address, a.tier, labels[a.tier]);
      for(const a of f.peer_exposed_agents??[]) console.log("  "+self+" → "+a.address, a.tier, labels[a.tier]);
    }
    for(const r of requests) console.log(r.status,r.id,r.friend_handle+" → "+r.agent_id+"@"+r.owner_handle,r.tier,JSON.stringify(r.reason),new Date(r.expires_at).toISOString());
    return;
  }
  let input:PermissionAction;
  let summary:string;
  if(action==="accept"||action==="decline"||action==="withdraw"){
    const r=requests.find(x=>x.id===target && x.status==="pending" && (action==="withdraw"?x.friend_handle:x.owner_handle)===self);
    if(!r) throw new Error("无此待处理申请，请刷新 permissions");
    input={action,id:r.id};
    summary=r.friend_handle+" → "+r.agent_id+"@"+r.owner_handle+" "+r.tier+" "+labels[r.tier]+" "+JSON.stringify(r.reason);
  }else if(target && agent && action==="request" && (tier==="L2"||tier==="L3") && reason?.trim()){
    input={action,peer:target,agent,tier,reason};
    summary=self+" → "+agent+"@"+target+" "+tier+" "+labels[tier]+" "+JSON.stringify(reason);
  }else if(target && agent && action==="lower" && (tier==="L1"||tier==="L2")){
    input={action,peer:target,agent,tier};
    summary=target+" → "+agent+"@"+self+" "+tier+" "+labels[tier];
  }else throw new Error("permissions [list | request HANDLE AGENT L2|L3 --reason TEXT | accept|decline|withdraw ID | lower HANDLE AGENT L1|L2]");
  if(!process.stdin.isTTY||!process.stdout.isTTY) throw new Error("需要交互式终端确认");
  const rl=createInterface({input:process.stdin,output:process.stdout});
  try{
    console.log(summary+"\n该方向适用于申请账号下的所有设备。不会自动执行任务。");
    if((await rl.question("输入 "+action+" 确认，其他输入取消 > ")).trim()!==action)return;
    console.log(JSON.stringify(await client.changePermission(input)));
  }finally{rl.close();}
}
