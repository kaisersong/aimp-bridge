import { checkedPlan } from "./blood-engine.ts";
import { parseArgs } from "node:util";
import {
  bloodBilateral, bloodDiagnose, parseFederatedAddress,
  type FederatedAddress, type PermissionTier,
} from "@aimp-relay/protocol";
import { AimpBridgeClient, resolveRelayUrl, type FriendDirectory } from "./client.ts";
import { BridgeStore, type BridgeConfig } from "./store.ts";

const usage = "aimp-bridge preflight <address> --flow proposal-return [--json] [--data-dir <dir>]";
const warning = "检查仅反映刚才读到的授权。它不验证收件设备，也不能确认对方启用了自动回复。降低权限可以阻止新的不合规发送，已排队或已送达的消息可能仍可见。";
const advice = {
  check_usage: "仅支持同一 Relay 下两个不同 Agent 的纯文本提案和原路交付。用法 " + usage,
  check_enrollment: "无法核实权限。请检查当前设备的登录状态、Relay 配置和网络。",
  check_contact: "请核对收件地址和联系人共享设置。",
  request_access_to_peer_agent: "如需发提案，由你申请访问对方这个 Agent 的 L2 权限，由对方确认。",
  review_my_sharing: "如需原路交付，请先决定是否向对方账号开放当前发起 Agent，再由对方申请 L2。",
  peer_requests_access_to_my_agent: "如需原路交付，由对方申请访问你当前发起 Agent 的 L2 权限，由你确认。",
  request_bilateral: "可在本机发起双向协作申请。双方核对去程和回程后生效，保留已有更高等级。",
  await_decision: "已有涉及该 Agent 的权限申请，请先处理或等待对方确认。",
  local_review: "检查时两个方向的档位均符合，仍需本地评审。这不代表对方已接单。",
};

type TierCheck = "tier_matched" | "tier_insufficient";
type Diagnosis = {
  outbound: TierCheck | "unsupported" | "unknown" | "unavailable";
  return?: TierCheck | "return_not_shared";
  next: keyof typeof advice;
  outbound_tier?: PermissionTier;
  return_tier?: PermissionTier | null;
  proposal_round_trip?: boolean;
};
type Friends = Awaited<ReturnType<AimpBridgeClient["listFriends"]>>["friends"];
const unknown: Diagnosis = { outbound: "unknown", next: "check_enrollment" };
const unavailable: Diagnosis = { outbound: "unavailable", next: "check_contact" };
const unsupported: Diagnosis = { outbound: "unsupported", next: "check_usage" };

// Validate the target relationship before evaluating either direction. An empty
// array means no exposure. An absent array is an incomplete, unusable response.
function tierFor(
  friend: Friends[number],
  direction: "peer_exposed_agents" | "my_exposed_agents",
  target: FederatedAddress,
): PermissionTier | undefined {
  const agents = friend[direction];
  if (!Array.isArray(agents)) throw new Error("missing_exposures");
  const seen = new Set<string>();
  let tier: PermissionTier | undefined;
  for (const row of agents) {
    const address = parseFederatedAddress(row.address);
    if (address.handle !== target.handle || address.domain !== target.domain ||
        row.agent_id !== address.agentName ||
        (direction === "peer_exposed_agents" && !("owner_handle" in row)) ||
        ("owner_handle" in row && row.owner_handle !== address.handle) ||
        !["L1", "L2", "L3"].includes(row.tier) || seen.has(address.normalized)) {
      throw new Error("inconsistent_exposure");
    }
    seen.add(address.normalized);
    if (address.normalized === target.normalized) tier = row.tier;
  }
  return tier;
}

function tierNumber(tier?: PermissionTier | null) {
  return tier ? ["L1","L2","L3"].indexOf(tier) + 1 : 0;
}

export function diagnose(friends: Friends, self: FederatedAddress, peer: FederatedAddress): Diagnosis {
  const matches = friends.filter(f => f.handle.toLowerCase() === peer.handle);
  if (matches.length > 1) return unknown;
  const friend = matches[0];
  if (!friend || friend.status === "pending_inviter_confirm" || friend.status === "removed") return unavailable;
  if (friend.handle !== peer.handle || friend.status !== "active") return unknown;

  const forward = tierFor(friend, "peer_exposed_agents", peer);
  if (!forward) return unavailable;
  const reverse = tierFor(friend, "my_exposed_agents", self);
  const link = friend.owner_link?.status !== "active" ? 0 : /^[a-f0-9]{32}$/.test(friend.owner_link.id) ? 1 : 2;
  const decision = bloodDiagnose(tierNumber(forward), tierNumber(reverse), link);
  if (decision === 0) return unknown;
  if (decision === 1) return unavailable;
  const outbound = decision < 5 ? "tier_insufficient" : "tier_matched";
  const back = decision === 2 || decision === 5 ? "return_not_shared" :
    decision === 3 || decision === 6 ? "tier_insufficient" : "tier_matched";
  const next: Diagnosis["next"] = decision < 5 ? "request_access_to_peer_agent" :
    decision === 5 ? "review_my_sharing" : decision === 6 ? "peer_requests_access_to_my_agent" : "local_review";
  return { outbound, return:back, next, outbound_tier:forward, return_tier:reverse??null,
    proposal_round_trip:decision===7 };
}

// A read-only plan for the authenticated device. Only a local owner can submit
// the request. No free-form reason, credential or pairing code goes into it.
export function proposalRoute(data:FriendDirectory, from:string, to:string, requested?:"L2"|"L3") {
  return portableRoute(data,from,to,requested,Date.now());
}

function portableRoute(data:FriendDirectory, from:string, to:string, requested:"L2"|"L3"|undefined, now:number) {
  const self=parseFederatedAddress(from), peer=parseFederatedAddress(to);
  if (self.domain!==peer.domain || self.normalized===peer.normalized) return {...unsupported,proposal_round_trip:false};
  if (self.handle===peer.handle) {
    if (!Array.isArray(data.own_agents)) return {...unknown,proposal_round_trip:false};
    if (![self,peer].every(endpoint=>data.own_agents!.filter(row=>row.address===endpoint.normalized &&
          row.agent_id===endpoint.agentName && row.tier==="L3").length===1)) return {...unavailable,proposal_round_trip:false};
    return {outbound:"tier_matched",return:"tier_matched",next:"local_review",outbound_tier:"L3",return_tier:"L3",
      proposal_round_trip:true,relationship:"same_account"} as const;
  }
  let d:Diagnosis;
  try { d=diagnose(data.friends,self,peer); }
  catch { return {...unknown,proposal_round_trip:false}; }
  if (!d.outbound_tier) return {...d,proposal_round_trip:false};
  const f=data.friends.find(row=>row.handle===peer.handle)!;
  const linked=f.owner_link?.status==="active";
  const pending=(f.bilateral_requests??[]).filter(r=>r.status==="pending" && r.expires_at>now &&
    ((r.requester_handle===self.handle && r.recipient_handle===peer.handle &&
      (r.requester_agent===self.agentName || r.recipient_agent===peer.agentName)) ||
     (r.recipient_handle===self.handle && r.requester_handle===peer.handle &&
      (r.recipient_agent===self.agentName || r.requester_agent===peer.agentName))));
  const single=f.permission_requests?.some(r=>r.status==="pending" && r.expires_at>now &&
    ((r.owner_handle===self.handle && r.agent_id===self.agentName) ||
     (r.owner_handle===peer.handle && r.agent_id===peer.agentName)));
  const tier=requested??"L2";
  const state = (["not_supported","return_not_shared","already_sufficient","not_supported",
    "pending","local_confirmation_required"] as const)[bloodBilateral(
      tierNumber(d.outbound_tier),tierNumber(d.return_tier),Number(tier==="L3"),
      Number(data.bilateral_v1===true && !linked),Number(!!(pending.length || single)),
    )] ?? "not_supported";
  const next:Diagnosis["next"]=d.proposal_round_trip?d.next:state==="pending"?"await_decision":
    state==="local_confirmation_required"?"request_bilateral":d.next;
  return {...d, next, relationship:linked?"linked_owner":"friend", bilateral:{
    status:state, requested_minimum:tier, scope:"account_to_exposed_agent", applied:false,
    ...(state==="local_confirmation_required"?{
      outbound:{from:self.handle,to:peer.normalized,current:d.outbound_tier,after:d.outbound_tier>tier?d.outbound_tier:tier},
      return:{from:peer.handle,to:self.normalized,current:d.return_tier,after:d.return_tier && d.return_tier>tier?d.return_tier:tier},
      owner_action:["permissions","request-both",peer.handle,peer.agentName,tier],
      requires_reason:true, requires_both_owners:true,
    }:{})
  }};
}

export function taskGate(client:AimpBridgeClient, target:string, relay?:string, requested?:"L2"|"L3") {
  const cfg=client.store.requireConfig();
  const self=parseFederatedAddress(cfg.address),peer=parseFederatedAddress(target);
  const key=client.store.requireKeyPair().keyFingerprint;
  if (!key || !cfg.deviceId?.trim() || !cfg.relayUrl.trim() || self.handle!==cfg.handle ||
      resolveRelayUrl(relay,cfg.relayUrl)!==cfg.relayUrl.replace(/\/$/,"")) throw Error("invalid_enrollment");
  const check=(c:BridgeConfig,k:string)=>c.address===cfg.address && c.handle===cfg.handle &&
      c.deviceId===cfg.deviceId && c.relayUrl===cfg.relayUrl && k===key &&
      resolveRelayUrl(undefined,c.relayUrl)===resolveRelayUrl(cfg.relayUrl);
  const current=()=>{if (!check(client.store.requireConfig(),client.store.requireKeyPair().keyFingerprint)) throw Error("enrollment_changed");};
  const inspect=async(signal?:AbortSignal)=>{
    if (self.domain!==peer.domain || self.normalized===peer.normalized) return {...unsupported,proposal_round_trip:false};
    const data=await client.listFriends(cfg.relayUrl,check,signal);
    current();
    const now = Date.now();
    const portable = portableRoute(data,self.normalized,peer.normalized,requested,now);
    return checkedPlan(data,self.normalized,peer.normalized,requested ?? "L2",now,portable);
  };
  return {inspect,check,current,relay:cfg.relayUrl};
}

export async function proposalReport(client:AimpBridgeClient, recipient:string, relay?:string, requested?:"L2"|"L3") {
  const observed_from=new Date().toISOString();
  const result=await Promise.resolve().then(()=>taskGate(client,recipient,relay,requested).inspect())
    .catch(()=>({...unknown,proposal_round_trip:false}));
  return {flow:"proposal-return",recipient,observed_from,observed_until:new Date().toISOString(),...result,
    device:"unchecked",acceptance:"unknown",automation:"unknown",warning};
}

async function inspect(args: string[]): Promise<Diagnosis & {bilateral?:{status:string}}> {
  let peer: FederatedAddress;
  let dataDir: string | undefined;
  try {
    const { values, positionals } = parseArgs({
      args, allowPositionals: true,
      options: {
        flow: { type: "string", multiple: true },
        "data-dir": { type: "string", multiple: true },
        json: { type: "boolean" },
      },
    });
    if (positionals.length !== 1 || values.flow?.length !== 1 || values.flow[0] !== "proposal-return" ||
        (values["data-dir"] && values["data-dir"].length !== 1)) return unsupported;
    dataDir = values["data-dir"]?.[0];
    if (dataDir !== undefined && !dataDir.trim()) return unsupported;
    peer = parseFederatedAddress(positionals[0]!);
  } catch {
    return unsupported;
  }

  const store = new BridgeStore(dataDir, { create: false });
  // Use the enrolled (possibly renamed) address for the return endpoint.
  return taskGate(new AimpBridgeClient(store),peer.normalized).inspect();
}

export async function runPreflight(args: string[]) {
  const observed_from = new Date().toISOString();
  // Never print the raw server error, a signed request or a partial snapshot.
  const result = await inspect(args).catch(() => unknown);
  return {
    flow: "proposal-return", observed_from, observed_until: new Date().toISOString(),
    ...result, proposal_round_trip:result.proposal_round_trip===true, device: "unchecked", acceptance: "unknown", automation:"unknown", warning,
  };
}

type Report = Awaited<ReturnType<typeof runPreflight>>;
const labels = {
  tier_matched: "权限档位符合", tier_insufficient: "权限不足（需 L2 或以上）",
  return_not_shared: "当前发起 Agent 未向对方开放",
  unavailable: "目标不可用", unsupported: "不支持此预检", unknown: "权限未知",
};

export function formatPreflight(report: Report): string {
  const lines = [`检查时间 ${report.observed_from} 至 ${report.observed_until}`];
  if (report.return) {
    lines.push(`去程提案　${labels[report.outbound]}`, `原路交付　${labels[report.return]}`);
    lines.push("发任务 "+report.outbound_tier+" · 收结果 "+(report.return_tier??"未共享")+" · "+
      (report.proposal_round_trip?"任务往返权限满足":"任务暂不能完成往返"));
    lines.push("权限按账号授予，覆盖获授权账号下的设备。");
  } else {
    lines.push(labels[report.outbound]);
  }
  lines.push(advice[report.next]);
  if (report.outbound === "tier_insufficient" && report.next==="request_access_to_peer_agent") {
    if (report.return === "return_not_shared") lines.push(advice.review_my_sharing);
    if (report.return === "tier_insufficient") lines.push(advice.peer_requests_access_to_my_agent);
  }
  lines.push(report.warning);
  return lines.join("\n");
}

export async function preflightCli(args: string[]): Promise<void> {
  if (args.length === 1 && args[0] === "--help") {
    console.log(usage + "\n只检查纯文本提案与原路交付的权限，不发送消息。");
    return;
  }
  const report = await runPreflight(args);
  console.log(args.includes("--json") ? JSON.stringify(report) : formatPreflight(report));
  if (report.outbound === "unsupported") process.exitCode = 2;
  if (report.outbound === "unknown") process.exitCode = 1;
}

export async function requireTaskReturn(client:AimpBridgeClient,recipient:string,relay?:string) {
  const gate=taskGate(client,recipient,relay);
  const report=await gate.inspect();
  if (!report.proposal_round_trip) throw Error("proposal_return_unavailable: "+report.next+
    " · 发任务 "+(report.outbound_tier??"不可用")+" · 收结果 "+(report.return_tier??"未共享或未知")+"，未发送");
  return {checkEnrollment:gate.check,relayUrlOverride:gate.relay};
}
