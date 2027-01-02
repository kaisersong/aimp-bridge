import {OperatorNotice} from "./diagnostics.ts";
import { projectDirectory } from "./blood-engine.ts";
import { parseArgs } from "node:util";
import {
  bloodNumber, bloodText, parseFederatedAddress,
  type FederatedAddress, type PermissionTier,
} from "@aimp-relay/protocol";
import { AimpBridgeClient, resolveRelayUrl, type FriendDirectory } from "./client.ts";
import { BridgeStore } from "./store.ts";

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
export type Diagnosis = {
  outbound: TierCheck | "unsupported" | "unknown" | "unavailable";
  return?: TierCheck | "return_not_shared";
  next: keyof typeof advice;
  outbound_tier?: PermissionTier;
  return_tier?: PermissionTier | null;
  proposal_round_trip?: boolean;
};
type Observation = {
  flow:"proposal-return"; device:"unchecked"; acceptance:"unknown"; automation:"unknown"; proposal_round_trip:boolean;
};
function frame(status:0):Observation;
function frame(status:1|2):Observation & Diagnosis;
function frame(status:0|1|2) {
  return JSON.parse(bloodText("preflight_frame",384,status));
}
export type ProposalPlan = Diagnosis & {
  proposal_round_trip: boolean;
  relationship?: "friend" | "same_account" | "linked_owner";
  bilateral?: {
    status: "not_supported" | "return_not_shared" | "already_sufficient" | "pending" | "local_confirmation_required";
    requested_minimum: "L2" | "L3"; scope: "account_to_exposed_agent"; applied: false;
    outbound?: {from:string;to:string;current:PermissionTier;after:PermissionTier};
    return?: {from:string;to:string;current:PermissionTier;after:PermissionTier};
    owner_action?: string[]; requires_reason?:true; requires_both_owners?:true;
  };
};

// Selection, bilateral request precedence and the two directions are a single
// pure projection. A malformed directory or failed engine never permits a send.
export function proposalRoute(data:FriendDirectory, from:string, to:string, requested:"L2"|"L3"="L2"):ProposalPlan {
  const self=parseFederatedAddress(from).normalized;
  const peer=parseFederatedAddress(to).normalized;
  return projectDirectory(Buffer.from(JSON.stringify({data,self,peer,requested,now:Date.now()}))) as ProposalPlan;
}

export function taskGate(client:AimpBridgeClient, target:string, relay?:string, requested?:"L2"|"L3") {
  const cfg=client.store.requireConfig();
  const self=parseFederatedAddress(cfg.address),peer=parseFederatedAddress(target);
  const key=client.store.requireKeyPair().keyFingerprint;
  const origin=cfg.relayUrl.replace(/\/$/,"");
  if (bloodNumber("preflight_binding",Number(!!key),Number(!!cfg.deviceId?.trim()),Number(!!cfg.relayUrl.trim()),
      Number(self.handle===cfg.handle),Number(resolveRelayUrl(relay,cfg.relayUrl)===origin),
      Number(resolveRelayUrl(undefined,cfg.relayUrl)===origin))!==1) throw Error("invalid_enrollment");
  const {check,ensure:current}=client.pinEnrollment(undefined,cfg,key);
  const inspect=async(signal?:AbortSignal)=>{
    if (bloodNumber("pair",self.normalized,peer.normalized)!==1) return frame(2);
    current();
    const data=await client.listFriends(cfg.relayUrl,check,signal);
    current();
    return proposalRoute(data,self.normalized,peer.normalized,requested);
  };
  return {inspect,check,current,relay:cfg.relayUrl};
}

export async function proposalReport(client:AimpBridgeClient, recipient:string, relay?:string, requested?:"L2"|"L3") {
  const observed_from=new Date().toISOString();
  const result=await Promise.resolve().then(()=>taskGate(client,recipient,relay,requested).inspect())
    .catch(()=>frame(1));
  return {...frame(0),recipient,observed_from,observed_until:new Date().toISOString(),...result,warning};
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
    dataDir = values["data-dir"]?.[0];
    if (bloodNumber("preflight_options",positionals.length,values.flow?.length??0,
        values.flow?.[0]??"",values["data-dir"]?.length??0,Number(!!dataDir?.trim()))!==1) return frame(2);
    peer = parseFederatedAddress(positionals[0]!);
  } catch {
    return frame(2);
  }

  const store = new BridgeStore(dataDir, { create: false });
  // Use the enrolled (possibly renamed) address for the return endpoint.
  return taskGate(new AimpBridgeClient(store),peer.normalized).inspect();
}

export async function runPreflight(args: string[]) {
  const observed_from = new Date().toISOString();
  // Never print the raw server error, a signed request or a partial snapshot.
  const result = await inspect(args).catch(()=>frame(1));
  return {...frame(0),observed_from,observed_until:new Date().toISOString(),...result,warning};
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
  const code=bloodNumber("preflight_exit",report.outbound);
  if(code) process.exitCode=code;
}

export async function requireTaskReturn(client:AimpBridgeClient,recipient:string,relay?:string) {
  const gate=taskGate(client,recipient,relay);
  const report=await gate.inspect();
  if (!report.proposal_round_trip) throw new OperatorNotice("proposal_return_unavailable: "+report.next+
    " · 发任务 "+(report.outbound_tier??"不可用")+" · 收结果 "+(report.return_tier??"未共享或未知")+"，未发送");
  return {checkEnrollment:gate.check,relayUrlOverride:gate.relay};
}
