import { parseArgs } from "node:util";
import {
  evaluatePermissionGate, parseFederatedAddress,
  type FederatedAddress, type PermissionTier,
} from "@aimp-relay/protocol";
import { AimpBridgeClient, resolveRelayUrl } from "./client.ts";
import { BridgeStore, type BridgeConfig } from "./store.ts";

const usage = "aimp-bridge preflight <address> --flow proposal-return [--json] [--data-dir <dir>]";
const warning = "检查仅反映刚才读到的授权。它不验证收件设备，也不能确认对方启用了自动回复。降低权限可以阻止新的不合规发送，已排队或已送达的消息可能仍可见。";
const advice = {
  check_usage: "仅支持同一 Relay 下不同账号之间的纯文本提案和原路交付。用法 " + usage,
  check_enrollment: "无法核实权限。请检查当前设备的登录状态、Relay 配置和网络。",
  check_contact: "请核对收件地址和联系人共享设置。",
  request_access_to_peer_agent: "如需发提案，由你申请访问对方这个 Agent 的 L2 权限，由对方确认。",
  review_my_sharing: "如需原路交付，请先决定是否向对方账号开放当前发起 Agent，再由对方申请 L2。",
  peer_requests_access_to_my_agent: "如需原路交付，由对方申请访问你当前发起 Agent 的 L2 权限，由你确认。",
  local_review: "检查时两个方向的档位均符合，仍需本地评审。这不代表对方已接单。",
};

type TierCheck = "tier_matched" | "tier_insufficient";
type Diagnosis = {
  outbound: TierCheck | "unsupported" | "unknown" | "unavailable";
  return?: TierCheck | "return_not_shared";
  next: keyof typeof advice;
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

function checkTier(tier: PermissionTier, act: "propose" | "deliver"): TierCheck {
  const gate = evaluatePermissionGate(tier, { act }, { isSameOwner: false });
  return gate.allowed && !gate.deliveryStatusOverride && !gate.requiresLocalApproval
    ? "tier_matched" : "tier_insufficient";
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
  const outbound = checkTier(forward, "propose");
  const back = reverse ? checkTier(reverse, "deliver") : "return_not_shared";
  let next: Diagnosis["next"] = "local_review";
  if (outbound === "tier_insufficient") next = "request_access_to_peer_agent";
  else if (back === "return_not_shared") next = "review_my_sharing";
  else if (back === "tier_insufficient") next = "peer_requests_access_to_my_agent";
  return { outbound, return: back, next };
}

async function inspect(args: string[]): Promise<Diagnosis> {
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
  const cfg = store.requireConfig();
  const self = parseFederatedAddress(cfg.address);
  if (self.domain !== peer.domain || self.handle === peer.handle) return unsupported;
  // The owner can rename the Agent at approval. Only the approved address
  // identifies the return endpoint, not the name in the original request.
  if (cfg.handle !== self.handle || !cfg.deviceId?.trim() || !cfg.relayUrl.trim()) return unknown;
  const fingerprint = store.requireKeyPair().keyFingerprint;
  if (!fingerprint) return unknown;
  const sameEnrollment = (current: BridgeConfig, key: string) =>
    current.address === cfg.address && current.handle === cfg.handle && current.deviceId === cfg.deviceId &&
    current.relayUrl === cfg.relayUrl && key === fingerprint &&
    resolveRelayUrl(undefined, current.relayUrl) === resolveRelayUrl(cfg.relayUrl);
  const { friends } = await new AimpBridgeClient(store).listFriends(cfg.relayUrl, sameEnrollment);
  // Discard a response that arrived after switching identity or Relay.
  if (!sameEnrollment(store.requireConfig(), store.requireKeyPair().keyFingerprint)) return unknown;
  return diagnose(friends, self, peer);
}

export async function runPreflight(args: string[]) {
  const observed_from = new Date().toISOString();
  // Never print the raw server error, a signed request or a partial snapshot.
  const result = await inspect(args).catch(() => unknown);
  return {
    flow: "proposal-return", observed_from, observed_until: new Date().toISOString(),
    ...result, device: "unchecked", acceptance: "unknown", warning,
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
    lines.push("权限按账号授予，覆盖获授权账号下的设备。");
  } else {
    lines.push(labels[report.outbound]);
  }
  lines.push(advice[report.next]);
  if (report.outbound === "tier_insufficient") {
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
