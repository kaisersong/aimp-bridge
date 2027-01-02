// Frozen 0.9.0 reference. Used only to detect drift in the Blood plan.
import { bloodBilateral, bloodDiagnose, parseFederatedAddress,
  type FederatedAddress, type PermissionTier } from "@aimp-relay/protocol";
import type { AimpBridgeClient, FriendDirectory } from "../src/client.ts";
import type { Diagnosis } from "../src/preflight.ts";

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

export function portableRoute(data:FriendDirectory, from:string, to:string, requested:"L2"|"L3"|undefined, now:number) {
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
