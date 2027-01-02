/**
 * Group trust root: Relay-signed roster + local pins.json fingerprints (GRL-22).
 */

import {
  bloodNumber,
  computeKeyFingerprint,checkGroupBinding,
  verifyGroupEnvelope,
  verifyGroupReceipt,
  verifyGroupRoster,
  type GroupEnvelope,
  type GroupReceipt,
  type GroupRoster,
  type GroupRosterMember,
} from "@aimp-relay/protocol";
import type { BridgeStore } from "./store.ts";
import type { GroupStore } from "./group-store.ts";

export const RELAY_GROUP_PIN_ADDRESS = "relay@groups.aimp.space";

export async function pinRelayGroupKey(
  store: BridgeStore,
  publicKeyB64: string,
  fingerprint: string|undefined,
  current:()=>void,
): Promise<string> {
  const expected = await computeKeyFingerprint(publicKeyB64);
  const fp=fingerprint??expected;
  const peer={address:RELAY_GROUP_PIN_ADDRESS,publicKeyB64,keyFingerprint:fp,pinnedAt:new Date().toISOString()};
  store.pinGroupPeers([{peer,verified:fp===expected,revoked:false}],current);
  return publicKeyB64;
}

export function loadPinnedRelayGroupKey(store: BridgeStore): string | null {
  return store.loadPins()[RELAY_GROUP_PIN_ADDRESS]?.publicKeyB64 ?? null;
}

export async function verifyAndPinRoster(opts: {
  store: BridgeStore;
  groupStore: GroupStore;
  current:()=>void;
  roster: GroupRoster;
  relayPublicKeyB64: string;
}): Promise<GroupRoster> {
  const verified = await verifyGroupRoster(opts.roster, opts.relayPublicKeyB64);
  if (!verified.ok) throw new Error(`roster_verify_failed:${verified.reason}`);

  const pinnedAt=new Date().toISOString();
  const peers=await Promise.all(opts.roster.members.map(async member=>({
    peer:{address:member.agent_address,publicKeyB64:member.public_key_b64,keyFingerprint:member.key_fingerprint,pinnedAt},
    verified:await computeKeyFingerprint(member.public_key_b64)===member.key_fingerprint,
    revoked:!!member.revoked_at,
  })));
  opts.store.pinGroupPeers(peers,opts.current,()=>opts.groupStore.pinRoster(opts.roster));
  return opts.roster;
}

export function rosterMember(
  roster: GroupRoster,
  membershipId: string,
): GroupRosterMember | undefined {
  return roster.members.find((m) => m.membership_id === membershipId);
}

export async function verifyInboundGroupDelivery(opts: {
  envelope: GroupEnvelope;
  receipt: GroupReceipt;
  roster: GroupRoster;
  relayPublicKeyB64: string;
  expectedGroupId: string;
  expectedSeq: number;
  membershipVersion:number;
  original?:string;
  nowMs?: number;
}): Promise<void> {
  const sender = rosterMember(opts.roster, opts.envelope.sender_membership_id);
  const result = bloodNumber("group_sender",
    Number(opts.envelope.group_id === opts.expectedGroupId), Number(opts.receipt.group_id === opts.expectedGroupId),
    Number(opts.receipt.group_seq === opts.expectedSeq), Number(opts.roster.group_id === opts.expectedGroupId),
    Number(!!sender), Number(!!sender?.revoked_at), Number(sender?.agent_address === opts.envelope.sender_agent),
    Number(sender?.key_fingerprint === opts.envelope.sender_key_id));
  if (result !== 1 || !sender) {
    throw new Error(["group_sender_invalid", "sender_not_in_roster", "group_id_mismatch", "group_seq_mismatch",
      "roster_group_mismatch", "sender_not_in_roster", "sender_key_revoked", "sender_agent_mismatch",
      "sender_key_id_mismatch"][result] ?? "group_sender_invalid");
  }
  const envOk = await verifyGroupEnvelope(opts.envelope, sender.public_key_b64, { nowMs: opts.nowMs });
  if (!envOk.ok) throw new Error(`envelope_verify_failed:${envOk.reason}`);
  const recOk = await verifyGroupReceipt(opts.receipt, opts.relayPublicKeyB64);
  if (!recOk.ok) throw new Error(`receipt_verify_failed:${recOk.reason}`);
  await checkGroupBinding({envelope:opts.envelope,envelope_json:opts.original,receipt:opts.receipt,
    group_id:opts.expectedGroupId,group_seq:opts.expectedSeq,membership_version:opts.membershipVersion});
}
