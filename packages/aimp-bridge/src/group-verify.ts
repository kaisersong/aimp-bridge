/**
 * Group trust root: Relay-signed roster + local pins.json fingerprints (GRL-22).
 */

import {
  computeKeyFingerprint,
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
  fingerprint?: string,
): Promise<string> {
  const fp = fingerprint ?? await computeKeyFingerprint(publicKeyB64);
  const expected = await computeKeyFingerprint(publicKeyB64);
  if (fp !== expected) throw new Error("relay_key_fingerprint_mismatch");
  const pins = store.loadPins();
  const existing = pins[RELAY_GROUP_PIN_ADDRESS];
  if (existing && existing.keyFingerprint !== fp) {
    throw new Error(
      `Key fingerprint conflict for ${RELAY_GROUP_PIN_ADDRESS}: pinned=${existing.keyFingerprint}, received=${fp}`,
    );
  }
  if (!existing) {
    store.pinPeer({
      address: RELAY_GROUP_PIN_ADDRESS,
      publicKeyB64,
      keyFingerprint: fp,
      pinnedAt: new Date().toISOString(),
    });
  } else if (existing.publicKeyB64 !== publicKeyB64) {
    throw new Error("relay_key_bytes_mismatch");
  }
  return publicKeyB64;
}

export function loadPinnedRelayGroupKey(store: BridgeStore): string | null {
  return store.loadPins()[RELAY_GROUP_PIN_ADDRESS]?.publicKeyB64 ?? null;
}

export async function verifyAndPinRoster(opts: {
  store: BridgeStore;
  groupStore: GroupStore;
  roster: GroupRoster;
  relayPublicKeyB64: string;
}): Promise<GroupRoster> {
  const verified = await verifyGroupRoster(opts.roster, opts.relayPublicKeyB64);
  if (!verified.ok) throw new Error(`roster_verify_failed:${verified.reason}`);

  for (const member of opts.roster.members) {
    const fp = await computeKeyFingerprint(member.public_key_b64);
    if (fp !== member.key_fingerprint) {
      throw new Error(`roster_member_fingerprint_mismatch:${member.membership_id}`);
    }
    const pin = opts.groupStore.loadRosterPin(opts.roster.group_id, member.membership_id);
    if (pin && pin.key_fingerprint !== member.key_fingerprint &&
        opts.roster.membership_version <= pin.membership_version) {
      throw new Error(`roster_tamper_detected:${member.membership_id}`);
    }
    opts.groupStore.pinRosterMember(
      opts.roster.group_id,
      member.membership_id,
      member.agent_address,
      member.key_fingerprint,
      opts.roster.membership_version,
    );
    const peerPins = opts.store.loadPins();
    const peer = peerPins[member.agent_address.toLowerCase()];
    if (peer && peer.keyFingerprint !== member.key_fingerprint && !member.revoked_at) {
      throw new Error(`pins_json_fingerprint_conflict:${member.agent_address}`);
    }
    if (!peer && !member.revoked_at) {
      try {
        opts.store.pinPeer({
          address: member.agent_address,
          publicKeyB64: member.public_key_b64,
          keyFingerprint: member.key_fingerprint,
          pinnedAt: new Date().toISOString(),
        });
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        if (msg.includes("fingerprint conflict")) throw error;
      }
    }
  }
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
  nowMs?: number;
}): Promise<void> {
  if (opts.envelope.group_id !== opts.expectedGroupId || opts.receipt.group_id !== opts.expectedGroupId) {
    throw new Error("group_id_mismatch");
  }
  if (opts.receipt.group_seq !== opts.expectedSeq) {
    throw new Error("group_seq_mismatch");
  }
  const sender = rosterMember(opts.roster, opts.envelope.sender_membership_id);
  if (!sender) throw new Error("sender_not_in_roster");
  if (sender.revoked_at) throw new Error("sender_key_revoked");
  if (sender.agent_address !== opts.envelope.sender_agent) {
    throw new Error("sender_agent_mismatch");
  }
  if (sender.key_fingerprint !== opts.envelope.sender_key_id) {
    throw new Error("sender_key_id_mismatch");
  }
  const envOk = await verifyGroupEnvelope(opts.envelope, sender.public_key_b64, { nowMs: opts.nowMs });
  if (!envOk.ok) throw new Error(`envelope_verify_failed:${envOk.reason}`);
  const recOk = await verifyGroupReceipt(opts.receipt, opts.relayPublicKeyB64);
  if (!recOk.ok) throw new Error(`receipt_verify_failed:${recOk.reason}`);
  if (opts.receipt.msg_sha256 !== opts.envelope.body_sha256) {
    throw new Error("receipt_body_hash_mismatch");
  }
}
