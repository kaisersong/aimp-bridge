/**
 * Bridge-side Group G1 orchestration: routing, verify, store, pull, wake, purge.
 */

import {
  createSignedGroupEnvelope,
  deriveShortGroupId,
  validateGroupMentions,
  type GroupRoster,
} from "@aimp-relay/protocol";
import type { AimpBridgeClient } from "./client.ts";
import { redactOutboundSecrets } from "./security.ts";
import {
  GROUP_MEMBER_FULL_LIST_MAX,
  GROUP_MEMBER_TOP_ACTIVE,
  type GroupDelivery,
  type GroupPurgeFrame,
  type GroupSendOrigin,
  type GroupSummary,
} from "./group-contract.ts";
import { GroupRelayClient } from "./group-relay.ts";
import { GroupStore, type StoredGroupMeta } from "./group-store.ts";
import {
  GroupNameCache,
  formatRouteFailure,
  resolveExactRoute,
  type ContactName,
  type RouteResult,
} from "./group-route.ts";
import { contiguousMessages, formatGroupInboxEntry, type GroupInboxEntry } from "./group-format.ts";
import { diagnose, evaluateAutoSend, evaluateWakeEligibility } from "./group-brake.ts";
import {
  loadPinnedRelayGroupKey,
  pinRelayGroupKey,
  verifyAndPinRoster,
  verifyInboundGroupDelivery,
} from "./group-verify.ts";

export interface GroupInboxView {
  group_id: string;
  short_id: string;
  name: string;
  acked_seq: number;
  gap_at: number | null;
  history_expired: boolean;
  history_expired_hint?: string;
  messages: GroupInboxEntry[];
  count: number;
}

export class GroupService {
  readonly store: GroupStore;
  readonly relay: GroupRelayClient;
  readonly cache = new GroupNameCache();

  constructor(
    readonly client: AimpBridgeClient,
    relayUrlOverride?: string,
  ) {
    this.store = new GroupStore(client.store.dataDir);
    this.relay = new GroupRelayClient(client, relayUrlOverride);
  }

  private metaFromSummary(g: GroupSummary, rosterJson: string | null = null): StoredGroupMeta {
    return {
      group_id: g.group_id,
      membership_id: g.membership_id,
      short_id: g.short_id || deriveShortGroupId(g.group_id),
      name: g.name,
      group_address: g.group_address,
      joined_seq: g.joined_seq,
      membership_version: g.membership_version,
      wake_mode: g.my_wake_mode,
      brake_paused: Boolean(g.brake_paused) || g.wake_budget_state === "braked",
      status: g.status,
      member_count: g.member_count,
      wake_budget_state: g.wake_budget_state,
      last_seq: g.last_seq,
      roster_json: rosterJson,
    };
  }

  private truncateMembers(g: GroupSummary): GroupSummary {
    const members = g.members ?? [];
    if (g.member_count <= GROUP_MEMBER_FULL_LIST_MAX || members.length <= GROUP_MEMBER_FULL_LIST_MAX) {
      return { ...g, members };
    }
    const ranked = [...members].sort((a, b) => {
      const ta = a.last_active_at ? Date.parse(a.last_active_at) : 0;
      const tb = b.last_active_at ? Date.parse(b.last_active_at) : 0;
      return tb - ta;
    });
    return { ...g, members: ranked.slice(0, GROUP_MEMBER_TOP_ACTIVE) };
  }

  async ensureRelayKey(inline?: { relay_public_key_b64?: string; relay_key_fingerprint?: string }): Promise<string> {
    const pinned = loadPinnedRelayGroupKey(this.client.store);
    if (inline?.relay_public_key_b64) {
      return pinRelayGroupKey(this.client.store, inline.relay_public_key_b64, inline.relay_key_fingerprint);
    }
    if (pinned) return pinned;
    const key = await this.relay.fetchRelayKey();
    return pinRelayGroupKey(this.client.store, key.relay_public_key_b64, key.relay_key_fingerprint);
  }

  async refreshDirectory(force = false): Promise<GroupSummary[]> {
    if (!force && !this.cache.stale()) return this.cache.snapshot();
    const listed = await this.relay.listGroups();
    if (listed.relay_public_key_b64) {
      await this.ensureRelayKey(listed);
    } else if (listed.groups.length > 0) {
      await this.ensureRelayKey();
    }
    for (const g of listed.groups) {
      if (this.store.isPurged(g.group_id, g.membership_id)) continue;
      this.store.clearPurgeForNewMembership(g.group_id, g.membership_id);
      this.store.upsertMeta(this.metaFromSummary(g));
    }
    this.cache.put(listed.groups);
    return listed.groups;
  }

  async listContactsGroups(): Promise<GroupSummary[]> {
    try {
      const groups = await this.refreshDirectory(true);
      return groups
        .filter((g) => !this.store.isPurged(g.group_id, g.membership_id) && g.status !== "dissolved")
        .map((g) => this.truncateMembers(g));
    } catch {
      return this.store.listMeta()
        .filter((m) => m.status !== "dissolved")
        .map((m) => this.store.summaryFromMeta(m));
    }
  }

  contactNamesFromFriends(friends: Array<{ handle: string; peer_exposed_agents?: Array<{ address: string }>; my_exposed_agents?: Array<{ address: string }> }>, own?: Array<{ address: string }>): ContactName[] {
    const out: ContactName[] = [];
    for (const f of friends) {
      out.push({ name: f.handle, address: f.handle });
      for (const a of f.peer_exposed_agents ?? []) {
        const local = a.address.split("@")[0] ?? a.address;
        out.push({ name: local, address: a.address });
        out.push({ name: a.address, address: a.address });
      }
    }
    for (const a of own ?? []) {
      const local = a.address.split("@")[0] ?? a.address;
      out.push({ name: local, address: a.address });
      out.push({ name: a.address, address: a.address });
    }
    return out;
  }

  async resolveTarget(query: string, contacts: ContactName[]): Promise<RouteResult> {
    let groups = await this.refreshDirectory(false);
    let result = resolveExactRoute({ query, groups, contacts });
    if (!result.ok) {
      groups = await this.refreshDirectory(true);
      result = resolveExactRoute({ query, groups, contacts });
    }
    return result;
  }

  async loadVerifiedRoster(groupId: string): Promise<GroupRoster> {
    const relayKey = await this.ensureRelayKey();
    const fetched = await this.relay.getRoster(groupId);
    if (fetched.roster.group_id !== groupId) throw new Error("roster_group_mismatch");
    if (fetched.relay_public_key_b64) {
      await pinRelayGroupKey(this.client.store, fetched.relay_public_key_b64, fetched.relay_key_fingerprint);
    }
    return verifyAndPinRoster({
      store: this.client.store,
      groupStore: this.store,
      roster: fetched.roster,
      relayPublicKeyB64: loadPinnedRelayGroupKey(this.client.store) ?? relayKey,
    });
  }

  async ingestDelivery(delivery: GroupDelivery, opts?: { nowMs?: number }): Promise<{ stored: boolean; wake: boolean }> {
    let meta = this.store.loadMeta(delivery.group_id);
    if (!meta && !(delivery.membership_id && this.store.isPurged(delivery.group_id,delivery.membership_id))) {
      await this.refreshDirectory(true);
      meta = this.store.loadMeta(delivery.group_id);
    }
    const membershipId = delivery.membership_id || meta?.membership_id;
    if (!membershipId) throw new Error("unknown_group_membership");
    if (this.store.isPurged(delivery.group_id, membershipId)) {
      throw new Error("group_purged_generation");
    }
    if (!meta || meta.membership_id !== membershipId) {
      throw new Error("stale_membership_generation");
    }
    const roster = await this.loadVerifiedRoster(delivery.group_id);
    const self = this.client.store.requireConfig().address;
    if (!roster.members.some(m => m.membership_id === membershipId && !m.revoked_at && m.agent_address === self)) {
      throw new Error("stale_membership_generation");
    }
    const relayKey = loadPinnedRelayGroupKey(this.client.store);
    if (!relayKey) throw new Error("relay_key_unpinned");
    await verifyInboundGroupDelivery({
      envelope: delivery.envelope,
      receipt: delivery.receipt,
      roster,
      relayPublicKeyB64: relayKey,
      expectedGroupId: delivery.group_id,
      expectedSeq: delivery.group_seq,
      nowMs: opts?.nowMs,
    });
    if (meta && delivery.group_seq <= meta.joined_seq) {
      throw new Error("history_before_joined_seq");
    }
    if (delivery.group_seq <= meta.last_seq && this.store.fullyIndexed(
      delivery.group_id, membershipId, delivery.group_seq, delivery.envelope, delivery.receipt,
    )) return { stored:false, wake:false };
    const latest = this.store.loadMeta(delivery.group_id);
    if (!latest || latest.membership_id !== membershipId) throw new Error("stale_membership_generation");
    if (delivery.group_seq > latest.last_seq) {
      this.store.upsertMeta({ ...latest, last_seq: delivery.group_seq });
    }
    const stored = this.store.insertMessage({
      group_id: delivery.group_id,
      group_seq: delivery.group_seq,
      membership_id: membershipId,
      sender_membership_id: delivery.envelope.sender_membership_id,
      sender_agent: delivery.envelope.sender_agent,
      mentions: delivery.envelope.mentions,
      body: delivery.envelope.body,
      envelope: delivery.envelope,
      receipt: delivery.receipt,
      received_at: new Date().toISOString(),
    });
    const joined = meta?.joined_seq ?? 0;
    this.store.advanceContiguousCursor(delivery.group_id, membershipId, joined);
    await this.fillGaps(delivery.group_id);
    const wake = stored ? await this.maybeWake(delivery) : false;
    return { stored, wake };
  }

  async fillGaps(groupId: string): Promise<{ history_expired: boolean; expired_before_seq?: number }> {
    const meta = this.store.loadMeta(groupId);
    if (!meta) return { history_expired: false };
    if (this.store.isPurged(groupId, meta.membership_id)) {
      throw new Error("group_purged_generation");
    }
    let gap = this.store.firstGap(groupId, meta.membership_id, meta.joined_seq);
    const acked = this.store.loadAckedSeq(groupId, meta.membership_id, meta.joined_seq);
    if (gap == null && meta.last_seq > acked) gap = acked + 1;
    if (gap == null) return { history_expired: false };

    const pulled = await this.relay.pull(groupId, gap, meta.last_seq || undefined);
    if (pulled.history_expired) {
      diagnose(this.store, groupId, "history_expired", { from_seq: gap, expired_before_seq: pulled.expired_before_seq });
      return { history_expired: true, expired_before_seq: pulled.expired_before_seq };
    }
    for (const msg of pulled.messages) {
      if (this.store.isPurged(groupId, meta.membership_id)) throw new Error("group_purged_generation");
      if (msg.group_id !== groupId || (msg.membership_id && msg.membership_id !== meta.membership_id)) {
        throw new Error("stale_membership_generation");
      }
      await this.ingestWithoutPull(msg);
    }
    this.store.advanceContiguousCursor(groupId, meta.membership_id, meta.joined_seq);
    return { history_expired: false };
  }

  private async ingestWithoutPull(delivery: GroupDelivery): Promise<void> {
    const meta = this.store.loadMeta(delivery.group_id);
    const membershipId = delivery.membership_id || meta?.membership_id;
    if (!membershipId || this.store.isPurged(delivery.group_id, membershipId)) {
      throw new Error("group_purged_generation");
    }
    const roster = await this.loadVerifiedRoster(delivery.group_id);
    const self = this.client.store.requireConfig().address;
    if (!roster.members.some(m => m.membership_id === membershipId && !m.revoked_at && m.agent_address === self)) {
      throw new Error("stale_membership_generation");
    }
    const relayKey = loadPinnedRelayGroupKey(this.client.store);
    if (!relayKey) throw new Error("relay_key_unpinned");
    await verifyInboundGroupDelivery({
      envelope: delivery.envelope,
      receipt: delivery.receipt,
      roster,
      relayPublicKeyB64: relayKey,
      expectedGroupId: delivery.group_id,
      expectedSeq: delivery.group_seq,
    });
    if (meta && membershipId !== meta.membership_id) throw new Error("stale_membership_generation");
    if (meta && delivery.group_seq <= meta.joined_seq) throw new Error("history_before_joined_seq");
    this.store.insertMessage({
      group_id: delivery.group_id,
      group_seq: delivery.group_seq,
      membership_id: membershipId,
      sender_membership_id: delivery.envelope.sender_membership_id,
      sender_agent: delivery.envelope.sender_agent,
      mentions: delivery.envelope.mentions,
      body: delivery.envelope.body,
      envelope: delivery.envelope,
      receipt: delivery.receipt,
      received_at: new Date().toISOString(),
    });
  }

  async maybeWake(delivery: GroupDelivery): Promise<boolean> {
    const meta = this.store.loadMeta(delivery.group_id);
    if (!meta) return false;
    const self = this.client.store.requireConfig().address;
    const eligibility = evaluateWakeEligibility({
      meta,
      selfAddress: self,
      mentions: delivery.envelope.mentions,
      store: this.store,
    });
    if (!eligibility.allow) {
      diagnose(this.store, delivery.group_id, eligibility.reason ?? "no_wake_grant", {
        group_seq: delivery.group_seq,
        phase: "wake",
      });
      this.store.recordWake(delivery.group_id, delivery.group_seq, meta.membership_id, false, eligibility.reason);
      return false;
    }
    // Re-check brake immediately before claiming a grant (GRL-20).
    const latest = this.store.loadMeta(delivery.group_id);
    if (!latest || latest.membership_id !== meta.membership_id || latest.status !== "active") return false;
    if (latest.brake_paused || latest.wake_budget_state !== "ok" || latest.wake_mode === "silent") {
      const reason = latest.wake_mode === "silent" ? "silent" : latest.wake_budget_state === "exhausted" ? "global_budget" : "brake";
      diagnose(this.store, delivery.group_id, reason, { group_seq: delivery.group_seq, phase: "pre_grant" });
      this.store.recordWake(delivery.group_id, delivery.group_seq, meta.membership_id, false, reason);
      return false;
    }
    const grant = await this.relay.requestWakeGrant(delivery.group_id, {
      group_seq: delivery.group_seq,
      membership_id: meta.membership_id,
    });
    if (!grant.granted) {
      const reason = (grant.reason === "already_granted" ? "no_wake_grant" : grant.reason) ?? "no_wake_grant";
      diagnose(this.store, delivery.group_id, reason, { group_seq: delivery.group_seq, phase: "grant" });
      this.store.recordWake(delivery.group_id, delivery.group_seq, meta.membership_id, false, String(reason));
      return false;
    }
    const after = this.store.loadMeta(delivery.group_id);
    if (!after || after.membership_id !== meta.membership_id || after.status !== "active" ||
        after.brake_paused || after.wake_budget_state !== "ok" || after.wake_mode !== "mention_only") return false;
    const first = this.store.recordWake(delivery.group_id, delivery.group_seq, meta.membership_id, true, "ok");
    return first;
  }

  applyPurge(frame: Pick<GroupPurgeFrame, "group_id" | "membership_id" | "reason">): void {
    this.store.purge(frame.group_id, frame.membership_id, frame.reason);
    this.cache.invalidate();
  }

  async sendGroup(opts: {
    group: GroupSummary;
    body: string;
    mentions?: unknown;
    origin: GroupSendOrigin;
  }): Promise<{ status: "committed"; group_id: string; group_seq: number; receipt: unknown; redacted_count: number }> {
    const mentionCheck = validateGroupMentions(opts.mentions);
    if (!mentionCheck.ok) {
      throw new Error(`${mentionCheck.code}: ${mentionCheck.reason}`);
    }
    let meta = this.store.loadMeta(opts.group.group_id) ?? this.metaFromSummary(opts.group);
    this.store.upsertMeta(meta);
    meta = this.store.loadMeta(opts.group.group_id)!;
    if (this.store.isPurged(meta.group_id, meta.membership_id)) {
      throw new Error("group_purged_generation");
    }
    const decision = evaluateAutoSend({ meta, origin: opts.origin, store: this.store });
    if (!decision.allow) {
      diagnose(this.store, meta.group_id, decision.reason ?? "no_wake_grant", { origin: opts.origin, phase: "send" });
      throw new Error(`group_send_blocked:${decision.reason}`);
    }
    const cfg = this.client.store.requireConfig();
    const kp = this.client.store.requireKeyPair();
    const redacted = redactOutboundSecrets(opts.body);
    const envelope = await createSignedGroupEnvelope({
      groupId: meta.group_id,
      groupAddress: meta.group_address,
      senderMembershipId: meta.membership_id,
      senderAgent: cfg.address,
      senderKeyId: kp.keyFingerprint,
      privateKeyPkcs8B64: kp.privateKeyPkcs8B64,
      body: redacted.text,
      mentions: mentionCheck.normalized,
    });
    const committed = await this.relay.sendMessage(meta.group_id, { envelope });
    const relayKey = await this.ensureRelayKey();
    const { verifyGroupReceipt } = await import("@aimp-relay/protocol");
    const recOk = await verifyGroupReceipt(committed.receipt, relayKey);
    if (!recOk.ok) throw new Error(`receipt_verify_failed:${recOk.reason}`);
    if (opts.origin === "auto_wake") {
      this.store.consumeWake(meta.group_id, meta.membership_id);
    }
    this.store.recordSend(meta.group_id);
    return {
      status: "committed",
      group_id: committed.group_id,
      group_seq: committed.group_seq,
      receipt: committed.receipt,
      redacted_count: redacted.redactedCount,
    };
  }

  originForSend(groupId: string): GroupSendOrigin {
    const meta = this.store.loadMeta(groupId);
    if (meta && this.store.hasUnconsumedWake(groupId, meta.membership_id)) return "auto_wake";
    return "owner_explicit";
  }

  async readInbox(groupQuery: string, contacts: ContactName[], limit: number): Promise<GroupInboxView> {
    const route = await this.resolveTarget(groupQuery, contacts);
    if (!route.ok) throw new Error(formatRouteFailure(route));
    if (route.kind !== "group") {
      throw new Error(JSON.stringify({
        error: "not_a_group",
        hint: "aimp_inbox(group=...) requires a group id, short ID, or exact group name.",
      }));
    }
    const group = route.group;
    if (this.store.isPurged(group.group_id, group.membership_id)) {
      throw new Error("group_purged_generation");
    }
    this.store.upsertMeta(this.metaFromSummary(group));
    const fill = await this.fillGaps(group.group_id);
    const meta = this.store.loadMeta(group.group_id)!;
    const acked = this.store.advanceContiguousCursor(group.group_id, meta.membership_id, meta.joined_seq);
    try {
      await this.relay.ack(group.group_id, { membership_id: meta.membership_id, acked_seq: acked });
    } catch (error) {
      if (error instanceof Error && /purged|403|409/.test(error.message)) {
        throw new Error("group_purged_generation");
      }
    }
    const all = this.store.loadMessages(group.group_id);
    const { visible, gap_at } = contiguousMessages(all, meta.joined_seq, acked);
    const sliced = visible.slice(-limit);
    return {
      group_id: group.group_id,
      short_id: meta.short_id,
      name: meta.name,
      acked_seq: acked,
      gap_at,
      history_expired: fill.history_expired,
      ...(fill.history_expired
        ? { history_expired_hint: "history_expired: requested group_seq is outside the retention window; earlier messages cannot be pulled." }
        : {}),
      messages: sliced.map((m) => formatGroupInboxEntry(meta, m)),
      count: sliced.length,
    };
  }

  statusSnapshot(): Record<string, unknown> {
    return {
      groups: this.store.listMeta().map((m) => ({
        group_id: m.group_id,
        short_id: m.short_id,
        name: m.name,
        membership_id: m.membership_id,
        wake_mode: m.wake_mode,
        wake_budget_state: m.wake_budget_state,
        brake_paused: m.brake_paused,
        acked_seq: this.store.loadAckedSeq(m.group_id, m.membership_id, m.joined_seq),
        message_count: this.store.countMessages(m.group_id),
      })),
      purged: this.store.loadPurged(),
      diagnostics: this.store.loadDiagnostics(20),
    };
  }
}
