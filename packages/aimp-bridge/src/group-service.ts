import {OperatorNotice} from "./diagnostics.ts";
/**
 * Bridge-side Group G1 orchestration: routing, verify, store, pull, wake, purge.
 */

import {
  bloodNumber, bloodText, bloodReal, verifyGroupReceipt,
  createSignedGroupEnvelope,checkGroupBinding,
  deriveShortGroupId,
  validateGroupMentions,
  type GroupRoster,
} from "@aimp-relay/protocol";
import type { AimpBridgeClient } from "./client.ts";
import { redactOutboundSecrets } from "./security.ts";
import {
  GroupRelayError,
  type GroupDelivery,
  type GroupPurgeFrame,
  type GroupSendOrigin,
  type GroupSummary,
} from "./group-contract.ts";
import { GroupRelayClient } from "./group-relay.ts";
import { GroupStore, type StoredGroupMeta, type StoredGroupMessage } from "./group-store.ts";
import {
  GroupNameCache,
  formatRouteFailure,
  resolveExactRoute,
  type ContactName,
  type RouteResult,
} from "./group-route.ts";
import { formatGroupInboxEntry, type GroupInboxEntry } from "./group-format.ts";
import { diagnose, evaluateAutoSend, evaluateWakeEligibility, groupDecision } from "./group-brake.ts";
import {
  loadPinnedRelayGroupKey,
  pinRelayGroupKey,
  verifyAndPinRoster,
  verifyInboundGroupDelivery,
} from "./group-verify.ts";

function ingress(sequence: number, membershipId: string, meta: StoredGroupMeta | null): number {
  const action = bloodNumber("group_ingress", BigInt(sequence), BigInt(meta?.joined_seq ?? 0),
    BigInt(meta?.last_seq ?? 0), Number(meta?.membership_id === membershipId));
  if (action === 2) throw new Error("stale_membership_generation");
  if (action === 3) throw new Error("history_before_joined_seq");
  if (action !== 1 && action !== 4) throw new Error("invalid_group_seq");
  return action;
}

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
    this.relay = new GroupRelayClient(client, relayUrlOverride);
    this.store = new GroupStore(client.store,relayUrlOverride,this.relay.current);
  }

  private visibility(row:GroupSummary|StoredGroupMeta) {
    return bloodNumber("group_visibility",Number(this.store.isPurged(row.group_id,row.membership_id)),
      row.status,Number(!!row.brake_paused),row.wake_budget_state);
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
      brake_paused: this.visibility(g)===2,
      status: g.status,
      member_count: g.member_count,
      wake_budget_state: g.wake_budget_state,
      last_seq: g.last_seq,
      roster_json: rosterJson,
    };
  }

  private truncateMembers(g: GroupSummary): GroupSummary {
    const members = g.members ?? [];
    const times = members.map(m => m.last_active_at ? Date.parse(m.last_active_at) : null);
    const result = bloodText("group_rank",512,JSON.stringify({times}),g.member_count);
    return { ...g, members: result === "all" ? members : result.split(",").map(i => members[Number(i)]!) };
  }

  async ensureRelayKey(inline?: { relay_public_key_b64?: string; relay_key_fingerprint?: string }): Promise<string> {
    this.relay.current();
    const pinned = loadPinnedRelayGroupKey(this.client.store);
    if (inline?.relay_public_key_b64) {
      return pinRelayGroupKey(this.client.store, inline.relay_public_key_b64, inline.relay_key_fingerprint,this.relay.current);
    }
    if (pinned) return pinned;
    const key = await this.relay.fetchRelayKey();
    return pinRelayGroupKey(this.client.store, key.relay_public_key_b64, key.relay_key_fingerprint,this.relay.current);
  }

  async refreshDirectory(force = false): Promise<GroupSummary[]> {
    this.relay.current();
    if (!force && !this.cache.stale()) return this.cache.snapshot();
    const listed = await this.relay.listGroups();
    if (listed.relay_public_key_b64) {
      await this.ensureRelayKey(listed);
    } else if (listed.groups.length > 0) {
      await this.ensureRelayKey();
    }
    const active: GroupSummary[] = [];
    await this.store.withDelivery(async () => {
      this.relay.current();
      for (const g of listed.groups) {
        if (this.store.isPurged(g.group_id, g.membership_id)) continue;
        this.store.upsertMeta(this.metaFromSummary(g));
        active.push(g);
      }
    });
    this.relay.current();
    this.cache.put(active);
    return active;
  }

  async listContactsGroups(): Promise<GroupSummary[]> {
    try {
      const groups = await this.refreshDirectory(true);
      return groups
        .filter((g) => this.visibility(g)!==0)
        .map((g) => this.truncateMembers(g));
    } catch (error) {
      this.relay.current();
      const http=error instanceof GroupRelayError?error.status:0;
      const io=error instanceof TypeError || (error instanceof DOMException && error.name==="TimeoutError");
      if(!bloodNumber("group_fallback",http,Number(io)))return [];
      return this.store.listMeta()
        .filter((m) => this.visibility(m)!==0)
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
    this.relay.current();
    let result = resolveExactRoute({ query, groups, contacts });
    if (!result.ok) {
      groups = await this.refreshDirectory(true);
      this.relay.current();
      result = resolveExactRoute({ query, groups, contacts });
    }
    return result;
  }

  async loadVerifiedRoster(groupId: string): Promise<GroupRoster> {
    const relayKey = await this.ensureRelayKey();
    const fetched = await this.relay.getRoster(groupId);
    if (fetched.roster.group_id !== groupId) throw new Error("roster_group_mismatch");
    if (fetched.relay_public_key_b64) {
      await pinRelayGroupKey(this.client.store, fetched.relay_public_key_b64, fetched.relay_key_fingerprint,this.relay.current);
    }
    return verifyAndPinRoster({
      store: this.client.store,
      groupStore: this.store,
      roster: fetched.roster,
      current:this.relay.current,
      relayPublicKeyB64: loadPinnedRelayGroupKey(this.client.store) ?? relayKey,
    });
  }

  /** Called by the authenticated inbox adapter after Blood accepted the original frame. */
  async onGroupFrame(frame: { type: string; [key: string]: unknown }): Promise<void> {
    this.relay.current();
    if (frame.type === "group.purge") {
      this.applyPurge({ group_id: frame.group_id as string, membership_id: frame.membership_id as string,
        reason: typeof frame.reason === "string" ? frame.reason : "purged" });
      return;
    }
    await this.ingestDelivery((frame.delivery ?? frame) as GroupDelivery);
  }

  async ingestDelivery(delivery: GroupDelivery, opts?: { nowMs?: number }): Promise<{ stored: boolean; wake: boolean }> {
    return this.store.withDelivery(() => this.ingestVerified(delivery, opts));
  }

  private async ingestVerified(delivery: GroupDelivery, opts?: { nowMs?: number }): Promise<{ stored: boolean; wake: boolean }> {
    const generation=(refreshed:number)=>{
      this.relay.current();
      const meta=this.store.loadMeta(delivery.group_id);
      const membershipId=delivery.membership_id || meta?.membership_id;
      const state=bloodNumber("group_membership",refreshed,Number(!!meta),Number(!!membershipId),
        Number(membershipId===meta?.membership_id),Number(!!membershipId && this.store.isPurged(delivery.group_id,membershipId)));
      return {state,meta,membershipId};
    };
    let scope=generation(0);
    if(scope.state===1) {
      await this.refreshDirectory(true);
      scope=generation(1);
    }
    const {state,meta,membershipId}=scope;
    if(state===3)throw Error("unknown_group_membership");
    if(state===4)throw Error("group_purged_generation");
    if(state!==2 || !meta || !membershipId)throw Error("stale_membership_generation");
    const roster = await this.loadVerifiedRoster(delivery.group_id);
    const msg = await this.verifyRow(meta, roster, delivery, opts?.nowMs);
    this.relay.current();
    if (this.store.fullyIndexed(delivery.group_id, membershipId, delivery.group_seq,
      delivery.envelope, delivery.receipt, delivery.envelope_json)) return { stored:false, wake:false };
    const stored = this.store.insertPage([msg], roster.membership_version) === 1;
    await this.fillGaps(delivery.group_id);
    const wake = stored ? await this.maybeWake(delivery) : false;
    return { stored, wake };
  }

  /** Push and historical reads share the same cryptographic and membership checks. */
  private async verifyRow(meta: StoredGroupMeta, roster: GroupRoster, delivery: GroupDelivery,
    nowMs?: number): Promise<StoredGroupMessage> {
    const { group_id, membership_id } = meta;
    const self = this.client.store.requireConfig().address;
    const current = roster.members.some(m => m.membership_id === membership_id && !m.revoked_at && m.agent_address === self);
    const same = delivery.group_id === group_id && delivery.membership_id === membership_id;
    if (!Number.isSafeInteger(delivery.membership_version) || delivery.membership_version < 1 ||
        !bloodNumber("group_snapshot", Number(same), Number(current), BigInt(roster.membership_version),
          BigInt(meta.membership_version), BigInt(delivery.membership_version))) throw Error("stale_membership_generation");
    ingress(delivery.group_seq, membership_id, meta);
    const relayKey = loadPinnedRelayGroupKey(this.client.store);
    if (!relayKey) throw Error("relay_key_unpinned");
    const { group_seq, envelope, envelope_json, receipt, membership_version } = delivery;
    await verifyInboundGroupDelivery({
      envelope, receipt, roster, relayPublicKeyB64: relayKey, expectedGroupId: group_id, expectedSeq: group_seq,
      membershipVersion: membership_version, original: envelope_json, nowMs,
    });
    return {
      group_id, group_seq, membership_id, envelope, envelope_json, receipt,
      sender_membership_id: envelope.sender_membership_id, sender_agent: envelope.sender_agent,
      mentions: envelope.mentions, body: envelope.body, received_at: new Date().toISOString(),
    };
  }

  async fillGaps(groupId: string): Promise<{ history_expired: boolean; expired_before_seq?: number }> {
    return this.store.withDelivery(async () => {
      this.relay.current();
      const meta = this.store.loadMeta(groupId);
      if (!meta) return { history_expired: false };
      const { membership_id: member, joined_seq: joined, last_seq: target } = meta;
      const advance = () => this.store.advanceContiguousCursor(groupId, member, joined);
      let through = advance();
      const step = (previous: number, rows: number, sameJoin: boolean, expired: boolean) =>
        bloodNumber("group_sync", BigInt(through), BigInt(target), BigInt(previous),
          Number(this.store.loadMeta(groupId)?.membership_id === member), Number(sameJoin), Number(expired), rows);
      let action = step(0, 0, true, false);
      while (action === 1) {
        const from = through + 1;
        const page = await this.relay.pull(groupId, from, target, member);
        const rows = page.messages.length;
        const sameJoin = page.joined_seq === undefined || page.joined_seq === joined;
        action = step(0, rows, sameJoin, page.history_expired === true);
        if (action === 3) {
          diagnose(this.store, groupId, "history_expired", { from_seq: from, expired_before_seq: page.expired_before_seq });
          return { history_expired: true, expired_before_seq: page.expired_before_seq };
        }
        if (action !== 1 || rows === 0) break;
        const roster = await this.loadVerifiedRoster(groupId);
        const batch: StoredGroupMessage[] = [];
        for (const msg of page.messages) batch.push(await this.verifyRow(meta, roster, msg));
        this.relay.current();
        this.store.insertPage(batch, roster.membership_version);
        through = advance();
        action = step(from, rows, sameJoin, false);
      }
      if (!action) throw Error("stale_membership_generation");
      return { history_expired: false };
    });
  }

  async maybeWake(delivery: GroupDelivery): Promise<boolean> {
    this.relay.current();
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
    if (!latest || latest.membership_id !== meta.membership_id) return false;
    const check = groupDecision(latest, "wake", 0, Date.now(), 0, true);
    if (!check.allow) {
      const reason = check.reason ?? "no_wake_grant";
      diagnose(this.store, delivery.group_id, reason, { group_seq: delivery.group_seq, phase: "pre_grant" });
      this.store.recordWake(delivery.group_id, delivery.group_seq, meta.membership_id, false, reason);
      return false;
    }
    const grant = await this.relay.requestWakeGrant(delivery.group_id, {
      group_seq: delivery.group_seq,
      membership_id: meta.membership_id,
    });
    this.relay.current();
    if (!grant.granted) {
      const reason = bloodText("group_denial",48,grant.reason??"",1);
      diagnose(this.store, delivery.group_id, reason, { group_seq: delivery.group_seq, phase: "grant" });
      this.store.recordWake(delivery.group_id, delivery.group_seq, meta.membership_id, false, String(reason));
      return false;
    }
    return this.store.recordWake(delivery.group_id, delivery.group_seq, meta.membership_id, true, "ok");
  }

  applyPurge(frame: Pick<GroupPurgeFrame, "group_id" | "membership_id" | "reason">): void {
    this.relay.current();
    this.store.purge(frame.group_id, frame.membership_id, frame.reason);
    this.cache.invalidate();
  }

  async sendGroup(opts: {
    group: GroupSummary;
    body: string;
    mentions?: unknown;
    origin: GroupSendOrigin;
  }): Promise<{ status: "committed"; group_id: string; group_seq: number; receipt: unknown; redacted_count: number }> {
    this.relay.current();
    const mentionCheck = validateGroupMentions(opts.mentions);
    if (!mentionCheck.ok) {
      throw new Error(`${mentionCheck.code}: ${mentionCheck.reason}`);
    }
    let meta = this.store.loadMeta(opts.group.group_id);
    if (!meta) {
      this.store.upsertMeta(this.metaFromSummary(opts.group));
      meta = this.store.loadMeta(opts.group.group_id);
    }
    if (!meta || meta.membership_id !== opts.group.membership_id || meta.group_address !== opts.group.group_address) {
      throw Error("stale_membership_generation");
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
    const relayKey = await this.ensureRelayKey();
    this.relay.current();
    const reservation = this.store.reserveSend(meta, opts.origin);
    if (!reservation.allow) {
      diagnose(this.store, meta.group_id, reservation.reason ?? "no_wake_grant", { origin: opts.origin, phase: "reserve" });
      throw new Error(`group_send_blocked:${reservation.reason}`);
    }
    const committed = await this.relay.sendMessage(meta.group_id, { envelope });
    const recOk = await verifyGroupReceipt(committed.receipt, relayKey);
    if (!recOk.ok) throw new Error(`receipt_verify_failed:${recOk.reason}`);
    await checkGroupBinding({envelope,receipt:committed.receipt,group_id:committed.group_id,
      group_seq:committed.group_seq,membership_version:committed.membership_version});
    this.relay.current();
    this.cache.invalidate();
    return {
      status: "committed",
      group_id: committed.group_id,
      group_seq: committed.group_seq,
      receipt: committed.receipt,
      redacted_count: redacted.redactedCount,
    };
  }

  originForSend(groupId: string): GroupSendOrigin {
    this.relay.current();
    const meta = this.store.loadMeta(groupId);
    if (meta && this.store.hasUnconsumedWake(groupId, meta.membership_id)) return "auto_wake";
    return "owner_explicit";
  }

  async readInbox(groupQuery: string, contacts: ContactName[], limit: number): Promise<GroupInboxView> {
    // The name cache is for resolution only. A fresh directory snapshot is
    // needed to know which messages exist and which generation is current.
    const route=resolveExactRoute({query:groupQuery,contacts,groups:await this.refreshDirectory(true)});
    if (!route.ok) throw new OperatorNotice(formatRouteFailure(route));
    if (route.kind !== "group") {
      throw new OperatorNotice(JSON.stringify({
        error: "not_a_group",
        hint: "aimp_inbox(group=...) requires a group id, short ID, or exact group name.",
      }));
    }
    this.relay.current();
    const group = route.group;
    if (this.store.isPurged(group.group_id, group.membership_id)) {
      throw new Error("group_purged_generation");
    }
    this.store.upsertMeta(this.metaFromSummary(group));
    const fill = await this.fillGaps(group.group_id);
    this.relay.current();
    const meta = this.store.loadMeta(group.group_id);
    if (!meta || meta.membership_id!==group.membership_id) throw Error("stale_membership_generation");
    const acked = this.store.advanceContiguousCursor(group.group_id, meta.membership_id, meta.joined_seq);
    const sliced=this.store.loadWindow(group.group_id,meta.membership_id,acked,limit);
    const count=bloodNumber("inbox_limit",bloodReal(limit));
    if(!bloodNumber("group_window",bloodReal(meta.joined_seq),bloodReal(acked),count,sliced.length))
      throw Error("invalid_group_index");
    const relayKey=loadPinnedRelayGroupKey(this.client.store);
    for(const [i,row] of sliced.entries()){
      const proof=relayKey && await verifyGroupReceipt(row.receipt,relayKey);
      if(!bloodNumber("group_history",bloodReal(row.group_seq),bloodReal(acked),sliced.length-1-i,
          bloodReal(row.receipt.membership_version),bloodReal(meta.membership_version),Number(!!proof && proof.ok)))
        throw Error("invalid_group_proof");
    }
    this.relay.current();
    if(this.store.loadMeta(group.group_id)?.membership_id!==meta.membership_id)throw Error("stale_membership_generation");
    try {
      await this.relay.ack(group.group_id, { membership_id: meta.membership_id, acked_seq: acked });
    } catch (error) {
      if (error instanceof GroupRelayError && (error.status === 403 || error.status === 409)) {
        throw new Error("group_purged_generation");
      }
      throw error;
    }
    this.relay.current();
    if(this.store.loadMeta(group.group_id)?.membership_id!==meta.membership_id)throw Error("stale_membership_generation");
    const gap_at = this.store.firstGap(group.group_id, meta.membership_id, meta.joined_seq)
      ?? (meta.last_seq > acked ? acked + 1 : null);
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
    this.relay.current();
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
