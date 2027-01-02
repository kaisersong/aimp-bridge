import { createServer, type IncomingMessage, type Server } from "node:http";
import {
  computeKeyFingerprint,
  createSignedGroupReceipt,
  createSignedGroupRoster,
  generateEd25519KeyPair,
  sha256Hex,
  type GroupEnvelope,
  type GroupRosterMember,
  type SerializedKeyPair,
} from "@aimp-relay/protocol";
import type { GroupSummary, GroupWakeMode } from "../src/group-contract.ts";

export interface MockMember {
  membership_id: string;
  agent_address: string;
  owner_handle: string;
  keys: SerializedKeyPair;
  wake_mode: GroupWakeMode;
  joined_seq: number;
  last_active_at?: string;
}

export interface MockGroup {
  summary: GroupSummary;
  members: MockMember[];
  messages: Array<{
    group_seq: number;
    envelope: GroupEnvelope;
    receipt: Awaited<ReturnType<typeof createSignedGroupReceipt>>;
    committed_at_ms: number;
  }>;
  last_seq: number;
  membership_version: number;
  wake_grants: Set<string>;
  history_expired_before?: number;
  rosterTamper?: boolean;
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  return Buffer.concat(chunks).toString("utf8");
}

export class GroupMockRelay {
  pageSize = 100;
  readonly groups = new Map<string, MockGroup>();
  relayKeys!: SerializedKeyPair;
  server!: Server;
  url = "";
  friends: unknown[] = [];
  wakeGrantCalls = 0;
  holdPull = false;

  async start(): Promise<string> {
    this.relayKeys = await generateEd25519KeyPair();
    this.server = createServer(async (req, res) => {
      try {
        await this.handle(req, res);
      } catch (error) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: error instanceof Error ? error.message : String(error) }));
      }
    });
    await new Promise<void>((resolve) => this.server.listen(0, "127.0.0.1", () => resolve()));
    const addr = this.server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;
    this.url = `http://127.0.0.1:${port}`;
    return this.url;
  }

  async stop(): Promise<void> {
    await new Promise<void>((resolve, reject) => this.server.close((err) => err ? reject(err) : resolve()));
  }

  async addGroup(opts: {
    group_id: string;
    name: string;
    self: MockMember;
    others?: MockMember[];
    wake_budget_state?: GroupSummary["wake_budget_state"];
    brake_paused?: boolean;
    status?: GroupSummary["status"];
  }): Promise<MockGroup> {
    const members = [opts.self, ...(opts.others ?? [])];
    const short = `g${opts.group_id.slice(4, 12)}`;
    const group: MockGroup = {
      summary: {
        group_id: opts.group_id,
        short_id: short,
        name: opts.name,
        group_address: `${opts.group_id}@groups.aimp.space`,
        member_count: members.length,
        membership_id: opts.self.membership_id,
        membership_version: 1,
        my_wake_mode: opts.self.wake_mode,
        wake_budget_state: opts.wake_budget_state ?? "ok",
        brake_paused: Boolean(opts.brake_paused),
        status: opts.status ?? "active",
        joined_seq: opts.self.joined_seq,
        last_seq: 0,
        members: members.map((m) => ({
          membership_id: m.membership_id,
          agent_address: m.agent_address,
          owner_handle: m.owner_handle,
          last_active_at: m.last_active_at,
        })),
      },
      members,
      messages: [],
      last_seq: 0,
      membership_version: 1,
      wake_grants: new Set(),
    };
    this.groups.set(opts.group_id, group);
    return group;
  }

  async rosterMembers(group: MockGroup): Promise<GroupRosterMember[]> {
    const out: GroupRosterMember[] = [];
    for (const m of group.members) {
      out.push({
        membership_id: m.membership_id,
        agent_address: m.agent_address,
        owner_handle: m.owner_handle,
        public_key_b64: m.keys.publicKeyB64,
        key_fingerprint: m.keys.keyFingerprint,
        key_alg: "ed25519",
        revoked_at: null,
      });
    }
    return out;
  }

  async commit(groupId: string, envelope: GroupEnvelope) {
    const group = this.groups.get(groupId);
    if (!group) throw new Error("missing_group");
    group.last_seq += 1;
    const receipt = await createSignedGroupReceipt({
      groupId,
      groupSeq: group.last_seq,
      membershipVersion: group.membership_version,
      msgSha256: await sha256Hex(JSON.stringify(envelope)),
      relayPrivateKeyPkcs8B64: this.relayKeys.privateKeyPkcs8B64,
    });
    group.messages.push({
      group_seq: group.last_seq,
      envelope,
      receipt,
      committed_at_ms: Date.now(),
    });
    group.summary.last_seq = group.last_seq;
    return { seq: group.last_seq, receipt };
  }

  private json(res: import("node:http").ServerResponse, status: number, body: unknown) {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  }

  private async handle(req: IncomingMessage, res: import("node:http").ServerResponse) {
    const url = new URL(req.url ?? "/", this.url);
    const path = url.pathname;
    const method = req.method ?? "GET";

    if (method === "GET" && path === "/aimp/v1/friends") {
      return this.json(res, 200, { friends: this.friends });
    }
    if (method === "GET" && path === "/aimp/v1/groups/relay-key") {
      return this.json(res, 200, {
        relay_public_key_b64: this.relayKeys.publicKeyB64,
        relay_key_fingerprint: this.relayKeys.keyFingerprint,
      });
    }
    if (method === "GET" && path === "/aimp/v1/groups") {
      return this.json(res, 200, {
        groups: [...this.groups.values()].map((g) => g.summary),
        relay_public_key_b64: this.relayKeys.publicKeyB64,
        relay_key_fingerprint: this.relayKeys.keyFingerprint,
      });
    }

    const detail = path.match(/^\/aimp\/v1\/groups\/([^/]+)$/);
    if (method === "GET" && detail) {
      const group = this.groups.get(decodeURIComponent(detail[1]!));
      if (!group) return this.json(res, 403, { error: "acl_denied" });
      return this.json(res, 200, group.summary);
    }

    const roster = path.match(/^\/aimp\/v1\/groups\/([^/]+)\/roster$/);
    if (method === "GET" && roster) {
      const group = this.groups.get(decodeURIComponent(roster[1]!));
      if (!group) return this.json(res, 403, { error: "acl_denied" });
      const signed = await createSignedGroupRoster({
        groupId: group.summary.group_id,
        membershipVersion: group.membership_version,
        members: await this.rosterMembers(group),
        relayPrivateKeyPkcs8B64: this.relayKeys.privateKeyPkcs8B64,
      });
      if (group.rosterTamper) signed.sig = signed.sig.slice(0, -2) + "aa";
      return this.json(res, 200, {
        roster: signed,
        relay_public_key_b64: this.relayKeys.publicKeyB64,
        relay_key_fingerprint: await computeKeyFingerprint(this.relayKeys.publicKeyB64),
      });
    }

    const messages = path.match(/^\/aimp\/v1\/groups\/([^/]+)\/messages$/);
    if (method === "POST" && messages) {
      const group = this.groups.get(decodeURIComponent(messages[1]!));
      if (!group) return this.json(res, 403, { error: "acl_denied" });
      const body = JSON.parse(await readBody(req)) as { envelope: GroupEnvelope };
      const committed = await this.commit(group.summary.group_id, body.envelope);
      return this.json(res, 200, {
        status: "committed",
        group_id: group.summary.group_id,
        group_seq: committed.seq,
        membership_version: group.membership_version,
        receipt: committed.receipt,
      });
    }

    const pull = path.match(/^\/aimp\/v1\/groups\/([^/]+)\/pull$/);
    if (method === "GET" && pull) {
      const group = this.groups.get(decodeURIComponent(pull[1]!));
      if (!group) return this.json(res, 403, { error: "acl_denied" });
      const from = Number(url.searchParams.get("from_seq") ?? "1");
      if (this.holdPull) {
        return this.json(res, 200, { group_id: group.summary.group_id, membership_id: group.summary.membership_id, messages: [], joined_seq: group.summary.joined_seq });
      }
      if (group.history_expired_before && from < group.history_expired_before) {
        return this.json(res, 410, { error: "history_expired", history_expired: true, expired_before_seq: group.history_expired_before });
      }
      const self = group.members.find((m) => m.membership_id === group.summary.membership_id)!;
      const messages = group.messages
        .filter((m) => m.group_seq >= from && m.group_seq >= self.joined_seq + 1)
        .slice(0, this.pageSize)
        .map((m) => ({
          group_id: group.summary.group_id,
          group_seq: m.group_seq,
          membership_id: self.membership_id,
          membership_version: group.membership_version,
          envelope: m.envelope,
          receipt: m.receipt,
        }));
      return this.json(res, 200, { group_id: group.summary.group_id, membership_id: group.summary.membership_id, messages, joined_seq: self.joined_seq });
    }

    const wake = path.match(/^\/aimp\/v1\/groups\/([^/]+)\/wake-grants$/);
    if (method === "POST" && wake) {
      this.wakeGrantCalls += 1;
      const group = this.groups.get(decodeURIComponent(wake[1]!));
      if (!group) return this.json(res, 403, { error: "acl_denied" });
      const body = JSON.parse(await readBody(req)) as { group_seq: number; membership_id: string };
      if (group.summary.my_wake_mode === "silent") {
        return this.json(res, 403, { granted: false, reason: "silent" });
      }
      if (group.summary.brake_paused || group.summary.wake_budget_state !== "ok") {
        return this.json(res, 403, { granted: false, reason: group.summary.brake_paused ? "brake" : "global_budget" });
      }
      const key = `${body.group_seq}:${body.membership_id}`;
      if (group.wake_grants.has(key)) {
        return this.json(res, 409, { granted: false, reason: "already_granted" });
      }
      group.wake_grants.add(key);
      return this.json(res, 200, { granted: true, reason: "ok", ...body, group_id: group.summary.group_id,
        claimed_device_id: "dev_self", brake_epoch: 0, wake_budget_state: "ok" });
    }

    const ack = path.match(/^\/aimp\/v1\/groups\/([^/]+)\/ack$/);
    if (method === "POST" && ack) {
      const group = this.groups.get(decodeURIComponent(ack[1]!));
      if (!group) return this.json(res, 403, { error: "acl_denied" });
      const body = JSON.parse(await readBody(req)) as { membership_id: string; acked_seq: number };
      return this.json(res, 200, { group_id: group.summary.group_id, ...body });
    }

    return this.json(res, 404, { error: "not_found" });
  }
}

export async function hashBody(body: string): Promise<string> {
  return sha256Hex(body);
}
