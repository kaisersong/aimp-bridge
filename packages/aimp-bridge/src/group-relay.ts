/**
 * Typed Group Relay client. Uses the Bridge signedFetch path; never accepts
 * a per-call relay_url override from MCP arguments.
 */

import type { AimpBridgeClient } from "./client.ts";
import {
  GROUP_RELAY_PATHS,
  GroupRelayError,
  type GroupAckRequest,
  type GroupDelivery,
  type GroupListResponse,
  type GroupPullResponse,
  type GroupRelayKey,
  type GroupRosterResponse,
  type GroupSendRequest,
  type GroupSendResponse,
  type GroupSummary,
  type GroupWakeGrantRequest,
  type GroupWakeGrantResponse,
} from "./group-contract.ts";
import type { GroupRoster } from "@aimp-relay/protocol";

async function readJson(res: Response): Promise<Record<string, unknown>> {
  const data = await res.json().catch(() => ({})) as Record<string, unknown>;
  if (!res.ok) {
    const retry = res.headers.get("retry-after");
    throw new GroupRelayError(
      res.status,
      typeof data.error === "string" ? data.error : `http_${res.status}`,
      retry ? Number(retry) : undefined,
    );
  }
  return data;
}

export class GroupRelayClient {
  constructor(
    private readonly client: AimpBridgeClient,
    private readonly relayUrlOverride?: string,
  ) {}

  async fetchRelayKey(): Promise<GroupRelayKey> {
    const res = await this.client.signedFetch("GET", GROUP_RELAY_PATHS.relayKey, undefined, this.relayUrlOverride);
    const data = await readJson(res);
    if (typeof data.relay_public_key_b64 !== "string" || typeof data.relay_key_fingerprint !== "string") {
      throw new GroupRelayError(res.status, "invalid_relay_key");
    }
    return {
      relay_public_key_b64: data.relay_public_key_b64,
      relay_key_fingerprint: data.relay_key_fingerprint,
    };
  }

  async listGroups(): Promise<GroupListResponse> {
    const res = await this.client.signedFetch("GET", GROUP_RELAY_PATHS.list, undefined, this.relayUrlOverride);
    if (res.status === 404 || res.status === 501) {
      return { groups: [] };
    }
    const data = await readJson(res);
    const groups = Array.isArray(data.groups) ? data.groups as GroupSummary[] : [];
    return {
      groups,
      relay_public_key_b64: typeof data.relay_public_key_b64 === "string" ? data.relay_public_key_b64 : undefined,
      relay_key_fingerprint: typeof data.relay_key_fingerprint === "string" ? data.relay_key_fingerprint : undefined,
    };
  }

  async getGroup(groupId: string): Promise<GroupSummary> {
    const res = await this.client.signedFetch("GET", GROUP_RELAY_PATHS.detail(groupId), undefined, this.relayUrlOverride);
    const data = await readJson(res);
    return data as unknown as GroupSummary;
  }

  async getRoster(groupId: string): Promise<GroupRosterResponse> {
    const res = await this.client.signedFetch("GET", GROUP_RELAY_PATHS.roster(groupId), undefined, this.relayUrlOverride);
    const data = await readJson(res);
    const roster = (data.roster ?? data) as GroupRoster;
    return {
      roster,
      relay_public_key_b64: typeof data.relay_public_key_b64 === "string" ? data.relay_public_key_b64 : undefined,
      relay_key_fingerprint: typeof data.relay_key_fingerprint === "string" ? data.relay_key_fingerprint : undefined,
    };
  }

  async sendMessage(groupId: string, body: GroupSendRequest): Promise<GroupSendResponse> {
    const res = await this.client.signedFetch("POST", GROUP_RELAY_PATHS.messages(groupId), body, this.relayUrlOverride);
    const data = await readJson(res);
    if (data.status !== "committed" || typeof data.group_seq !== "number" || !data.receipt) {
      throw new GroupRelayError(res.status, "invalid_commit_receipt");
    }
    return data as unknown as GroupSendResponse;
  }

  async pull(groupId: string, fromSeq: number, toSeq?: number): Promise<GroupPullResponse> {
    const qs = new URLSearchParams({ from_seq: String(fromSeq) });
    if (toSeq !== undefined) qs.set("to_seq", String(toSeq));
    const res = await this.client.signedFetch(
      "GET",
      `${GROUP_RELAY_PATHS.pull(groupId)}?${qs.toString()}`,
      undefined,
      this.relayUrlOverride,
    );
    if (res.status === 410) {
      const data = await res.json().catch(() => ({})) as Record<string, unknown>;
      return {
        group_id: groupId,
        messages: [],
        history_expired: true,
        expired_before_seq: typeof data.expired_before_seq === "number" ? data.expired_before_seq : fromSeq,
      };
    }
    const data = await readJson(res);
    if (data.history_expired === true) {
      return {
        group_id: groupId,
        messages: [],
        history_expired: true,
        expired_before_seq: typeof data.expired_before_seq === "number" ? data.expired_before_seq : fromSeq,
      };
    }
    return {
      group_id: groupId,
      messages: Array.isArray(data.messages) ? data.messages as GroupDelivery[] : [],
      joined_seq: typeof data.joined_seq === "number" ? data.joined_seq : undefined,
    };
  }

  async requestWakeGrant(groupId: string, body: GroupWakeGrantRequest): Promise<GroupWakeGrantResponse> {
    const res = await this.client.signedFetch("POST", GROUP_RELAY_PATHS.wakeGrants(groupId), body, this.relayUrlOverride);
    if (res.status === 409 || res.status === 403 || res.status === 429) {
      const data = await res.json().catch(() => ({})) as Record<string, unknown>;
      return {
        granted: false,
        reason: (typeof data.reason === "string" ? data.reason : typeof data.error === "string" ? data.error : "no_wake_grant") as GroupWakeGrantResponse["reason"],
        wake_budget_state: data.wake_budget_state as GroupWakeGrantResponse["wake_budget_state"],
      };
    }
    const data = await readJson(res);
    return {
      granted: data.granted === true,
      reason: data.reason as GroupWakeGrantResponse["reason"],
      brake_epoch: typeof data.brake_epoch === "number" ? data.brake_epoch : undefined,
      wake_budget_state: data.wake_budget_state as GroupWakeGrantResponse["wake_budget_state"],
    };
  }

  async ack(groupId: string, body: GroupAckRequest): Promise<void> {
    const res = await this.client.signedFetch("POST", GROUP_RELAY_PATHS.ack(groupId), body, this.relayUrlOverride);
    if (res.status === 409 || res.status === 403) {
      const data = await res.json().catch(() => ({})) as Record<string, unknown>;
      throw new GroupRelayError(res.status, typeof data.error === "string" ? data.error : "ack_rejected");
    }
    await readJson(res);
  }
}
