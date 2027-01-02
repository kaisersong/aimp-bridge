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
import { bloodNumber, bloodReal, bloodText, readObjectPage, type GroupRoster } from "@aimp-relay/protocol";

type Fields = Record<string, unknown>;

function boundary(expired:boolean,from:number,value:unknown){
  const at=bloodText("group_page_start",32,Number(expired),bloodReal(from),bloodReal(typeof value==="number"?value:NaN));
  if(at==="!")throw new GroupRelayError(expired?410:200,expired?"invalid_group_expiry":"invalid_group_page");
  return Number(at);
}

function validate(res: Response, kind: string, data: unknown, group = "", member = "", seq = 0, actor = ""): number {
  if (Number.isSafeInteger(seq) && seq >= 0 && data && typeof data === "object") {
    const value = bloodNumber("group_result",kind,JSON.stringify(data),group,member,BigInt(seq),actor);
    if (value > 0) return value;
  }
  throw new GroupRelayError(res.status,"invalid_group_" + kind);
}

function keys(data: Fields) {
  return {
    relay_public_key_b64: typeof data.relay_public_key_b64 === "string" ? data.relay_public_key_b64 : undefined,
    relay_key_fingerprint: typeof data.relay_key_fingerprint === "string" ? data.relay_key_fingerprint : undefined,
  };
}

export class GroupRelayClient {
  private readonly enrollment:ReturnType<AimpBridgeClient["pinEnrollment"]>;
  readonly current:()=>void;
  constructor(
    private readonly client: AimpBridgeClient,
    private readonly relayUrlOverride?: string,
  ) {
    this.enrollment=client.pinEnrollment(relayUrlOverride);
    this.current=this.enrollment.ensure;
  }

  private async request(kind:string,path:string,body?:unknown) {
    this.current();
    const res=await this.client.signedFetch(body===undefined?"GET":"POST",path,body,
      this.relayUrlOverride,this.enrollment.check);
    this.current();
    const data=await readObjectPage<Fields>(res);
    this.current();
    const account=res.headers.get("X-AIMP-Account");
    const error=typeof data?.error==="string" && data.error.length<=80?data.error:"";
    const result=bloodNumber("group_http",kind,res.status,
      account===null?0:account===this.client.store.requireConfig().handle?1:2,
      Number(!!data),Number(!!data && "error" in data),error);
    if(result===2)return {res,data:{groups:[]} as Fields,result};
    if(result===5 || result===6){
      const retry=Number(res.headers.get("retry-after"));
      throw new GroupRelayError(res.status,result===5?error:"http_"+res.status,
        Number.isSafeInteger(retry)&&retry>0?retry:undefined);
    }
    if(!data || !result)throw new GroupRelayError(res.status,"invalid_group_response");
    return {res,data,result};
  }

  async fetchRelayKey(): Promise<GroupRelayKey> {
    const {res,data}=await this.request("relay",GROUP_RELAY_PATHS.relayKey);
    validate(res,"relay",data);
    return keys(data) as GroupRelayKey;
  }

  async listGroups(): Promise<GroupListResponse> {
    const {res,data}=await this.request("list",GROUP_RELAY_PATHS.list);
    if (!Array.isArray(data.groups)) throw new GroupRelayError(res.status,"invalid_group_list");
    const self = this.client.store.requireConfig().address;
    for(const item of data.groups)validate(res,"item",item,"","",0,self);
    validate(res,"list",{ids:data.groups.map(item=>item.group_id)});
    return { groups: data.groups as GroupSummary[], ...keys(data) };
  }

  async getGroup(groupId: string): Promise<GroupSummary> {
    const {res,data}=await this.request("detail",GROUP_RELAY_PATHS.detail(groupId));
    const self = this.client.store.requireConfig().address;
    let item = data;
    if ("group" in data) {
      const {group,my_memberships,members}=data;
      const view=validate(res,"detail",{group,my_memberships,members},groupId,"",0,self);
      const g=group as Fields;
      const mine=(my_memberships as Fields[])[0]!;
      item = { ...g, members, member_count: g.active_member_count,
        membership_id: mine.membership_id, agent_address: mine.agent_address,
        my_wake_mode: mine.wake_mode, joined_seq: mine.joined_seq,
        wake_budget_state: view===2 ? "braked" : "ok" };
    }
    validate(res, "item", item, groupId, "", 0, self);
    return item as unknown as GroupSummary;
  }

  async getRoster(groupId: string): Promise<GroupRosterResponse> {
    const {data}=await this.request("roster",GROUP_RELAY_PATHS.roster(groupId));
    const roster = (data.roster ?? data) as GroupRoster;
    return { roster, ...keys(data) };
  }

  async sendMessage(groupId: string, body: GroupSendRequest): Promise<GroupSendResponse> {
    const {res,data}=await this.request("commit",GROUP_RELAY_PATHS.messages(groupId),body);
    validate(res,"commit",data,groupId);
    return data as unknown as GroupSendResponse;
  }

  async pull(groupId: string, fromSeq: number, toSeq?: number, membershipId = ""): Promise<GroupPullResponse> {
    const qs = new URLSearchParams({ from_seq: String(fromSeq) });
    if (toSeq !== undefined) qs.set("to_seq", String(toSeq));
    const {res,data,result:http}=await this.request("pull",`${GROUP_RELAY_PATHS.pull(groupId)}?${qs}`);
    if (http===4) return { group_id: groupId, messages: [], history_expired: true,
      expired_before_seq:boundary(true,fromSeq,data.expired_before_seq) };
    if (!Array.isArray(data.messages)) throw new GroupRelayError(res.status,"invalid_group_page");
    const { messages, ...head } = data;
    const result = validate(res,"pull",{ ...head, count: messages.length },groupId,membershipId,fromSeq);
    if (result === 3) return { group_id: groupId, messages: [], history_expired: true,
      expired_before_seq: data.expired_before_seq as number | undefined };
    const joined_seq = head.joined_seq as number;
    const member = head.membership_id as string;
    const first=boundary(false,fromSeq,joined_seq);
    const rows=messages.map(row=>({
      group_id:row?.group_id,group_seq:row?.group_seq,membership_id:row?.membership_id,
      membership_version:row?.membership_version,envelope:{group_id:row?.envelope?.group_id},
      receipt:{group_id:row?.receipt?.group_id,group_seq:row?.receipt?.group_seq,
        membership_version:row?.receipt?.membership_version},
    }));
    validate(res,"delivery",{rows,upper:toSeq??Number.MAX_SAFE_INTEGER,
      last:head.last_seq??Number.MAX_SAFE_INTEGER},groupId,member,first);
    return { group_id: groupId, messages: messages as GroupDelivery[], joined_seq };
  }

  async requestWakeGrant(groupId: string, body: GroupWakeGrantRequest): Promise<GroupWakeGrantResponse> {
    const {res,data,result:http}=await this.request("wake",GROUP_RELAY_PATHS.wakeGrants(groupId),body);
    const denial=()=>bloodText("group_denial",48,typeof data.reason==="string"?data.reason.slice(0,64):"",0) as GroupWakeGrantResponse["reason"];
    if (http===3) return {granted:false,reason:denial()};
    const decision = validate(res, "wake", data, groupId, body.membership_id, body.group_seq, this.client.store.requireConfig().deviceId);
    return {
      granted: decision === 1,
      reason: decision===1?"ok":denial(),
      brake_epoch: typeof data.brake_epoch === "number" ? data.brake_epoch : undefined,
      wake_budget_state: data.wake_budget_state as GroupWakeGrantResponse["wake_budget_state"],
    };
  }

  async ack(groupId: string, body: GroupAckRequest): Promise<void> {
    const {res,data}=await this.request("ack",GROUP_RELAY_PATHS.ack(groupId),body);
    validate(res, "ack", data, groupId, body.membership_id, body.acked_seq);
  }
}
