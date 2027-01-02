import { selectDevice } from "./device-directory.ts";
import { bloodNumber, verifyRelayEnvelope, type RelayEnvelope } from "@aimp-relay/protocol";
import { AimpBridgeClient, resolveRelayUrl, type FriendDirectory } from "./client.ts";
import type { ProposalPlan } from "./preflight.ts";
import { projectContacts, projectGrant } from "./blood-engine.ts";
import { digest, ReplyStore } from "./reply-store.ts";
import type { BridgeConfig } from "./store.ts";
import { plainLetter, responseAct, waitId } from "./reply-wire.ts";

export class NoAccess extends Error {}

export function candidates(data: FriendDirectory, self: string) {
  const {own,rows}=projectContacts<ProposalPlan>(data,self);
  const own_candidates = own ? rows.filter(r=>r[1]===1).map(r=>r[0]) : null;
  const linked_candidates = rows.filter(r=>r[1]===2).map(r=>r[0]);
  const routes=rows.map(([address,,route])=>{
    return {address,outbound:route.outbound_tier??null,inbound:route.return_tier??null,
      proposal_round_trip:route.proposal_round_trip,preflight:route.next,
      bilateral:"bilateral" in route?route.bilateral:undefined};
  });
  return {own_candidates,linked_candidates,routes};
}

export function trackingScope(client: AimpBridgeClient, override?: string) {
  const store = client.store, cfg = store.requireConfig(), kp = store.requireKeyPair();
  const relay = resolveRelayUrl(override,cfg.relayUrl);
  if (relay !== cfg.relayUrl.replace(/\/$/,"")) throw new NoAccess("tracking_relay_mismatch");
  const scope = digest([relay,cfg.handle,cfg.address,cfg.deviceId,kp.keyFingerprint]);
  const check = (other: BridgeConfig, fingerprint: string) => fingerprint === kp.keyFingerprint &&
    other.address === cfg.address && other.handle === cfg.handle && other.deviceId === cfg.deviceId &&
    other.relayUrl === cfg.relayUrl;
  const current = () => {
    if (!check(store.requireConfig(),store.requireKeyPair().keyFingerprint)) throw new NoAccess("enrollment_changed");
  };
  return {client,scope,relay,self:cfg.address,db:new ReplyStore(store.dataDir,scope),check,current};
}
export type Scope = ReturnType<typeof trackingScope>;

export function relationship(data: FriendDirectory, self: string, peer: string, proposal: boolean) {
  return projectGrant(data,self,peer,proposal);
}

// Never send a grant, peer key or address to the policy. Re-read the live
// local pin after asynchronous work and once more when HTTP signing ends.
export function samePeer(ctx:Scope,peer:string,pin:string,key:string,enrolled=true,live=true,signal?:AbortSignal){
  const current=ctx.client.store.loadPins()[peer];
  return bloodNumber("reply_access",Number(enrolled),Number(current?.address===peer),
    Number(current?.keyFingerprint===pin),Number(current?.publicKeyB64===key),
    Number(live),Number(!!signal?.aborted))===1;
}

export async function access(ctx: Scope, peer: string, proposal: boolean, expected?: {pin:string;grant?:string}, signal?: AbortSignal) {
  const {client,self,relay,check,current} = ctx;
  current();
  const directory = await client.listFriends(relay,check,signal);
  const grant = relationship(directory,self,peer,proposal);
  if (!grant || (expected?.grant && grant !== expected.grant)) throw new NoAccess("reply_access_changed");
  const keys = await client.resolveAddress(peer,relay,signal);
  const pin = client.store.loadPins()[peer];
  const device = selectDevice(keys,peer,{action:"reply",pin,expected:expected?.pin});
  if (!device) throw new NoAccess("reply_key_changed");
  const fp = device.key_fingerprint;
  current();
  if (!pin) client.store.pinPeer({address:peer,keyFingerprint:fp,publicKeyB64:device.public_key_b64,
    pinnedAt:new Date().toISOString()});
  const key=device.public_key_b64;
  const checkPeer=(cfg:BridgeConfig,fingerprint:string,live=true)=>
    samePeer(ctx,peer,fp,key,check(cfg,fingerprint),live,signal);
  return {pin:fp,grant,publicKey:key,checkPeer};
}

export function checkWait(value: unknown): asserts value is string {
  if (typeof value !== "string" || !waitId.test(value)) throw Error("invalid_wait_id");
}

export async function checkedParent(ctx: Scope, peer: string, ref: string, thread: string | undefined, act: string, signal?:AbortSignal) {
  const rows = ctx.client.store.loadInbox().filter(({outer:e}) => e.from === peer && e.to === ctx.self &&
    e.payload.id === ref && (thread === undefined || e.payload.thread_id === thread));
  const e: RelayEnvelope | undefined = rows.length === 1 ? rows[0]!.outer : undefined;
  if (!e || !plainLetter(e,false) || !responseAct(e.payload.act,act)) throw Error("invalid_reply_reference");
  const { publicKey,checkPeer } = await access(ctx,peer,e.payload.act==="propose",{pin:e.sender_key_id},signal);
  if (!(await verifyRelayEnvelope(e,publicKey,{isRelayReplay:true})).ok) throw Error("invalid_reply_reference");
  ctx.current();
  return {threadId:e.payload.thread_id,checkPeer};
}
