import { computeKeyFingerprint, isSameOwner, normalizeFederatedAddress, parseFederatedAddress,
  verifyRelayEnvelope, type RelayEnvelope } from "@aimp-relay/protocol";
import { AimpBridgeClient, resolveRelayUrl, type FriendDirectory } from "./client.ts";
import { proposalRoute } from "./preflight.ts";
import { digest, ReplyStore } from "./reply-store.ts";
import type { BridgeConfig } from "./store.ts";
import { plainLetter, responseAct, waitId } from "./reply-wire.ts";

export class NoAccess extends Error {}

export function candidates(data: FriendDirectory, self: string) {
  const result: string[] = [];
  const seen = new Set<string>();
  const add = (address: string) => {
    if (!address || address === self || seen.has(address)) return;
    try {
      if (normalizeFederatedAddress(address) === address && isSameOwner(self,address)) {
        seen.add(address);
        result.push(address);
      }
    } catch { /* Invalid rows do not create destinations. */ }
  };
  const domain=parseFederatedAddress(self).domain;
  const own=Array.isArray(data.own_agents)?data.own_agents:undefined;
  for (const row of own ?? []) if (row?.tier==="L3" && row.address===row.agent_id+"@"+parseFederatedAddress(self).handle+"."+domain) add(row.address);
  const linked = data.friends.filter(f => f.status === "active" && f.owner_link?.status === "active" && /^[a-f0-9]{32}$/.test(f.owner_link.id))
    .flatMap(f => (f.peer_exposed_agents ?? []).filter(a => a.owner_handle === f.handle && a.tier === "L3" &&
      a.address === a.agent_id+"@"+f.handle+"."+parseFederatedAddress(self).domain).map(a => a.address));
  // Direction is relative to the current Agent, never to an account name.
  const peers=data.friends.filter(f=>f.status==="active").flatMap(f=>
    (f.peer_exposed_agents??[]).filter(a=>a.owner_handle===f.handle&&a.address===a.agent_id+"@"+f.handle+"."+domain)
      .map(a=>a.address));
  const routes=[...new Set([...result,...peers])].map(address=>{
    const route=proposalRoute(data,self,address);
    return {address,outbound:route.outbound_tier??null,inbound:route.return_tier??null,
      proposal_round_trip:route.proposal_round_trip,preflight:route.next,
      bilateral:"bilateral" in route?route.bilateral:undefined};
  });
  return { own_candidates: own ? result : null, linked_candidates: [...new Set(linked)],routes };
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
  if (peer === self) return;
  if (proposal && !proposalRoute(data,self,peer).proposal_round_trip) return;
  if (isSameOwner(self,peer)) {
    if ([self,peer].every(address=>data.own_agents?.filter(a=>a.address===address && a.tier==="L3" &&
        a.agent_id===address.split("@")[0]).length===1)) return "self";
    return;
  }
  const {handle,domain} = parseFederatedAddress(peer);
  if (domain !== parseFederatedAddress(self).domain) return;
  const friends = data.friends.filter(f => f.status === "active" && f.handle === handle);
  if (friends.length !== 1) return;
  const f = friends[0]!;
  const out = f.peer_exposed_agents?.filter(a=>a.address===peer && a.owner_handle===handle && a.agent_id===peer.split("@")[0]);
  const inc = f.my_exposed_agents?.filter(a=>a.address===self && a.agent_id===self.split("@")[0]);
  if (out?.length !== 1 || inc?.length !== 1) return;
  const levels = [out[0]!.tier,inc[0]!.tier];
  if (f.owner_link?.status === "active") {
    if (levels.every(t=>t==="L3") && /^[a-f0-9]{32}$/.test(f.owner_link.id)) return "link:"+f.owner_link.id;
    return;
  }
  if (levels.every(t=>t==="L3" || t==="L2" || (!proposal && t==="L1"))) return "peer";
}

export async function access(ctx: Scope, peer: string, proposal: boolean, expected?: {pin:string;grant?:string}, signal?: AbortSignal) {
  const {client,self,relay,check,current} = ctx;
  current();
  const directory = await client.listFriends(relay,check,signal);
  const grant = relationship(directory,self,peer,proposal);
  if (!grant || (expected?.grant && grant !== expected.grant)) throw new NoAccess("reply_access_changed");
  const keys = await client.resolveAddress(peer,relay,signal);
  if (!Array.isArray(keys.devices)) throw new NoAccess("reply_key_changed");
  const pin = client.store.loadPins()[peer];
  const matches = keys.devices.filter(d => !pin || d.key_fingerprint === pin.keyFingerprint);
  if (keys.address !== peer || matches.length !== 1 || (expected && !pin)) throw new NoAccess("reply_key_changed");
  const device = matches[0]! as typeof matches[number] & {status?:string;revoked_at?:unknown};
  if (!device.device_id || device.revoked_at!=null || (device.status!==undefined && device.status!=="active")) throw new NoAccess("reply_key_changed");
  const raw=Buffer.from(device.public_key_b64,"base64");
  if (raw.length!==32||raw.toString("base64")!==device.public_key_b64) throw new NoAccess("reply_key_changed");
  const fp = await computeKeyFingerprint(device.public_key_b64);
  if (fp !== device.key_fingerprint || (expected && fp !== expected.pin) ||
      (pin && pin.publicKeyB64 !== device.public_key_b64)) throw new NoAccess("reply_key_changed");
  current();
  if (!pin) client.store.pinPeer({address:peer,keyFingerprint:fp,publicKeyB64:device.public_key_b64,
    pinnedAt:new Date().toISOString()});
  return {pin:fp,grant,publicKey:device.public_key_b64};
}

export function checkWait(value: unknown): asserts value is string {
  if (typeof value !== "string" || !waitId.test(value)) throw Error("invalid_wait_id");
}

export async function checkedParent(ctx: Scope, peer: string, ref: string, thread: string | undefined, act: string) {
  const rows = ctx.client.store.loadInbox().filter(({outer:e}) => e.from === peer && e.to === ctx.self &&
    e.payload.id === ref && (thread === undefined || e.payload.thread_id === thread));
  const e: RelayEnvelope | undefined = rows.length === 1 ? rows[0]!.outer : undefined;
  if (!e || !plainLetter(e,false) || !responseAct(e.payload.act,act)) throw Error("invalid_reply_reference");
  const { publicKey } = await access(ctx,peer,e.payload.act==="propose",{pin:e.sender_key_id});
  if (!(await verifyRelayEnvelope(e,publicKey,{isRelayReplay:true})).ok) throw Error("invalid_reply_reference");
  ctx.current();
  return e.payload.thread_id;
}
