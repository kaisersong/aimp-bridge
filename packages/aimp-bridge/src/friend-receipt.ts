import {bloodNumber,inspectControl,utf8ByteLength,type PermissionTier} from "@aimp-relay/protocol";
import type {AimpBridgeClient} from "./client.ts";
import {selectDevice} from "./device-directory.ts";

type Grant={agent_id:string;tier:PermissionTier};
type Issuer={inviter_address:string;inviter_handle:string;inviter_fingerprint:string};
type Receipts={
  invite:Issuer & {invite_token:string;invite_url:string};
  accept:Issuer & {status:string;allowed_agents?:Grant[]};
  confirm:{status:string;friend_handle:string;confirmed_by?:string;allowed_agents?:Grant[]};
  share:{status:string;friend_handle:string;allowed_agents:Grant[]};
  lower:{status:string;friend_handle:string;granted_tier:PermissionTier};
  remove:{status:string;handle:string;disconnected_ws:number;queues_purged:boolean};
};
type Request={method:string;path:string;peer?:string;body?:{
  handle?:string;address?:string;permission_tier?:PermissionTier;invite_token?:string;
  allowed_agents?:Array<string|{agent_id:string;tier?:PermissionTier}>;
}};
const commands={invite:"createFriendInvite",accept:"acceptFriendInvite",confirm:"confirmFriend",
  share:"setFriendExposedAgents",lower:"setFriendPermissionTier",remove:"revokeFriend"};

// Never infer consent from HTTP success. Check the address book response
// before trusting a peer, and never print a failed invitation's secret.
export async function friendReceipt<K extends keyof Receipts>(client:AimpBridgeClient,base:string,
  kind:K,{method,path,peer,body}:Request):Promise<Receipts[K]> {
  const cfg=client.store.requireConfig(),fp=client.store.requireKeyPair().keyFingerprint;
  const agents=(body?.allowed_agents ?? []).map(entry=>
    (typeof entry==="string"?entry:entry.agent_id).trim().toLowerCase());
  const active=()=>{
    const current=client.store.loadConfig();
    return current?.deviceId===cfg.deviceId && current.address===cfg.address && current.relayUrl===cfg.relayUrl &&
      client.store.loadKeyPair()?.keyFingerprint===fp;
  };
  const res=await client.signedFetch(method,path,body,base,(config,key)=>
    config.deviceId===cfg.deviceId && config.address===cfg.address && key===fp);
  const decoded=inspectControl<Record<string,unknown>>("object",await res.text());
  const fail=(code="invalid_friend_receipt")=>Error(commands[kind]+" failed ("+res.status+"): "+code);
  if (!decoded.ok) throw fail(decoded.error);
  const data=decoded.data;
  if (!res.ok) throw fail(typeof data.error==="string" && /^[a-z][a-z0-9_:.-]{0,127}$/.test(data.error)
    ? data.error : "invalid_friend_receipt");
  const {invite_token:token,invite_url:url,...row}=data;
  const matched=typeof token==="string" && !!token && url===new URL(base).origin+"/invite/"+encodeURIComponent(token);
  const frame=JSON.stringify({row,expect:{kind,actor:cfg.address,fp,peer,agents,tier:body?.permission_tier,
    url:matched?"matched":""}});
  const receipt=utf8ByteLength(frame)<=1048576 && bloodNumber("friend_receipt",frame);
  if (!receipt) throw fail();
  if (!active()) throw fail("enrollment_changed");
  if (receipt===2) {
    const issuer=data as Issuer;
    const record=await client.resolveAddress(issuer.inviter_address,base);
    const device=selectDevice(record,issuer.inviter_address,{action:"inbox",expected:issuer.inviter_fingerprint});
    if (!device) throw fail("inviter_identity_unverified");
    if (!active()) throw fail("enrollment_changed");
    client.store.pinPeer({address:issuer.inviter_address,publicKeyB64:device.public_key_b64,
      keyFingerprint:device.key_fingerprint,pinnedAt:new Date().toISOString()});
  }
  return data as Receipts[K];
}
