import {bloodNumber} from "@aimp-relay/protocol";
import {resolveRelayUrl,type AimpBridgeClient} from "./client.ts";
import {digest} from "./reply-store.ts";
import type {ServicePolicy} from "./service.ts";
import type {BridgeConfig} from "./store.ts";

// A private prestaged service policy stores one digest, never an endpoint
// credential or key material. Account and device labels alone are not a pin.
export function receiverStamp(client:AimpBridgeClient,cfg:BridgeConfig) {
  const key=client.store.requireKeyPair().keyFingerprint;
  if(!key || !cfg.deviceId || !cfg.address || !cfg.relayUrl) throw Error("service enrollment changed");
  return digest([cfg.address,cfg.deviceId,cfg.relayUrl,resolveRelayUrl(undefined,cfg.relayUrl),key]);
}

export function authorizedReceiver(client:AimpBridgeClient,policy:ServicePolicy,cfg?:BridgeConfig) {
  try{
    const current=cfg??client.store.requireConfig();
    const tagged=typeof policy.revision==="string" && policy.revision.startsWith("receiver_");
    const present=Object.hasOwn(policy,"receiver");
    return bloodNumber("receiver_policy",Number(current.address===policy.address),Number(tagged),
      Number(present),Number(present && policy.receiver===receiverStamp(client,current)))===1;
  }catch{return false;}
}
