import {protocolSpec as spec,signedPrefixes} from "./outcomes.generated.ts";
import { wireId } from "./letters.ts";
import { bloodNumber } from "./network-core.ts";
// A host listener proves possession of its own key. Never accept its proof
// as a device login, envelope signature, delivery receipt, or inbox ACK.
export const WAKE_WINDOW_MS = spec.wake;
export const WAKE_LEASE_MS = spec.lease;
export const WAKE_COOLDOWN_MS = spec.cooldown;
export function hostChallenge(recipient:string, sender:string, challenge:string) {
  if (!wireId("challenge", challenge)) throw Error("invalid_wake_challenge");
  return new TextEncoder().encode(signedPrefixes.wake+JSON.stringify([recipient,sender,challenge]));
}

export type HostWakeEvent = {
  type:"host.wake"; event:string; message:string; sender:string; recipient:string;
  queued:number; issued:number; expires:number;
};

// Refuse unknown fields too. This channel must never carry conversation text.
export function validHostEvent(data:unknown, recipient:string, sender:string, now=Date.now()):data is HostWakeEvent {
  if (!data || typeof data!=="object" || Array.isArray(data) || !Number.isSafeInteger(now) || now<0 ||
      typeof sender!=="string" || typeof recipient!=="string" || !sender || !recipient) return false;
  // Inspect the actual surface before JSON.stringify can suppress an
  // undefined property, invoke toJSON or coerce a boxed value to a scalar.
  try {
    const entries=Object.entries(Object.getOwnPropertyDescriptors(data)).filter(([,d])=>d.enumerable);
    if (entries.some(([,d])=>typeof d.value!=="string" && typeof d.value!=="number")) return false;
    const raw=JSON.stringify(Object.fromEntries(entries.map(([k,d])=>[k,d.value])));
    return bloodNumber("host_frame",3,raw,sender,recipient,"",9007199254740991n,0n,BigInt(now))===3;
  } catch { return false; }
}
