// A host listener proves possession of its own key. Never accept its proof
// as a device login, envelope signature, delivery receipt, or inbox ACK.
export const WAKE_WINDOW_MS = 120_000;
export const WAKE_LEASE_MS = 30*24*60*60_000;
export const WAKE_COOLDOWN_MS = 60_000;
export function hostChallenge(recipient:string, sender:string, challenge:string) {
  if (!/^[a-f0-9]{64}$/.test(challenge)) throw Error("invalid_wake_challenge");
  return new TextEncoder().encode("AIMP-RELAY/1/host-wake\0"+JSON.stringify([recipient,sender,challenge]));
}

export type HostWakeEvent = {
  type:"host.wake"; event:string; message:string; sender:string; recipient:string;
  queued:number; issued:number; expires:number;
};

// Refuse unknown fields too. This channel must never carry conversation text.
export function validHostEvent(data:unknown, recipient:string, sender:string, now=Date.now()):data is HostWakeEvent {
  if (!data || typeof data!=="object" || Array.isArray(data)) return false;
  const o=data as HostWakeEvent;
  return Object.keys(o).sort().join(",")==="event,expires,issued,message,queued,recipient,sender,type" &&
    o.type==="host.wake" && o.recipient===recipient && o.sender===sender &&
    typeof o.event==="string" && /^wake_[a-f0-9]{32}$/.test(o.event) &&
    typeof o.message==="string" && /^msg_\d{13}_[a-f0-9]{12}$/.test(o.message) &&
    [o.queued,o.issued,o.expires].every(Number.isSafeInteger) && o.queued<=o.issued &&
    o.message.split("_")[1]===String(o.queued) && o.issued<=now+15_000 && o.issued<o.expires &&
    now<o.expires && o.expires<=o.queued+WAKE_WINDOW_MS;
}
