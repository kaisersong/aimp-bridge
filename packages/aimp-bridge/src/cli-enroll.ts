import type {BridgeStore} from "./store.ts";
import type {AimpBridgeClient,DeviceEnrollmentStart} from "./client.ts";
import {pollAction} from "./cli-options.ts";

export function pinOwner(store:BridgeStore) {
  const before=JSON.stringify(store.loadOwnerCredentials());
  return ()=>JSON.stringify(store.loadOwnerCredentials())===before;
}

// Bind the complete exchange, not just one HTTP request. An approval can
// arrive after the user has selected a different device in this directory.
export function pinDevice(store:BridgeStore) {
  const fingerprint=store.requireKeyPair().keyFingerprint;
  const baseline=JSON.stringify(store.loadConfig());
  return ()=>store.loadKeyPair()?.keyFingerprint===fingerprint && JSON.stringify(store.loadConfig())===baseline;
}

export const loginTimeout="Enrollment timed out waiting for owner approval";

export async function watchEnrollment(
  client:AimpBridgeClient,relayUrl:string,meta:{agentName:string;runtime:string;requestedHandle?:string},
  timeoutMs:number,show:(s:DeviceEnrollmentStart)=>void,
  now=()=>performance.now(),pause=(ms:number)=>new Promise<void>(resolve=>setTimeout(resolve,ms)),
) {
  const current=pinDevice(client.store);
  const started=now();
  const start=await client.startEnrollment(relayUrl,meta);
  if(!current() || start.key_fingerprint!==client.store.requireKeyPair().keyFingerprint)throw Error("enrollment_changed");
  show(start);
  let last=now()-started;
  const action=()=>pollAction(now()-started,timeoutMs,start.expires_in,start.poll_interval,last);
  for(;;){
    const step=action();
    if(!step)throw Error(loginTimeout);
    if(step>1){
      await pause(step-2);
      continue;
    }
    if(!current())throw Error("enrollment_changed");
    const result=await client.pollEnrollmentOnce(relayUrl,start.device_code,meta,()=>{
      if(!current())throw Error("enrollment_changed");
      if(action()!==1)throw Error(loginTimeout);
    });
    if(result.status==="approved")return result.config;
    last=now()-started;
  }
}
