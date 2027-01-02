import {bloodText} from "@aimp-relay/protocol";

// Explicit operator guidance is constructed locally from a verified view.
// Platform failures must pass the finite diagnostic projection below.
export class OperatorNotice extends Error {}

type Context="inbox"|"contacts"|"send"|"status"|"socket"|"subscriber"|"joint"|"request";
export function diagnostic(context:Context,error:unknown){
  if(error instanceof OperatorNotice && (context==="send" || context==="inbox"))
    return {code:-32000,message:error.message};
  try{
    const message=typeof error==="string"?error:error instanceof Error?error.message:"";
    const head=message.slice(0,160);
    const receipt=/^(?:[a-zA-Z]+ failed \((\d{3})\)|group_relay_(\d{3})):\s*([a-z_0-9]{1,80})$/.exec(head);
    const code=receipt?.[3] ??
      (/^group_send_blocked:([a-z_]+)$/.exec(head)?.[1] ??
      (/^Device not enrolled in /.test(head)?"not_enrolled":
       /^No device keypair found in /.test(head)?"no_device_key":
       /^Key fingerprint conflict for /.test(head)?"key_fingerprint_conflict":
       /^([a-z][a-z_0-9]{0,79})(?::|$)/.exec(head)?.[1]??""));
    const text=bloodText("mcp_diagnostic",160,context,code,Number(receipt?.[1]??receipt?.[2]??0));
    if(!/^[01]:/.test(text))throw Error();
    return {code:text[0]==="1"?-32602:-32000,message:text.slice(2)};
  }catch{return {code:-32000,message:"bridge_unavailable"};}
}
