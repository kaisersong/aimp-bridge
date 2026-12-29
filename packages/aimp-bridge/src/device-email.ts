import type { AimpBridgeClient } from "./client.ts";
import { confirmLocal } from "./confirm-local.ts";

const usage="device-email status | request [--data-dir DIR] [--confirm-stdin]";

// A device never supplies the destination or receives any email proof.
// Confirmation belongs to the person reading the message in their mailbox.
export async function deviceEmail(client:AimpBridgeClient,args:string[],flags:Record<string,string>,
  confirm=confirmLocal(flags)) {
  const [action]=args;
  if (args.length!==1 || (action!=="status" && action!=="request") ||
      Object.keys(flags).some(k=>k!=="data-dir" && k!=="confirm-stdin")) throw Error(usage);
  const cfg=client.store.requireConfig();
  const fingerprint=client.store.requireKeyPair().keyFingerprint;
  if (action==="request") await confirm("request","以 "+cfg.address+" 申请验证 @"+cfg.handle+
    " 的原通知邮箱。只能发到已登记地址。请在本人邮箱中核对并确认，无需回传邮件或链接。");
  const res=await client.signedFetch(action==="request"?"POST":"GET","/aimp/v1/devices/existing-email",
    action==="request"?{}:undefined,cfg.relayUrl,(current,key)=>key===fingerprint &&
      current.deviceId===cfg.deviceId && current.address===cfg.address && current.handle===cfg.handle &&
      current.relayUrl===cfg.relayUrl);
  const data=await res.json().catch(()=>null) as {email_verified?:boolean; sent?:boolean; expires_in?:number}|null;
  if (!res.ok) {
    if (res.status===429) throw Error("邮箱验证请求过于频繁，请先查看最近的邮件。");
    if (res.status===409) throw Error("无法核实已登记的邮箱，请使用账号所有者入口确认。");
    throw Error("未确认邮箱验证状态 HTTP "+res.status);
  }
  if (typeof data?.email_verified!=="boolean") throw Error("invalid_email_verification_status");
  const status={handle:cfg.handle,address:cfg.address,email_verified:data.email_verified};
  if (action==="status" || data.email_verified) return status;
  if (data.sent!==true || data.expires_in!==600) throw Error("email_delivery_unconfirmed");
  return {...status,sent:true,expires_in:data.expires_in,
    next:"请从原邮箱打开最新邮件，核对账号后确认。不要转发链接。随后执行 device-email status 核对结果。"};
}
