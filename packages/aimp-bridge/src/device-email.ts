import { apiPaths } from "@aimp-relay/protocol";
import {bloodNumber,bloodReal,inspectControl,readWireText} from "@aimp-relay/protocol";
import type { AimpBridgeClient } from "./client.ts";
import { confirmLocal } from "./confirm-local.ts";
import { activeEnrollment, commandOptions } from "./cli-options.ts";

const usage="device-email status | request [--data-dir DIR] [--confirm-stdin]";

// A device never supplies the destination or receives any email proof.
// Confirmation belongs to the person reading the message in their mailbox.
export async function deviceEmail(client:AimpBridgeClient,args:string[],flags:Record<string,string>,
  confirm=confirmLocal(flags)) {
  const [action]=args;
  if(commandOptions("device-email",flags,args.length)!==1 || (action!=="status" && action!=="request")) throw Error(usage);
  const cfg=client.store.requireConfig();
  const current=activeEnrollment(client.store,cfg);
  const post=action==="request";
  if (post) await confirm("request","以 "+cfg.address+" 申请验证 @"+cfg.handle+
    " 的原通知邮箱。只能发到已登记地址。请在本人邮箱中核对并确认，无需回传邮件或链接。");
  const res=await client.signedFetch(post?"POST":"GET",apiPaths.deviceEmail,post?{}:undefined,cfg.relayUrl,current);
  const frame=inspectControl<{email_verified?:boolean;sent?:boolean;expires_in?:number;error?:unknown}>(
    "object",await readWireText(res,16384)??"");
  const data=frame.ok?frame.data:null;
  const verified=data?.email_verified;
  const code=bloodNumber("device_mail_result",Number(post),res.status,Number(!!data && data.error===undefined),
    typeof verified==="boolean"?Number(verified):2,Number(data?.sent===true),
    bloodReal(typeof data?.expires_in==="number"?data.expires_in:0));
  const status={handle:cfg.handle,address:cfg.address,email_verified:verified===true};
  switch(code){
    case 1: return status;
    case 2: return {...status,sent:true,expires_in:data!.expires_in!,
      next:"请从原邮箱打开最新邮件，核对账号后确认。不要转发链接。随后执行 device-email status 核对结果。"};
    case 3: throw Error("email_delivery_unconfirmed");
    case 4: throw Error("邮箱验证请求过于频繁，请先查看最近的邮件。");
    case 5: throw Error("无法核实已登记的邮箱，请使用账号所有者入口确认。");
    case 6: throw Error("未确认邮箱验证状态 HTTP "+res.status);
    default: throw Error("invalid_email_verification_status");
  }
}
