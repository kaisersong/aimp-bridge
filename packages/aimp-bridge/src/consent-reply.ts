import {bloodNumber,consentReceipt,inspectControl,readWireText} from "@aimp-relay/protocol";

type Receipt={id?:string;status:string;code?:string;expires_at?:number};
type Result={ok:true;pairing:boolean;value:Receipt}|{ok:false;reason?:string};

// Revalidate the enrollment after consuming the original bytes. Only the
// pairing request can return the private code to the local CLI.
export async function consentResponse(response:Response,kind:"permission"|"owner",actor:string,
  action:string,id:string|undefined,current:()=>void):Promise<Result>{
  const raw=await readWireText(response,16384);
  current();
  const decoded=inspectControl<Receipt & {error?:unknown}>("object",raw??"");
  const row=decoded.ok?decoded.data:null;
  const account=response.headers.get("X-AIMP-Account");
  const reason=typeof row?.error==="string" && row.error.length<=80?row.error:"";
  const plan=bloodNumber("consent_transport",Number(kind==="owner"),response.status,
    account===null?0:account===actor?1:2,row?consentReceipt(kind,action,id,row):0,reason);
  if(row && (plan===1 || plan===2))return {ok:true,pairing:plan===2,value:row};
  return plan===3?{ok:false,reason}:{ok:false};
}
