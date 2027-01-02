import type { DeviceEnrollmentStart, LinkRequestMetadata } from "./client.ts";
import {bloodNumber, inspectControl, readWireText, utf8ByteLength} from "@aimp-relay/protocol";

type Approval={status:"approved";address:string;device_id:string;key_fingerprint:string};
type Outcomes={
  challenge:{challenge_id:string};
  account:{handle:string;domain:string;owner_token:string};
  metadata:LinkRequestMetadata;
  start:DeviceEnrollmentStart;
  approve:Approval;
  claim:(Approval & {handle:string})|{status:"authorization_pending"};
};
type Checks={
  challenge:{};
  account:{handle:string};
  metadata:{code:string};
  start:{origin:string;fp:string};
  approve:{handle:string;agent:string;fp:string};
  claim:{fp:string;handle:string};
};

const operations = {
  challenge:"requestEmailCode",account:"registerOwner",metadata:"getLinkRequest",
  start:"startEnrollment",approve:"approveLinkRequest",claim:"pollEnrollmentOnce",
} as const;

const fields=["error","handle","domain","status","address","device_id","agent_id","agent_name","owner_handle",
  "key_fingerprint","user_code","verification_url","verification_url_complete","expires_at_ms","expires_in",
  "poll_interval","challenge_id"] as const;

// Validate the response *before* writing the owner or device configuration.
// Never echo a response body containing bearer credentials in a CLI error.
export async function readEnrollment<K extends keyof Outcomes>(
  res:Response, kind:K, expected:Checks[K],
):Promise<Outcomes[K]> {
  const result = inspectControl<Record<string,unknown>>("object",await readWireText(res,65536)??"");
  const error=(code:string)=>Error(operations[kind]+" failed ("+res.status+"): "+code);
  if (!result.ok) throw error(result.error);
  const data=result.data;
  if (!res.ok) {
    const reason=typeof data.error==="string" && /^[a-z][a-z0-9_:.-]{0,127}$/.test(data.error) ?
      data.error : "invalid_enrollment_response";
    throw error(reason);
  }
  const secret=kind==="account" ? data.owner_token : data.device_code;
  const row=Object.fromEntries(fields.map(field=>[field,data[field]]));
  row.credential=typeof secret==="string" && !!secret.trim() ? "present" : "";
  const frame=JSON.stringify({row,expect:{...expected,kind,http:res.status}});
  if (utf8ByteLength(frame)>1048576 || !bloodNumber("enrollment_evidence",frame))
    throw error("invalid_enrollment_response");
  return data as Outcomes[K];
}
