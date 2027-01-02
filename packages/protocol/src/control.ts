import {bloodNumber,bloodText} from "./network-core.ts";
import {utf8ByteLength} from "./jcs.ts";

export type ControlForm = "account"|"email"|"enroll"|"approve"|"poll"|"accept"|"confirm"|"share"|"lower"|"object"|
  "group.create"|"group.brake"|"group.decline"|"group.accept"|"group.settings"|"group.members"|"group.invite"|"group.leave"|
  "group.kick"|"group.wake_mode"|"group.send"|"group.ack_pending"|"group.grant"|"group.cursor";

function invalid(kind:ControlForm,code:number){
  const [status,error]=bloodText("control_problem",64,kind,code).split(":");
  return {ok:false as const,error:error!,status:Number(status)};
}

// The platform decodes the actual values. The guest sees the original JSON
// member sequence and types, including escaped/repeated keys. Do not send it
// new owner passwords, invitations, public keys or verification codes.
export function inspectControl<T>(kind:ControlForm, raw:string) {
  if (raw.length>1048576 || utf8ByteLength(raw)>1048576) return invalid(kind,10);
  return inspectShape<T>(kind,raw);
}

function inspectShape<T>(kind:ControlForm,raw:string) {
  try {
    const data:T = JSON.parse(raw,(_key,value:unknown)=>{
      if (typeof value==="string" && /[\uD800-\uDFFF]/u.test(value)) throw Error("unpaired_surrogate");
      return value;
    });
    // Only scan valid JSON. Keep all keys verbatim, including whitespace
    // before the colon, and remove each complete quoted scalar.
    const shape = raw.replace(/"(?:[^"\\]|\\.)*"(\s*:)?/gu,(piece,key)=>key ? piece : '""');
    const result = bloodNumber("control_shape",kind,shape);
    return result===1?{ok:true as const,data}:invalid(kind,result);
  } catch { return invalid(kind,0); }
}

// A local signed plan may hold up to 32 cards of 64 KiB plus metadata.
// Only the redacted shape crosses the same bounded ABI as a control form.
export const MAX_FILE_RECORD = 3*1024*1024;
export function inspectFileRecord<T>(raw:string){
  if(raw.length>MAX_FILE_RECORD || utf8ByteLength(raw)>MAX_FILE_RECORD)return invalid("object",10);
  return inspectShape<T>("object",raw);
}
