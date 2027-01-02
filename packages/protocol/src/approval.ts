import { bloodNumber } from "./network-core.ts";
import type { ApprovalObject } from "./types.ts";
import { canonicalize, documentSnapshot, utf8Bytes } from "./jcs.ts";
import { approvalSchema, signedPrefixes } from "./outcomes.generated.ts";
import { sha256Hex, timingSafeEqualStrings } from "./crypto.ts";

export const AIMP_APPROVAL_DOMAIN = signedPrefixes.approvalDomain;

const names = new Set<string>(approvalSchema.fields.map(([key])=>key));
const enumerable = (value:object,key:string)=>Object.prototype.propertyIsEnumerable.call(value,key);
function kind(value:unknown,list=false):number {
  if (value===undefined) return 0;
  if (typeof value==="string") return value.length ? 3 : 2;
  if (Array.isArray(value)) {
    if (list && value.length) {
      for (let i=0;i<value.length;i++) if (!enumerable(value,String(i)) || kind(value[i])!==3) return 4;
      return 5;
    }
    return 4;
  }
  return typeof value==="object" && value!==null ? 6 : 1;
}

/** Strict validator for the nine signed properties. Only own enumerable
 * fields are serialized by JCS, so an inherited value cannot satisfy a rule. */
export function validateApprovalObject(obj: unknown): { ok: true; value: ApprovalObject } | { ok: false; errors: string[] } {
  try { obj=documentSnapshot(obj); }
  catch { return {ok:false,errors:[approvalSchema.invalid]}; }
  if (kind(obj)!==6) return {ok:false,errors:[approvalSchema.invalid]};
  const rec=obj as Record<string,unknown>;
  const shape:number[]=[], extras:number[]=[], literals:string[]=[];
  for (const [key,mode] of approvalSchema.fields) {
    const value=enumerable(rec,key)?rec[key]:undefined;
    const tag=kind(value,mode==="strings");
    shape.push(tag);
    if (mode==="literal" || mode==="budget") literals.push(typeof value==="string" && value.length<=32?value:"");
    if (mode==="budget") {
      const row=value as Record<string,unknown>;
      for (const field of approvalSchema.budget) extras.push(tag===6 && enumerable(row,field)?kind(row[field]):0);
    }
  }
  if(literals.length!==3)throw Error("invalid_approval_schema");
  const invalid=bloodNumber("approval_shape",Uint8Array.from([...shape,...extras]),literals[0]!,literals[1]!,literals[2]!);
  const errors:string[]=[];
  approvalSchema.fields.forEach(([key],i)=>{
    if (invalid & (1<<(i+approvalSchema.fields.length))) errors.push("missing required field: "+key);
  });
  for (const key of Object.keys(rec)) {
    if (!names.has(key)) errors.push("unexpected additional property: "+key+" (additionalProperties: false)");
  }
  approvalSchema.fields.forEach(([, ,message],i)=>{ if (invalid & (1<<i)) errors.push(message); });
  return errors.length ? {ok:false,errors} : {ok:true,value:obj as ApprovalObject};
}

/**
 * Hash input per AIMP v3.3 §13.1:
 *   UTF8("AIMP/1/approval") || 0x00 || UTF8(JCS(A))
 */
export function approvalObjectHashInput(obj: ApprovalObject): Uint8Array<ArrayBuffer> {
  const checked = validateApprovalObject(obj);
  if (!checked.ok) {
    throw new Error(`Invalid ApprovalObject: ${checked.errors.join("; ")}`);
  }
  return utf8Bytes(signedPrefixes.approval + canonicalize(checked.value));
}

/**
 * Compute AIMP v3.3 9-field Approval Object hash:
 *   SHA-256(UTF8("AIMP/1/approval") || 0x00 || JCS(A)) as lowercase hex.
 */
export async function computeApprovalObjectHash(obj: ApprovalObject): Promise<string> {
  return sha256Hex(approvalObjectHashInput(obj));
}

export async function verifyApprovalObjectHash(
  obj: ApprovalObject,
  expectedHashHex: string,
): Promise<boolean> {
  try {
    const actual = await computeApprovalObjectHash(obj);
    return timingSafeEqualStrings(actual, expectedHashHex.toLowerCase());
  } catch {
    return false;
  }
}
