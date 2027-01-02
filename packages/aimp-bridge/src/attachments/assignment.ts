import {localData} from "./local.js";
import {check,slots,type Slot} from "./contract.js";

// Work only from the authenticated goal. A model answer, a filename and an
// attachment preview can never set another source's requirements.
export type Assignment={
  source:Slot;brief?:string;periods?:number;requiredPeak?:number;trend?:"increasing"|"decreasing";
};
export const trendCode=(a:Assignment)=>a.trend==="increasing"?1:a.trend==="decreasing"?2:0;

// The platform owns ICU normalization and Unicode categories. The guest
// owns role boundaries, precedence, exclusions and constraint validation.
export function assignmentFor(goal:string,source:Slot){
  const text=goal.normalize("NFKC");
  const raw=Buffer.from(text,"utf16le"),widths=new Uint8Array(text.length);
  for(const match of text.matchAll(/[\p{L}\p{N}]+/gu)){
    const stop=match.index+match[0].length;
    for(let i=match.index;i<stop;){
      const width=text.codePointAt(i)!>0xffff?2:1;
      widths[i]=width;
      i+=width;
    }
  }
  const out=localData("assignment",raw,16+2*raw.length,widths,slots.indexOf(source)+1);
  check(out[0]===0,"series_role_conflict");
  const n=out.readUInt32BE(8),len=out.readUInt32BE(12);
  const assignment:Assignment={source};
  if(len)assignment.brief=out.toString("utf16le",16+raw.length,16+raw.length+len);
  if(out[3])assignment.periods=out[3];
  if(out[4])assignment.requiredPeak=out[4];
  if(out[2])assignment.trend=out[2]===1?"increasing":"decreasing";
  return {assignment,goal:out[1]?out.toString("utf16le",16,16+n):goal};
}

function compare(a:Assignment,values:number[]){
  check(values.length<=12&&values.every(v=>Number.isInteger(v)&&v>=1&&v<=100),"series_value");
  return JSON.parse(localData("findings",Uint8Array.from(values),1024,a.periods??0,a.requiredPeak??0,
    trendCode(a)).toString("utf8")) as {issues:string[];trend:boolean};
}
export function matchesTrend(a:Assignment,values:number[]){
  return compare(a,values).trend;
}
export function sampleFindings(a:Assignment,values:number[]){
  return compare(a,values).issues;
}
