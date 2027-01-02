import {it,expect} from "vitest";
import {reviewsDraft,frame,readOutcome,packetId} from "../src/joint-wire.ts";
import {bloodText} from "@aimp-relay/protocol";

it("matches the UTF-16 review rule across normalization, punctuation and non-BMP letters",()=>{
  const words=["中文要点需要逐项核对","ＡＢＣＤＥＦ０１２３","I\u0307ZiæÉêàç八个字符","𠀀𠀁𠀂𠀃𠀄ABC","短","1234___","同名重复同名重复同名重复","()"];
  const normalize=(s:string)=>s.normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]/gu,"");
  for (const source of words)for(const answer of words)for(const n of [4,8]){
    const text="我核对了这条引文「"+answer+"」，仍需要补充证据。";
    const a=normalize(source),b=normalize(text);
    const k=Math.min(n,a.length);
    let found=false;
    for(let i=0;i<=a.length-k;i++)if(b.includes(a.slice(i,i+k)))found=true;
    expect(reviewsDraft(text,source,n)).toBe(b.length>=15 && a!==b && !!a && found);
    expect(reviewsDraft(source,source,n)).toBe(false);
  }
});

it("binds a result to its exact context, distinct packet references and revision",()=>{
  const coordinator="desk@alpha.aimp.example",project="design",id="5".repeat(32),context="f".repeat(64);
  const refs={draft_id:"msg_1_a",peer_draft_id:"msg_2_a",review_id:"msg_3_a",peer_review_id:"msg_4_a",
    review_hash:"e".repeat(64),peer_draft_hash:"c".repeat(64)};
  const doc={kind:"result",slot:"a",id,context,refs,draft:"No silent replays",review:"No silent replays needs a signed receipt.",
    revision:"Confirm every submission before considering a retry."};
  const result=(item:object)=>readOutcome(frame(coordinator,project,item),coordinator,project,id,"a",context);
  expect(result(doc)).toEqual(doc);
  for(const update of [{context:"changed"},{unknown:"extra"},{revision:doc.draft},{refs:{...refs,review_id:refs.draft_id}},
    {refs:{...refs,review_hash:"x".repeat(64)}}])expect(result({...doc,...update})).toBeUndefined();
  for(const bad of ["msg__a","msg_1_","msg_2_🧪","msg_1_A","msg_2_3_x"])expect(packetId(bad)).toBe(false);
});

it("assembles only the originally selected, distinctly labelled materials",()=>{
  const brief=(materials:unknown)=>bloodText("joint_brief",8192,JSON.stringify({project:"q",goal:"审查",materials}));
  const a={label:"A",text:"原文"};
  expect(brief([a])).toBe("[q] 审查\nA. 原文");
  expect(brief([a,a])).toBe("invalid_joint_material");
  expect(brief([{...a,label:"AA"}])).toBe("invalid_joint_material");
  expect(brief([{...a,text:"😀".repeat(1000)}])).toBe("joint_brief_too_long_or_sensitive");
});
