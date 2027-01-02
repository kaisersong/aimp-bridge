import {assignmentFor,sampleFindings} from "../src/attachments/assignment.ts";
import {independentAdvice,reviewExcerpt} from "../src/attachments/evidence.ts";
import {agreePaths,selectPaths,uncoveredPaths} from "../src/attachments/routing.ts";
import {slots,idOf,type Edge,type Grid,type Slot} from "../src/attachments/contract.ts";
import {expect,it} from "vitest";
import {author,composeSample,extract,SampleError,sampleHint,sampleReadout} from "../src/attachments/materials.ts";
import {validateUploadLease} from "../src/file-cloud.ts";
import {allocate,lease} from "../src/attachments/storage.ts";
import {lifetime,maxBytes,hash} from "../src/attachments/contract.ts";

it("reads the PNG itself, accepts different series lengths and rejects corruption and active input",()=>{
  const first=author('{"metric":"示例","values":[5,25,100]}',"a");
  const next=author('{"metric":"示例","values":[100,5,25]}',"a");
  expect(extract("png",first.png)).toMatchObject({barsFromPixels:[5,25,100]});
  expect(extract("png",next.png)).toMatchObject({barsFromPixels:[100,5,25]});
  expect(extract("csv",first.csv)).toMatchObject({lastNumericColumn:{max:100,firstMaxLine:4}});
  expect(hash(first.png)).not.toBe(hash(next.png));
  const bad=Buffer.from(first.png);
  bad[40]=bad[40]!^0x10;
  expect(()=>extract("png",bad)).toThrow();
  expect(()=>extract("png",first.csv)).toThrow();
  expect(()=>extract("json",Buffer.from("{bad"))).toThrow();
  expect(()=>extract("md",Buffer.from("Authorization: Bearer sample-secret-value"))).toThrow();
  expect(()=>extract("csv",Buffer.from("one,two\n1,=SUM(1)"))).toThrow();
  expect(()=>extract("txt",Buffer.alloc(maxBytes+1))).toThrow();
  expect(()=>author('{"metric":"=formula","values":[1,2]}',"k")).toThrow();
  expect(()=>author('xxxjson{"metric":"metric","values":[1,2]}',"k")).toThrow();
});

it("validates a required peak and reports only values that agree with the actual pixels and sender",()=>{
  const make=(values:number[],requiredPeak:number|null)=>author(JSON.stringify({metric:"示例",requiredPeak,values}),"a");
  for(const peak of [0,4,1.5])expect(()=>make([20,10,80],peak)).toThrow("series_peak_index");
  expect(()=>make([20,10,80],2)).toThrow("invalid_peak");
  expect(()=>make([20,80,80],2)).toThrow("invalid_peak");
  const first=make([20,80,15],2),other=make([80,20,80],null);
  expect(sampleReadout("a",first.csv,first.png)).toEqual({from:"a",matched:true,values:[20,80,15],peak:80,periods:[2]});
  expect(sampleReadout("a",other.csv,other.png)).toMatchObject({periods:[1,3]});
  expect(sampleReadout("b",first.csv,first.png)).toEqual({from:"b",matched:false});
  expect(sampleReadout("a",first.csv,other.png)).toEqual({from:"a",matched:false});
});

it("validates one object and one receipt per short-lived grant before any upload",async()=>{
  const cfg={kind:"s3" as const,account:"a".repeat(32),bucket:"file-test",accessKeyId:"fixture",secretAccessKey:"only-for-isolated-unit-tests"};
  const pair=allocate(),until=Date.now()+lifetime;
  const one=await lease(cfg,pair,until),two=await lease(cfg,allocate(),until);
  expect(JSON.stringify(one)).not.toContain(cfg.secretAccessKey);
  expect(Number(new URL(one.get).searchParams.get("X-Amz-Expires"))).toBeLessThanOrEqual(lifetime/1000);
  expect(()=>validateUploadLease(one)).not.toThrow();
  for(const variant of [{get:two.get},{ackPut:one.put,ackGet:one.get},{ackGet:two.ackGet},
    {put:one.get},{get:one.get.replace("https:","http:")},{ackGet:one.ackGet+"&partNumber=1"}]){
    expect(()=>validateUploadLease({...one,...variant})).toThrow();
  }
  await expect(lease(cfg,pair,Date.now()-1)).rejects.toThrow();
});
const fakeGrid=(mode:"auto"|"verify"):Grid=>{
  const peer=(slot:Slot)=>({address:slot+"@test.example",deviceId:slot,publicKeyB64:""});
  return {mode,id:"unit",start:0,until:1,peers:{k:peer("k"),a:peer("a"),b:peer("b")},
    routes:["r2","tailscale","lan"],lan:"all",inputs:[]};
};

it("chooses a single best path per recipient and never falls back on denial",async()=>{
  const grid=fakeGrid("auto");
  const attempts:string[]=[];
  const choices=await selectPaths(grid,"k",async e=>{
    attempts.push(idOf(e));return e.to==="a"||e.route==="tailscale";
  });
  expect(attempts).toEqual(["k-a-lan","k-b-lan","k-b-tailscale"]);
  expect(choices.map(idOf)).toEqual(["k-a-lan","k-b-tailscale"]);
  const denied:string[]=[];
  await expect(selectPaths(grid,"a",async e=>{denied.push(e.route);throw Error("denied")})).rejects.toThrow("denied");
  expect(denied).toEqual(["lan"]);
  await expect(selectPaths(grid,"a",async()=>false)).rejects.toThrow("no_shared_route");
});

it("agrees on mixed topology, rejects unpermitted, missing and extra paths, and never inflates a diagnostic",async()=>{
  const g=fakeGrid("verify");
  const proposals={} as Record<Slot,Edge[]>;
  for(const s of slots)proposals[s]=await selectPaths(g,s,async e=>e.route!=="lan"||e.to!=="k"&&e.from!=="k");
  const plan=agreePaths(g,proposals,"k",g.routes,()=>true);
  expect(plan).toHaveLength(14);
  expect(plan.filter(x=>x.route==="lan").map(idOf)).toEqual(["a-b-lan","b-a-lan"]);
  expect(()=>agreePaths(g,proposals,"k",["lan"],()=>true)).toThrow("unauthorized_route");
  expect(()=>agreePaths(g,proposals,"k",g.routes,()=>false)).toThrow("unauthorized_route");
  expect(()=>agreePaths(g,{...proposals,b:[]},"k",g.routes,()=>true)).toThrow("invalid_route_count");
  expect(()=>agreePaths(g,{...proposals,a:[...proposals.a,proposals.a[0]!]},"k",g.routes,()=>true)).toThrow("invalid_route_plan");
  expect(()=>agreePaths({...g,mode:"auto"},proposals,"k",g.routes,()=>true)).toThrow("invalid_route_count");
  for(const s of slots)proposals[s]=proposals[s].filter(e=>e.route!=="r2");
  expect(()=>agreePaths(g,proposals,"k",g.routes,()=>true)).toThrow("requested_route_unavailable");
});

it("reports bounded, field-specific corrections without putting any raw answer into the next request",()=>{
  for(const [answer,issue] of [
    ["42","series_format"],["prefix {\"metric\":\"test\"}","series_format"],
    ['{"metric":"=untrusted","values":[1,2]}',"series_metric"],
    ['{"metric":"＝formula","values":[1,2]}',"series_metric"],
    ['{"metric":"x,untrusted","values":[1,2]}',"series_metric"],
    ['{"metric":"x","values":[2]}',"series_count"],
    ['{"metric":"x","values":[1,"1.2%"]}',"series_value"],
    ['{"metric":"x","values":[1,"2+4"]}',"series_value"],
    ['{"metric":"x","values":[1,"²"]}',"series_value"],
    ['{"metric":"x","values":[true,1]}',"series_value"],
    ['{"metric":"x","values":[0,1]}',"series_value"],
    ['{"metric":"x","values":[1,101]}',"series_value"],
    ['{"metric":"x","values":[1,2],"requiredPeak":"2%"}',"series_peak_index"],
  ] as const){
    let failure:unknown;
    try{composeSample(answer,"a")}catch(e){failure=e}
    expect(failure).toBeInstanceOf(SampleError);
    const retry=(failure as SampleError).retry;
    expect(retry).toEqual({code:issue});
    expect(sampleHint(retry).reason).toBeTruthy();
    expect(JSON.stringify(sampleHint(retry))).not.toMatch(/untrusted|formula|prefix/);
  }
  const {files,aligned}=composeSample('{"metric":"负载（％）","requiredPeak":"2","values":["２５％","９０","3%"]}',"b");
  expect(aligned).toBe(false);
  expect(sampleReadout("b",files.csv,files.png)).toMatchObject({matched:true,values:[25,90,3],periods:[2]});
});

it("preserves the first declared peak across a retry and can place an unambiguous generated maximum",()=>{
  const make=(requiredPeak:unknown,values:number[])=>JSON.stringify({metric:"示例",requiredPeak,values});
  const first=make(3,[40,70,18,52,39]);
  let failure:unknown;
  try{composeSample(first,"a")}catch(e){failure=e}
  expect(failure).toBeInstanceOf(SampleError);
  const retry=(failure as SampleError).retry;
  expect(retry).toEqual({code:"invalid_peak",requiredPeak:3,periods:5});
  expect(sampleHint(retry)).toMatchObject({requiredPeak:3,periods:5,reason:expect.stringContaining("唯一最大值")});
  const {files,aligned}=composeSample(make(3,[20,46,15,82,28]),"a",retry);
  expect(aligned).toBe(true);
  expect(sampleReadout("a",files.csv,files.png)).toMatchObject({matched:true,values:[20,46,82,15,28],periods:[3]});
  expect(composeSample(make(3,[20,46,82,15,28]),"a",retry).aligned).toBe(false);
  expect(()=>composeSample(make(2,[20,82,15,46,28]),"a",retry)).toThrow("series_peak_conflict");
  expect(()=>composeSample(make(3,[20,46,82]),"a",retry)).toThrow("series_peak_conflict");
  expect(()=>composeSample(make(3,[20,82,82,15,28]),"a",retry)).toThrow("invalid_peak");
  expect(()=>author(first,"a")).toThrow("invalid_peak");
});

it("scopes a shared sample goal to the sender, regardless of order, device name or recipient",()=>{
  const goal="各自设计六期带宽占用率示例。西区（b）后三期高负荷，第六期为唯一最高值。"+
    "发起人（k）逐期缓慢增长，第六期最高。东区（a）模拟单次尖峰，第三期为唯一最高值，其余五期均低于第三期。核对并回传。";
  const a=assignmentFor(goal,"a"),b=assignmentFor(goal,"b"),k=assignmentFor(goal,"k");
  expect(a.assignment).toMatchObject({source:"a",periods:6,requiredPeak:3});
  expect(a.goal).toContain("核对并回传");
  expect(a.goal).not.toMatch(/高负荷|逐期|第六期/);
  expect(b.assignment).toMatchObject({source:"b",periods:6,requiredPeak:6});
  expect(b.goal).not.toMatch(/第三期|尖峰|逐期/);
  expect(assignmentFor("A：第二期最高。共同核对数据。","b").goal).toBe("共同核对数据");
  expect(assignmentFor("协作者 B 的峰值出现在第十期。","b").assignment.requiredPeak).toBe(10);
  expect(k.assignment).toMatchObject({source:"k",periods:6,requiredPeak:6,trend:"increasing"});
  expect(sampleFindings(a.assignment,[5,6,7,8,9,10])).toEqual(["要求第 3 期唯一最高，实际最高在第 6 期"]);
  expect(sampleFindings(b.assignment,[25,31,38,78,91,96])).toEqual([]);
  expect(sampleFindings(k.assignment,[15,22,19,35,36,45])).toEqual(["未按要求逐期增长"]);
  expect(sampleFindings(a.assignment,[25,41,41])).toHaveLength(2);
});

it("validates the assigned peak even if a different declared peak fits the generated values",()=>{
  const {assignment}=assignmentFor("共六期。A：第３期唯一最高；B：第６期最高。","a");
  const draft=(requiredPeak?:number|null,values=[10,20,32,41,49,66])=>JSON.stringify({metric:"负荷",requiredPeak,values});
  for(const peak of [6,null,undefined,3]){
    let failure:unknown;
    try{composeSample(draft(peak),"a",undefined,assignment)}catch(error){failure=error}
    expect(failure).toBeInstanceOf(SampleError);
    const retry=(failure as SampleError).retry;
    expect(retry).toEqual({code:"invalid_peak",requiredPeak:3,periods:6});
    const corrected=composeSample(draft(peak),"a",retry,assignment);
    expect(corrected.aligned).toBe(true);
    expect(sampleReadout("a",corrected.files.csv,corrected.files.png)).toMatchObject({periods:[3],values:[10,20,66,41,49,32]});
    expect(()=>composeSample(draft(peak,[12,50,50,10,30,29]),"a",retry,assignment)).toThrow("invalid_peak");
    expect(()=>composeSample(draft(peak,[10,22,54]),"a",retry,assignment)).toThrow("series_count");
    expect(composeSample(draft(3,[10,20,94,32,25,30]),"a",retry,assignment).aligned).toBe(false);
  }
  expect(()=>composeSample(draft(),"b",undefined,assignment)).toThrow("series_role_conflict");
});

it("respects numeric and declining assignments and does not infer peaks from exclusions or unscoped prose",()=>{
  const goal="每组生成12期图表。B:逐期下降，第一期最高，A:第十二期最高。";
  const {assignment}=assignmentFor(goal,"b");
  expect(assignment).toMatchObject({trend:"decreasing",requiredPeak:1,periods:12});
  expect(assignmentFor(goal,"a").assignment).toMatchObject({requiredPeak:12,periods:12});
  expect(()=>composeSample(JSON.stringify({metric:"量",values:[98,88,78,78,67,56,43,34,31,29,28,26]}),"b",undefined,assignment)).toThrow("series_trend");
  for(const s of ["第三期最高。","A:不要第三期最高。","A:第3期或第四期最高。","A:不要求逐期下降。","A:第二期并列最高。","A:第三期为最高值之一。","A:前五期低于第六期。"]){
    expect(assignmentFor(s,"a").assignment.requiredPeak,s).toBeUndefined();
    expect(assignmentFor(s,"a").assignment.trend,s).toBeUndefined();
  }
  for(const s of ["A:第1期最高，第三期最高。","生成四期。A:第五期最高。","A:逐期下降，第三期最高。"]){
    expect(()=>assignmentFor(s,"a")).toThrow("series_role_conflict");
  }
});

it("uses the verified reviewer as speaker, preserves opposite views, and keeps advice separate",()=>{
  const first={from:"a",by:"k",analysis:"表图相符。示例不符合分工，请核实来源。"} as const;
  expect(reviewExcerpt(first)).toBe("小K 核对 A 原文节选「示例不符合分工，请核实来源。」");
  expect(reviewExcerpt({...first,by:"b",analysis:"我支持原方案。"})).toBe("B 核对 A 原文节选「我支持原方案。」");
  expect(reviewExcerpt({...first,from:"b",by:"a"})).toContain("A 核对 B ");
  expect(reviewExcerpt({...first,analysis:"任务编号缺失；未见偏差。建议留出余量。"})).toBe("小K 核对 A 原文节选「建议留出余量。」");
  expect(reviewExcerpt({...first,analysis:"主张上线。第 3 期数据缺失。建议留出余量。"})).toContain("第 3 期数据缺失。");
  expect(independentAdvice("不同意见已列出，未形成一致签收。建议扩容。")).toMatch(/^建议扩容。/);
  for(const text of ["a称该数据归属存疑。","Ｂ表示同意。","小Ｋ认为符合要求。","各方一致认可。","两人达成共识。"]){
    expect(independentAdvice(text)).toContain("省略转述");
  }
  expect(independentAdvice("B称该示例有误。建议分级告警。")).toMatch(/^建议分级告警。\n已省略转述/);
  expect(independentAdvice("建议按实际峰值安排分级告警。")).toBe("建议按实际峰值安排分级告警。");
});

it("distinguishes missing returns from separate LANs and one-way user originals",async()=>{
  const g=fakeGrid("verify");
  const choices=(await Promise.all(slots.map(s=>selectPaths(g,s,async e=>
    e.route!=="lan"||e.from!=="k"&&e.to!=="k")))).flat();
  expect(choices).toHaveLength(14);
  expect(uncoveredPaths(g,choices)).toEqual([]);
  const missing=["a-b-lan","b-k-tailscale","k-a-r2"];
  const partial=choices.filter(e=>!missing.includes(idOf(e)));
  expect(uncoveredPaths(g,partial).map(idOf).sort()).toEqual(missing);
  expect(uncoveredPaths(g,undefined)).toEqual([]);
  expect(uncoveredPaths({...g,mode:"auto"},partial)).toEqual([]);
  expect(uncoveredPaths({...g,inputs:["txt"]},partial.filter(e=>e.from==="k")).map(idOf)).toEqual(["k-a-r2"]);
});

it("exhausts both recipients' independently reachable routes in auto and verification mode",async()=>{
  const ordered=["lan","tailscale","r2"] as const;
  let checked=0;
  for(const mode of ["auto","verify"] as const)for(let allowed=1;allowed<8;allowed++){
    const g=fakeGrid(mode);
    g.routes=ordered.filter((_,i)=>allowed & (1<<i)).reverse();
    for(let a=0;a<8;a++)for(let b=0;b<8;b++){
      const expected:string[]=[],tried:string[]=[],actual:string[]=[];
      let complete=true;
      for(const [to,available] of [["a",a],["b",b]] as const){
        let reached=false;
        for(const [index,r] of ordered.entries()){
          if(!(allowed & (1<<index)))continue;
          tried.push(to+"-"+r);
          if(available & (1<<index)){
            reached=true;expected.push(to+"-"+r);
            if(mode==="auto")break;
          }
        }
        if(!reached){complete=false;break}
      }
      const work=selectPaths(g,"k",async e=>{
        actual.push(e.to+"-"+e.route);
        return !!((e.to==="a"?a:b) & (1<<ordered.indexOf(e.route)));
      });
      if(complete)expect((await work).map(e=>e.to+"-"+e.route)).toEqual(expected);
      else await expect(work).rejects.toThrow("no_shared_route");
      expect(actual).toEqual(tried);
      checked++;
    }
  }
  expect(checked).toBe(896);
});

it("never routes the owner's originals onward between analysts",async()=>{
  const g=fakeGrid("auto");
  g.inputs=["png","txt"];
  const decisions:Partial<Record<Slot,Edge[]>>={};
  for(const s of slots)decisions[s]=await selectPaths(g,s,async()=>true);
  expect(decisions.a).toEqual([]);
  expect(decisions.b).toEqual([]);
  expect(agreePaths(g,decisions,"a",g.routes,()=>true).map(idOf)).toEqual(["k-a-lan","k-b-lan"]);
  decisions.a=[{from:"a",to:"b",route:"r2"}];
  expect(()=>agreePaths(g,decisions,"k",g.routes,()=>true)).toThrow("invalid_route_plan");
});

it("scans roles by Unicode code point and keeps empty labels separate from common text",()=>{
  const name="𠮷".repeat(32);
  const text="共六期。"+name+"（Ａ）：第３期为唯一最高，Ｂ：逐期下降，协作者 B 第1期最高。A:。A:核对。公共。";
  expect(assignmentFor(text,"a")).toEqual({
    goal:"共六期。公共",assignment:{source:"a",brief:"第3期为唯一最高。。核对",periods:6,requiredPeak:3}
  });
  expect(assignmentFor(text,"b").assignment).toEqual({
    source:"b",brief:"逐期下降。第1期最高",periods:6,requiredPeak:1,trend:"decreasing"
  });
  expect(assignmentFor(text,"k")).toEqual({assignment:{source:"k"},goal:"共六期。公共"});
  const tooLong=name+"x（a）：第三期最高。";
  expect(assignmentFor(tooLong,"a")).toEqual({assignment:{source:"a"},goal:tooLong});
  expect(assignmentFor("共六期。共八期。A:各自设计四期，峰值安排在第二期。","a").assignment).toMatchObject({periods:4,requiredPeak:2});
  expect(()=>assignmentFor("共六期。共八期。A:第2期最高。","a")).toThrow("series_role_conflict");
  expect(assignmentFor("A:第2期为最高点之一，B:勿逐期上升","a").assignment.requiredPeak).toBeUndefined();
});

it("preserves exact Unicode quotes and does not turn normalized attribution into advice",()=>{
  const original="𠮷".repeat(99)+"🔷";
  expect(reviewExcerpt({by:"b",from:"a",analysis:"工单ＩＤ。\r\n"+original+"数据不一致。"}))
    .toBe("B 核对 A 原文节选「"+original+"…」");
  expect(reviewExcerpt({by:"k",from:"a",analysis:"未检测到明显偏差。建议分级。异议！"}))
    .toBe("小K 核对 A 原文节选「异议！」");
  const sentence="评审意见已附上。第２组要复查⁉保留原值。";
  expect(independentAdvice("Ｂ同意。\r\n"+sentence+"\n全员签字。")).toBe(sentence+"\n已省略转述各方意见的语句，意见归属以原文为准。");
  expect(independentAdvice("API 回退。\r\n"+sentence)).toBe("API 回退。\r\n"+sentence);
});
