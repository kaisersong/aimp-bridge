import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { privateRows } from "../src/private-record.ts";
import { BridgeStore } from "../src/store.ts";

const one = String.raw`{"note":"文件,]、🔐\\\"\n","detail":[{"text":"[b]"}]}`;
const large = "前缀 , ]\\\"[".repeat(105000);

describe("Private Bridge journal validation",()=>{
  it("keeps each entry when a UTF-8 scalar, quotation or nested array crosses the batch boundary",()=>{
    const chunk = 262144;
    for(let i=-5;i<=5;i++){
      const text=" ".repeat(chunk+i)+"🔐"+String.raw` ] , " \ \"`;
      const raw=' [ '+one+','+JSON.stringify({text, nested:[[1,2.5], {q:text}]})+','+one+' ]\n';
      expect(privateRows(raw,"bad")).toEqual(JSON.parse(raw));
    }
  });
  it("does not impose a document limit on a valid single large item or the whole journal",()=>{
    const raw='['+one+','+JSON.stringify({key:large})+','+Array(5100).fill(one).join(",")+']';
    expect(privateRows(raw,"bad")).toEqual(JSON.parse(raw));
  });
  it("rejects duplicate escaped keys, invalid surrogates, overdeep values and broken boundaries in every position",()=>{
    const bulk=JSON.stringify({payload:"Ω".repeat(335000)});
    const veryLarge=JSON.stringify({payload:large}).slice(0,-1)+String.raw`,"payl\u006fad":0}`;
    for(const entry of [String.raw`{"k":{"x":1,"\u0078":2}}`,String.raw`{"k":"\udfff"}`,
      String.raw`{"\ud800":1}`, "[".repeat(70)+"0"+"]".repeat(70),veryLarge,'{"x":"tail}',""]){
      for(const raw of ['['+entry+','+bulk+']','['+bulk+','+entry+','+one+']','['+bulk+','+entry+']']){
        expect(()=>privateRows(raw,"unavailable")).toThrow(/^unavailable$/);
      }
    }
  });
  it("retains input order and identical key names in distinct objects",()=>{
    const raw='['+Array(5700).fill(String.raw`{"x":1,"y":{"x":2},"z":["😀","\uD83D\uDE00",{"x":3}]}`).join(",")+']';
    expect(privateRows(raw,"bad")).toEqual(JSON.parse(raw));
  });
  it("rejects malformed UTF-8 on disk for both approvals and the inbox",({onTestFinished})=>{
    const dataDir=mkdtempSync(join(tmpdir(),"aimp-journals-"));
    onTestFinished(()=>rmSync(dataDir,{recursive:true,force:true}));
    const store=new BridgeStore(dataDir);
    for(const file of ["approvals.json","inbox.json"]){
      writeFileSync(join(dataDir,file),Buffer.concat([Buffer.from('[{"text":"'),Buffer.from([0xff]),Buffer.from('"}]')]));
    }
    expect(()=>store.loadInbox()).toThrow("invalid_inbox_record");
    expect(()=>store.loadApprovals()).toThrow("invalid_approval_record");
  });
});
