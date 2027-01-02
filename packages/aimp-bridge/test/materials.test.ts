import {it,expect} from "vitest";
import {deflateSync,inflateSync} from "node:zlib";
import {author,extract,sampleReadout} from "../src/attachments/materials.ts";
import {hash,safeText} from "../src/attachments/contract.ts";

function be(n:number){const data=Buffer.alloc(4);data.writeUInt32BE(n);return data}
function chunk(tag:string,data:Buffer){
  const all=Buffer.concat([Buffer.from(tag,"ascii"),data]);
  let crc=0xffffffff;
  for(const x of all){
    crc^=x;
    for(let i=0;i<8;i++)crc=crc&1?0xedb88320^(crc>>>1):crc>>>1;
  }
  return Buffer.concat([be(data.length),all,be((~crc)>>>0)]);
}
function png(w:number,h:number,type:number,payload:Buffer,...extra:Buffer[]){
  return Buffer.concat([Buffer.from("89504e470d0a1a0a","hex"),
    chunk("IHDR",Buffer.concat([be(w),be(h),Buffer.from([8,type,0,0,0])])),
    ...extra,chunk("IDAT",payload),chunk("IEND",Buffer.alloc(0))]);
}
it("reconstructs sub, up, average and Paeth scanlines, respecting partial transparency",()=>{
  // Each pair of rows encodes the same first pixel. The second pixel is
  // independently checked against a fixed RGBA digest, including alpha.
  const a=[80,120,230,127],b=[100,200,20,0];
  const sub=b.map((v,i)=>(v-a[i]!)&255);
  const avg=a.map(v=>v-Math.floor(v/2)).concat(b.map((v,i)=>(v-Math.floor((a[i]!+v)/2))&255));
  const raw=Buffer.from([0,...a,...b,1,...a,...sub,2,...Array(8).fill(0),3,...avg,4,...Array(8).fill(0)]);
  const image=extract("png",png(2,5,6,deflateSync(raw)));
  expect(image).toMatchObject({visible:5,width:2,height:5,
    rgbaSha256:hash(Buffer.from(Array(5).fill(a.concat(b)).flat())),
    inkByColumn:[332,0,0,0,0,0,0,0,0,0,0,0],barsFromPixels:undefined});
});
it("bounds dimensions, chunk count and decompression and never accepts trailing data",()=>{
  const bad=Buffer.from("bad");
  const row=deflateSync(Buffer.alloc(4));
  const extra=chunk("tEXt",bad);
  const read=(v:Buffer)=>()=>extract("png",v);
  expect(read(png(4097,1,2,bad))).toThrow("image_too_large");
  expect(read(png(2049,2048,2,bad))).toThrow("image_too_large");
  expect(read(png(1,1,4,bad))).toThrow("unsupported_png");
  for(const forbidden of ["tRNS","fcTL","acTL","fdAT","iD?T","PLTE"]){
    expect(read(png(1,1,2,bad,chunk(forbidden,bad)))).toThrow("unsupported_png");
  }
  expect(read(png(1,1,2,row,...Array(2048).fill(extra)))).toThrow("invalid_png");
  expect(read(png(1,1,2,row,chunk("IDAT",Buffer.alloc(0)),extra))).toThrow("invalid_png");
  expect(read(png(1,1,2,deflateSync(Buffer.from([5,0,0,0]))))).toThrow("invalid_png");
  expect(read(png(1,1,2,deflateSync(Buffer.alloc(4096))))).toThrow();
  const good=png(1,1,2,row,extra);
  expect(extract("png",good)).toMatchObject({visible:1,rgbaSha256:hash(Buffer.from([0,0,0,255]))});
  expect(read(Buffer.concat([good,bad]))).toThrow("invalid_png");
  expect(read(good.subarray(0,-12))).toThrow("incomplete_png");
});
it("requires every expected chart pixel and ignores the DEFLATE strategy",()=>{
  const values=[12,26,31,45,56,67,71,82,99,100,89,10];
  const buffer=author(JSON.stringify({values,metric:"latency"}),"a").png;
  const raw=inflateSync(buffer.subarray(41,41+buffer.readUInt32BE(33)));
  const encode=()=>png(buffer.readUInt32BE(16),buffer.readUInt32BE(20),2,deflateSync(raw,{level:1}));
  expect(extract("png",encode())).toMatchObject({barsFromPixels:values});
  raw[1]=0;
  expect(extract("png",encode())).toMatchObject({barsFromPixels:undefined});
});

it("rejects shadowed fields and inconsistent metric labels without changing trusted series",()=>{
  expect(()=>author(String.raw`{"metric":"ok","val\u0075es":[1,2],"values":[2,1]}`,"k")).toThrow("series_format");
  const files=author('{"metric":"m","values":[1.0,2e1," ２５％ "]}',"b");
  const csv="\ufeffsource,period,metric,value\r\nb,1,m,1\r\nb,2,m,20\r\nb,3,m,25\r\n";
  expect(files.csv.equals(Buffer.from(csv))).toBe(true);
  expect(sampleReadout("b",files.csv,files.png)).toMatchObject({values:[1,20,25],peak:25,periods:[3]});
  for(const edited of [csv.replace(",1,m,",",1,x,"),csv.replace("b,2","a,2"),csv.replace("25","26"),csv.replace("m,25","m,25,")]){
    expect(sampleReadout("b",Buffer.from(edited),files.png)).toEqual({from:"b",matched:false});
  }
});

it("uses the original Unicode and secret boundaries without rejecting unrelated fragments",()=>{
  for(const value of ["a\u2066","x\ud800","\u3000","foo\u0000","toKen \u3000=","ſecret :","API-Key\":","gho_"+"x".repeat(16),"basic ....abcd"]){
    expect(safeText(value,100)).toBe(false);
  }
  for(const value of ["gho"+"x".repeat(23),"gho_"+"x".repeat(15),"basic abcdefg","no tokens here","内部\t备注\n🌿"]){
    expect(safeText(value,100)).toBe(true);
  }
  expect(safeText("😀",1)).toBe(false);
  expect(safeText("😀",2)).toBe(true);
});
it("keeps numeric extrema, signed zero and line numbers stable for mixed-width CSV",()=>{
  const csv=(text:string)=>extract("csv",Buffer.from(text));
  expect(csv("a,b\r\nx, 1.2\u00a0\ny,\u30001.2 \nz,-0.000000")).toMatchObject({
    lines:4,lastNumericColumn:{max:1.2,min:-0,firstMaxLine:2},
  });
  expect(csv("a,b\nx,0\ny,1e2")).toMatchObject({lastNumericColumn:undefined});
  expect(csv("a,b\n"+"x,0\n".repeat(20000))).toMatchObject({lines:20001,truncated:true});
  expect(()=>csv("a,b\n"+"x,0\n".repeat(20001))).toThrow("invalid_csv");
  for(const value of ["' =1"," \u3000 @x","\" \t +1","x\r=1","x\u2028=1"]){
    expect(()=>csv("a,b\nx,"+value)).toThrow("unsafe_csv");
  }
});
it("stops a preview on a scalar boundary and rejects duplicate JSON fields",()=>{
  const head="a".repeat(1799);
  expect(extract("txt",Buffer.from(head+"🌿"))).toEqual({format:"txt",lines:1,preview:head,truncated:true});
  expect(()=>extract("json",Buffer.from(String.raw`[{"a":0,"\u0061":1}]`))).toThrow("invalid_json");
  expect(extract("json",Buffer.from("[1,\n2]"))).toMatchObject({lines:2,truncated:false});
});
