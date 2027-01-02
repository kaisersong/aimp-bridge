import {expect,it} from "vitest";
import {canonicalize, orderedMembers} from "../src/index.ts";

it("orders the original UTF-16 names, not bytes or JSON-escaped names",()=>{
  const keys=["\uFFFD","😀","\uE000","\uD800","\uDC00","\u0000","a\0a","a","a\n","aa","A",
    "\u2028","12","2","汉","漢"," ","","\\","\"","\r","__proto__","constructor","é","e\u0301"];
  const obj=Object.fromEntries(keys.map((k,i)=>[k,i]));
  const sorted=[...keys].sort();
  expect(orderedMembers([...keys])).toEqual(sorted);
  expect(canonicalize(obj)).toBe("{"+sorted.map(k=>JSON.stringify(k)+":"+obj[k]).join(",")+"}");
});

it("never confuses similar array records, permutations or undefined fields",()=>{
  const list=[{z:1,k:2},{k:1,z:2},{z:1,b:2},{z:2,k:undefined},
    {z:1,k:[{y:2,x:1},{x:1,y:2}]},{value:1,signer:2},{"amount,currency":1}];
  expect(canonicalize(list)).toBe('[{"k":2,"z":1},{"k":1,"z":2},{"b":2,"z":1},{"z":2},'+
    '{"k":[{"x":1,"y":2},{"x":1,"y":2}],"z":1},{"signer":2,"value":1},{"amount,currency":1}]');
  expect(canonicalize({amount:1,currency:"EUR",hidden:undefined})).toBe('{"amount":1,"currency":"EUR"}');
  expect(()=>canonicalize([undefined])).toThrow("array cannot contain undefined");
  expect(()=>canonicalize({a:Infinity})).toThrow("non-finite");
});

it("does not truncate counts, long names, or names with an equal prefix",()=>{
  const keys=Array.from({length:1025},(_,i)=>"abc/"+(1024-i));
  keys.push("a".repeat(70000)+"e","a".repeat(70000)+"a");
  expect(orderedMembers([...keys])).toEqual([...keys].sort());
  const huge=["x".repeat(530000),"x".repeat(530000)+"a",""];
  expect(orderedMembers([...huge])).toEqual([...huge].sort());
  expect(orderedMembers(["b","a"])).toEqual(["a","b"]);
});

it("orders arbitrarily long shared prefixes in bounded frames without mutating callers",()=>{
  const chunk="a".repeat(520000);
  const prefix=chunk+"💬";
  const tail=["z","z\t","😀","\ud83d","\0","\udfff","\ufffd",""];
  const keys=[...tail.map(k=>prefix+k),chunk,chunk+"\ud83d",chunk+"\ud83d\0","",prefix+"z"];
  const expected=[...keys].sort();
  Object.freeze(keys);
  const sorted=orderedMembers(keys);
  expect(sorted.length).toBe(keys.length);
  expect(sorted.every((key,index)=>expected[index]===key)).toBe(true);
});

it("covers all first code units when even the frame of member lengths is too large",()=>{
  const keys=Array.from({length:262147},(_,i)=>i===262146?"":String.fromCharCode(65535-i%65536)+String(262146-i));
  const expected=[...keys].sort();
  Object.freeze(keys);
  const sorted=orderedMembers(keys);
  expect(sorted.length).toBe(keys.length);
  expect(sorted.every((key,index)=>expected[index]===key)).toBe(true);
});
