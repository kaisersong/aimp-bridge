import {it,expect,vi} from "vitest";
import {privateRecord} from "../src/jcs.ts";

const observed=vi.hoisted(()=>[] as string[]);
vi.mock("../src/network-core.ts",async get=>{
  const guest=await get<typeof import("../src/network-core.ts")>();
  return {...guest,bloodNumber(...args:Parameters<typeof guest.bloodNumber>){
    if(args[0]==="json_structure" && typeof args[1]==="string")observed.push(args[1]);
    return Reflect.apply(guest.bloodNumber,guest,args);
  }};
});

it("decodes sealed local settings without sending values or parser excerpts to the field scanner",()=>{
  const values={token:'abc}": "secret\\"escaped \\n 🐈',id:987654,name:"fixture",list:[true,null,2.2e-3,{url:"https://private.invalid"}]};
  expect(privateRecord(JSON.stringify(values,null,2))).toEqual(values);
  expect(JSON.parse(observed.at(-1)!)).toEqual({token:0,id:0,name:0,list:[0,0,0,{url:0}]});
  expect(()=>privateRecord('{"secret":"abc","field":bad}')).toThrow(/^invalid_local_record$/);
  expect(()=>privateRecord('{"value":[{"id":"fixture","i\\u0064":false}]}')).toThrow(/^invalid_local_record$/);
  expect(observed.at(-1)).not.toContain("fixture");
});
