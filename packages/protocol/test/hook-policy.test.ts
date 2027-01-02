import {it,expect} from "vitest";
import {bloodNumber,bloodReal} from "../src/index.ts";

it("permits a single queued to taken to answered transition in the original scope",()=>{
  const now=bloodReal(1900000000000),end=bloodReal(1900000000100);
  for(const state of ["queued","taken","answered","closed","other"]){
    for(const command of [1,2,3]){
      const next=bloodNumber("hook_claim",command,state,1,now,end);
      expect(next).toBe(command===2 && state==="queued"?1:command===3 && state==="taken"?2:0);
      expect(bloodNumber("hook_claim",command,state,0,now,end)).toBe(0);
      expect(bloodNumber("hook_claim",command,state,1,end,end)).toBe(0);
    }
  }
  expect(bloodNumber("hook_progress","answered",1,1,1,0,end,end)).toBe(2);
  expect(bloodNumber("hook_progress","answered",1,0,1,0,now,end)).toBe(0);
  expect(bloodNumber("hook_progress","taken",1,1,0,1,now,end)).toBe(3);
  expect(bloodNumber("hook_progress","queued",1,1,0,0,end,end)).toBe(4);
});

it("caps hook life at half an hour, message expiry and service expiry",()=>{
  const now=1900000000000;
  const life=(msg:number,service:number,ref=1)=>bloodNumber("hook_admit","propose",1,1,1,ref,
    bloodReal(now),bloodReal(now+msg),bloodReal(now+service));
  expect(life(1e8,1e8)).toBe(1800000);
  expect(life(123,400)).toBe(123);
  expect(life(400,123)).toBe(123);
  expect(life(123,400,0)).toBe(0);
  expect(life(NaN,400)).toBe(0);
  expect(life(400,0)).toBe(0);
});

it("keeps native tickets and answers tied to their operation and sender",()=>{
  const ticket="d_"+"c".repeat(24);
  expect(bloodNumber("hook_tool","aimp_inbox","task_id",ticket)).toBe(1);
  expect(bloodNumber("hook_tool","aimp_send","act,body,task_id,to",ticket)).toBe(2);
  expect(bloodNumber("hook_tool","aimp_send","act,body,task_id,thread_id,to",ticket)).toBe(0);
  expect(bloodNumber("hook_tool","aimp_inbox","task_id",ticket+"e")).toBe(0);
  expect(bloodNumber("hook_answer","deliver",1,4000)).toBe(1);
  expect(bloodNumber("hook_answer","deliver",0,1)).toBe(0);
  expect(bloodNumber("hook_answer","propose",1,1)).toBe(0);
});
