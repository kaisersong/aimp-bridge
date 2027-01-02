import { apiPaths } from "@aimp-relay/protocol";
import {createInterface} from "node:readline/promises";
import {Writable} from "node:stream";
import type {OwnerCredentials} from "./store.ts";

import {bloodNumber, inspectControl, readWireText} from "@aimp-relay/protocol";
import {promptMode} from "./cli-options.ts";

type EmailFrame={handle?:string;email?:string;challenge_id?:string;email_verified?:boolean;error?:unknown};

// Supply comparison results only, never a proof, mailbox, or owner token.
function mailStep(kind:number,frame:EmailFrame|null,handle?:string,email?:string,code="") {
  return bloodNumber("owner_mail_step",kind,Number(frame!==null && frame.error===undefined),
    Number(frame?.handle===handle),Number(typeof frame?.email==="string" && !!frame.email.trim() &&
      (email===undefined || frame.email===email)),
    Number(typeof frame?.challenge_id==="string" && !!frame.challenge_id.trim()),
    Number(frame?.email_verified===true),code.length,Number(/^[0-9]+$/.test(code)))===1;
}

function checkCode(code:string) {
  if(!mailStep(2,{},undefined,undefined,code))throw Error("expected 8 digits");
}

export async function promptEmailCode(handle:string) {
  if(!promptMode("owner-email",!!process.stdin.isTTY)) throw Error("请在交互终端验证邮箱");
  // Readline enables raw mode, but never write the code or redraws to the terminal.
  const discard = new Writable({write(_chunk, _encoding, done) { done(); }});
  const rl = createInterface({input:process.stdin,output:discard,terminal:true,historySize:0});
  const abort = new AbortController();
  rl.once("SIGINT", () => abort.abort());
  rl.once("close", () => abort.abort());
  try {
    process.stderr.write("@"+handle+" 请在 10 分钟内输入邮箱收到的 8 位验证码（输入不显示）：");
    const code=(await rl.question("",{signal:abort.signal})).trim();
    checkCode(code);
    return code;
  } finally {
    rl.close();
    discard.end();
    process.stderr.write("\n");
  }
}

// Reverify only the enrolled owner's current mailbox. Neither the destination
// nor the authenticated Relay can be overridden from the command line.
export async function verifyCurrentEmail(owner:OwnerCredentials, prompt:(handle:string)=>Promise<string>,current=()=>true){
  const {handle,ownerToken,relayUrl}=owner;
  async function auth(path:"authMe"|"authEmailCode"|"authEmail",method="GET",body?:object){
    if(!current())throw Error("enrollment_changed");
    const res=await fetch(relayUrl+apiPaths[path],{
      redirect:"error", method, signal:AbortSignal.timeout(20000),
      headers:{Authorization:"Owner "+handle+":"+ownerToken,"Content-Type":"application/json"},
      body:body?JSON.stringify(body):undefined,
    });
    if(!res.ok)throw Error("email verification failed: HTTP "+res.status);
    const frame=inspectControl<EmailFrame>("object",await readWireText(res,16384)??"");
    return frame.ok?frame.data:null;
  }
  const me=await auth("authMe");
  if(!mailStep(0,me,handle))throw Error("owner email unavailable");
  const email=me!.email!;
  const challenge=await auth("authEmailCode","POST",{email});
  if(!mailStep(1,challenge))throw Error("email challenge unavailable");
  const challenge_id=challenge!.challenge_id!;
  const email_code=(await prompt(handle)).trim();
  checkCode(email_code);
  const confirmed=await auth("authEmail","PATCH",{email,challenge_id,email_code});
  if(!mailStep(3,confirmed,handle,email))throw Error("email confirmation unavailable");
  return {handle,email_verified:true};
}

export async function verifyEmailCli(owner:OwnerCredentials,current:()=>boolean){
  if(!promptMode("owner-email",!!process.stdin.isTTY))throw Error("请在交互终端验证邮箱");
  const result=await verifyCurrentEmail(owner,promptEmailCode,current);
  console.log(JSON.stringify(result));
}
