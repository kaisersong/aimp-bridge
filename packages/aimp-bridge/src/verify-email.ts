import {createInterface} from "node:readline/promises";
import {Writable} from "node:stream";
import type {OwnerCredentials} from "./store.ts";

export async function promptEmailCode(handle:string) {
  if (!process.stdin.isTTY) throw Error("请在交互终端验证邮箱");
  // Readline enables raw mode, but never write the code or redraws to the terminal.
  const discard = new Writable({write(_chunk, _encoding, done) { done(); }});
  const rl = createInterface({input:process.stdin,output:discard,terminal:true,historySize:0});
  const abort = new AbortController();
  rl.once("SIGINT", () => abort.abort());
  rl.once("close", () => abort.abort());
  try {
    process.stderr.write("@"+handle+" 请在 10 分钟内输入邮箱收到的 8 位验证码（输入不显示）：");
    const code=(await rl.question("",{signal:abort.signal})).trim();
    if (!/^\d{8}$/.test(code)) throw Error("expected 8 digits");
    return code;
  } finally {
    rl.close();
    discard.end();
    process.stderr.write("\n");
  }
}

// Reverify only the enrolled owner's current mailbox. Neither the destination
// nor the authenticated Relay can be overridden from the command line.
export async function verifyCurrentEmail(owner:OwnerCredentials, prompt:(handle:string)=>Promise<string>){
  const {handle,ownerToken,relayUrl}=owner;
  async function auth(path:string,method="GET",body?:object){
    const res=await fetch(relayUrl+"/aimp/v1/auth/"+path,{
      redirect:"error", method, signal:AbortSignal.timeout(20000),
      headers:{Authorization:"Owner "+handle+":"+ownerToken,"Content-Type":"application/json"},
      body:body?JSON.stringify(body):undefined,
    });
    if(!res.ok)throw Error("email verification failed: HTTP "+res.status);
    return await res.json() as {handle?:string;email?:string;challenge_id?:string;email_verified?:boolean};
  }
  const current=await auth("me");
  if(current.handle!==handle || !current.email)throw Error("owner email unavailable");
  const email=current.email;
  const {challenge_id}=await auth("email/code","POST",{email});
  if(!challenge_id)throw Error("email challenge unavailable");
  const email_code=(await prompt(handle)).trim();
  if(!/^\d{8}$/.test(email_code))throw Error("expected 8 digits");
  const confirmed=await auth("email","PATCH",{email,challenge_id,email_code});
  if(confirmed.handle!==handle||confirmed.email!==email||!confirmed.email_verified)throw Error("email confirmation unavailable");
  return {handle,email_verified:true};
}

export async function verifyEmailCli(owner:OwnerCredentials){
  if(!process.stdin.isTTY)throw Error("请在交互终端验证邮箱");
  const result=await verifyCurrentEmail(owner,promptEmailCode);
  console.log(JSON.stringify(result));
}
