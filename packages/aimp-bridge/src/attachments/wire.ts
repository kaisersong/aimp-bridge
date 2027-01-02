import {fieldList} from "@aimp-relay/protocol";
import {bloodSessionBytes,bloodNumber,bloodReal} from "@aimp-relay/protocol";
import {createHash,createPrivateKey,createPublicKey,randomBytes,verify,X509Certificate} from "node:crypto";
import {localData} from "./local.js";
import {closeSync,constants,fstatSync,openSync,readSync,readFileSync,writeFileSync,mkdirSync,existsSync,renameSync,rmSync,chmodSync} from "node:fs";
import {join} from "node:path";
import {execFile} from "node:child_process";
import {setTimeout as sleep} from "node:timers/promises";
import {promisify} from "node:util";
import {CompactEncrypt,compactDecrypt} from "jose";
import {canonical,check,digest,hash,keys,prefix,Rejected,slots,type Grid,type Peer,type Slot} from "./contract.js";

export function save(file:string,data:unknown){
  const tmp=file+"."+randomBytes(8).toString("hex");
  writeFileSync(tmp,JSON.stringify(data),{flag:"wx",mode:0o600});
  renameSync(tmp,file);
}
// The same opened file supplies both the admission check and the parser.
export function load<T>(file:string,job=""):T{
  const fd=openSync(file,constants.O_RDONLY|(constants.O_NONBLOCK??0)|(constants.O_NOFOLLOW??0));
  try{
    const stat=fstatSync(fd);
    check(stat.isFile()&&stat.size>0&&stat.size<=1048576,"invalid_journal");
    const data=Buffer.alloc(stat.size+1);
    let span=0;
    while(span<data.length){
      const n=readSync(fd,data,span,data.length-span,null);
      if(!n)break;
      span+=n;
    }
    const raw=data.subarray(0,span);
    check(span===stat.size&&localData("local_record",raw,8,Buffer.from(job)).toString()==="accept","invalid_journal");
    return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw)) as T;
  }finally{closeSync(fd)}
}
export const random=()=>randomBytes(16).toString("hex");
export type ControlIdentity=Readonly<{nonce:string;timestamp:string}>;
export const controlIdentity=():ControlIdentity=>Object.freeze({nonce:random(),timestamp:new Date().toISOString()});
const failures=["uncertain_control","control_timeout","control_busy","control_unavailable",
  "control_denied","control_conflict","control_network"] as const;
function controlFailure(error:unknown){
  if(!(error instanceof Error))return 0;
  const status="status" in error?error.status:undefined;
  const cause=error.cause instanceof Error?error.cause:error;
  const code="code" in cause&&typeof cause.code==="string"?cause.code:"";
  // Never send arbitrary error text, URLs or returned bodies to diagnostics.
  return bloodNumber("control_error",
    typeof status!=="number"?0:Number.isInteger(status)&&status>=100&&status<=599?status:1,
    Number(error.message==="authorization_changed"||error.message==="enrollment_changed"),
    Number(error.name==="TimeoutError"),/^[A-Z_]{1,48}$/.test(code)?code:"");
}

// Retry only this exact in-memory logical message. The callback closes over
// the original sealed body, thread, nonce, payload timestamp and expiry. Relay
// deduplicates by sender and idempotency key even after a recipient ACK.
export async function submitControl(until:number,post:()=>Promise<string>,reauthorize:()=>Promise<void>,
  record:(code:string)=>void){
  for(let attempt=0;;attempt++){
    try{
      const id=await post();
      check(typeof id==="string" && bloodNumber("packet_name",id)===1,"uncertain_control");
      return id;
    }catch(error){
      const errorId=controlFailure(error);
      const code=failures[errorId]??"uncertain_control";
      record(code);
      const delay=bloodNumber("control_retry",errorId,attempt,bloodReal(Date.now()),bloodReal(until));
      if(!delay)throw new Rejected(code);
      await sleep(delay);
      check(Date.now()<until,"expired");
      try{await reauthorize()}catch{throw new Rejected("authorization_changed")}
      check(Date.now()<until,"expired");
    }
  }
}

export const purpose=["open","hello","plan","cards","ready","routes","commit","sent","analysis","proof","finish","failure","stop"] as const;
export type Stage=typeof purpose[number];
export type Letter={job:string;stage:Stage;from:Slot;to:Slot;data:string};
export type WireEnvelope={id?:string;received_at?:string;queued_at?:string;aimp_relay:string;from:string;to:string;sender_key_id:string;sent_at:string;
  expires_at:string;nonce:string;idempotency_key:string;content_type:string;payload_hash:string;sig:string;
  payload:{aimp:string;from:string;to:string[];act:string;ts:string;source_level:string;thread_id?:string;body:string;id:string}};
export function isControl(e:{payload?:{thread_id?:string;body?:string}}){
  const p=e?.payload;
  return (typeof p?.thread_id==="string"&&p.thread_id.startsWith("attach_"))||
    (typeof p?.body==="string"&&p.body.trimStart().startsWith("AIMP-ATTACH/"));
}
function uri(address:string){const [agent,domain]=address.split("@");return "agent://"+domain+"/"+agent}
export function thread(f:Pick<Letter,"job"|"from"|"to"|"stage">){
  return ["attach",f.job,f.from,f.to,f.stage].join("_");
}
export function decodeLetter(e:WireEnvelope){
  const p=e.payload;
  check(typeof p?.body==="string"&&p.body.length<=172_000&&p.body.startsWith(prefix));
  const raw=p.body.slice(prefix.length);
  check(typeof p.thread_id==="string" && bloodNumber("control_thread",raw,p.thread_id)===1);
  const f=JSON.parse(raw) as Letter;
  check(canonical(f)===raw);
  return f;
}
export function validateLetter(e:WireEnvelope,f:Letter,g:Grid,self:Slot,now=Date.now()){
  const {payload:p,sig,id,received_at,queued_at,...head}=e;
  const sender=g.peers[f.from];
  const meta=JSON.stringify({
    head:fieldList(head),fields:fieldList(p),
    version:e.aimp_relay,media:e.content_type,nonce:e.nonce,key:e.idempotency_key,id:p.id,
    spec:p.aimp,verb:p.act,level:p.source_level,signature:typeof sig==="string"?sig.length:0,
  });
  const bound=f.job===g.id && f.to===self && sender?.address===e.from && e.to===g.peers[self].address &&
    p.from===uri(e.from) && Array.isArray(p.to)&&p.to.length===1&&p.to[0]===uri(e.to) && p.thread_id===thread(f);
  check(bloodNumber("control_header",meta,Number(bound),Number(e.payload_hash===digest(p)&&p.body===prefix+canonical(f)),
    bloodReal(g.start),bloodReal(g.until),bloodReal(Date.parse(e.sent_at)),bloodReal(Date.parse(p.ts)),
    bloodReal(Date.parse(e.expires_at)),bloodReal(now))===1,"invalid_control");
  const raw=Buffer.from(sender.publicKeyB64,"base64");
  const pub=createPublicKey({format:"jwk",key:{kty:"OKP",crv:"Ed25519",x:raw.toString("base64url")}});
  check(e.sender_key_id==="SHA256:"+createHash("sha256").update(raw).digest("base64")&&
    verify(null,bloodSessionBytes(0,canonical(head)),pub,Buffer.from(sig,"base64")),"bad_control_signature");
}
export function publicCert(pem:string,until:number){
  check(typeof pem==="string"&&pem.length<5000&&/^-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----\s*$/.test(pem)&&
    pem.match(/-----BEGIN/g)?.length===1);
  const cert=new X509Certificate(pem),key=cert.publicKey;
  check(bloodNumber("exchange_certificate",key.asymmetricKeyType??"",key.asymmetricKeyDetails?.modulusLength??0,
    bloodReal(Date.parse(cert.validFrom)),bloodReal(Date.parse(cert.validTo)),bloodReal(Date.now()),bloodReal(until))===1);
  return key;
}
export function confirmKeys(values:Partial<Record<Slot,string>>,me:Slot,pinned:Partial<Record<Slot,string>>,until:number){
  const fingerprints=Object.fromEntries(slots.map(slot=>{
    const key=publicCert(values?.[slot]!,until);
    return [slot,hash(key.export({type:"spki",format:"der"}))];
  }));
  check(bloodNumber("exchange_keys",JSON.stringify(fingerprints),me,fieldList(values),
    Number(values[me]===pinned[me]),Number(values.k===pinned.k))===1,"conflicting_certificate");
}
const header={alg:"RSA-OAEP-256",enc:"A256GCM",typ:"aimp-attachment-session+jwe"};
function layout(f:Pick<Letter,"stage"|"from"|"to">,shape?:string){
  const mode=bloodNumber("control_layout",f.stage,f.from,f.to,shape??"",Number(shape!==undefined));
  check(mode,"invalid_control");
  return mode;
}
export async function wrap(g:Grid,from:Slot,to:Slot,stage:Stage,value:unknown,cert?:string){
  const label={job:g.id,from,to,stage};
  const mode=layout(label,fieldList(value));
  const payload=canonical({label,grid:digest(g),value});
  check(Buffer.byteLength(payload)<116_000);
  const data=mode===1?payload:
    await new CompactEncrypt(Buffer.from(payload)).setProtectedHeader(header).encrypt(publicCert(cert!,g.until));
  const f={...label,data};
  return {body:prefix+canonical(f),threadId:thread(f)};
}
export async function unwrap(g:Grid,f:Letter,key:string):Promise<unknown>{
  const {data,...label}=f;
  let value=data;
  if(layout(label)===2){
    const o=await compactDecrypt(data,createPrivateKey(key),{keyManagementAlgorithms:[header.alg],contentEncryptionAlgorithms:[header.enc]});
    check(canonical(o.protectedHeader)===canonical(header));
    value=new TextDecoder("utf-8",{fatal:true}).decode(o.plaintext);
  }
  return controlValue(label,value,g);
}

function controlValue(label:Omit<Letter,"data">,value:string,g?:Grid){
  const obj=JSON.parse(value);
  check(Buffer.byteLength(value)<116_000 && canonical(obj)===value&&keys(obj,"grid,label,value")&&
    canonical(obj.label)===canonical(label));
  layout(label,fieldList(obj.value));
  const grid=g??obj.value.grid;
  check(grid&&obj.grid===digest(grid));
  return obj.value;
}
export function opening(f:Letter){
  const {data,...label}=f;
  check(f.stage==="open"&&layout(label)===1);
  return controlValue(label,data);
}
export async function certificate(dir:string,until:number){
  mkdirSync(dir,{recursive:true,mode:0o700});
  const key=join(dir,"private.pem"),cert=join(dir,"public.pem"),config=join(dir,"request.cnf");
  if(!existsSync(cert)){
    const tmp=join(dir,"issued.tmp");
    const ssl=process.platform==="win32"?["C:\\Program Files\\OpenSSL-Win64\\bin\\openssl.exe","C:\\Program Files\\Git\\usr\\bin\\openssl.exe"].find(existsSync):"/usr/bin/openssl";
    check(ssl&&existsSync(ssl),"openssl_missing");
    writeFileSync(config,"[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=AIMP attachment\n",{mode:0o600});
    try{
      await promisify(execFile)(ssl,["req","-x509","-nodes","-newkey","rsa:3072","-sha256","-days","1","-config",config,"-keyout",key,"-out",tmp],
        {timeout:30000,windowsHide:true,env:{SystemRoot:process.env.SystemRoot,PATH:process.platform==="win32"?process.env.PATH:"/usr/bin:/bin"}});
      if(process.platform!=="win32")chmodSync(key,0o600);
      renameSync(tmp,cert);
    }finally{rmSync(config,{force:true});rmSync(tmp,{force:true})}
  }
  const pem=readFileSync(cert,"utf8");
  publicCert(pem,until);
  check(new X509Certificate(pem).checkPrivateKey(createPrivateKey(readFileSync(key))));
  return pem;
}
export const identityHash=(p:Peer)=>hash(canonical(p));
