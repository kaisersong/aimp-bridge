import {bloodNumber} from "@aimp-relay/protocol";
import {closeSync, constants, existsSync, fstatSync, fsyncSync, linkSync, lstatSync,
  mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync} from "node:fs";
import {randomUUID} from "node:crypto";
import {join} from "node:path";
import {digest} from "./reply-store.ts";
import {resolveRelayUrl} from "./relay-url.ts";
import type {BridgeConfig} from "./store.ts";

const marker=".group-profile";
const invalid="invalid_group_profile";

export function needsGroupSeal(dir:string) {
  return !existsSync(join(dir,marker)) &&
    (existsSync(join(dir,"groups.sqlite")) || existsSync(join(dir,"groups")));
}

function readMarker(file:string):string|undefined {
  try{
    const st=lstatSync(file);
    if(!st.isFile() || st.size!==64)throw Error(invalid);
    const fd=openSync(file,constants.O_RDONLY | (constants.O_NOFOLLOW??0));
    try{
      const actual=fstatSync(fd);
      if(actual.dev!==st.dev || actual.ino!==st.ino || actual.size!==64 ||
        (process.platform!=="win32" && (actual.mode&0o077)!==0))throw Error(invalid);
      return readFileSync(fd,"utf8");
    }finally{closeSync(fd);}
  }catch(e){
    if((e as NodeJS.ErrnoException).code==="ENOENT")return undefined;
    throw Error(invalid);
  }
}

// Publish fully written bytes without replacing a concurrent winner.
function claim(file:string,value:string) {
  const tmp=file+"."+randomUUID()+".tmp";
  const fd=openSync(tmp,"wx",0o600);
  try{
    try{writeFileSync(fd,value);fsyncSync(fd);}finally{closeSync(fd);}
    try{linkSync(tmp,file);}catch(e){
      if((e as NodeJS.ErrnoException).code!=="EEXIST")throw e;
    }
  }finally{unlinkSync(tmp);}
}

function child(dir:string,name:string) {
  const file=join(dir,name);
  try{mkdirSync(file,{mode:0o700});}catch(e){
    if((e as NodeJS.ErrnoException).code!=="EEXIST")throw e;
  }
  const stat=lstatSync(file);
  if(!stat.isDirectory() || (process.platform!=="win32" && (stat.mode&0o077)!==0))throw Error(invalid);
  return file;
}

export function groupProfile(dir:string,cfg:BridgeConfig|null,fp:string|undefined,override?:string,sealOnly=false){
  const savedUrl=resolveRelayUrl(undefined,cfg?.relayUrl,"");
  const tag=(endpoint:string)=>digest(["aimp-group-profile-v1",savedUrl,endpoint,
    cfg?.handle,cfg?.address,cfg?.deviceId,fp]);
  const saved=tag(savedUrl);
  const active=sealOnly?saved:tag(resolveRelayUrl(override,cfg?.relayUrl));
  const file=join(dir,marker);
  const decide=(value?:string)=>bloodNumber("group_partition",Number(value!==undefined),value??"",saved,active);
  let scope=decide(readMarker(file));
  if(scope===3 || scope===4){
    claim(file,saved);
    scope=decide(readMarker(file));
  }
  if(scope!==1 && scope!==2)throw Error(invalid);
  if(sealOnly || scope===1)return dir;
  return child(child(dir,"group-profiles"),active);
}
