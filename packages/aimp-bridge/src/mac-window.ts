import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {randomHex,bloodNumber,bloodReal} from "@aimp-relay/protocol";
const run=promisify(execFile);
const driver="/Applications/CuaDriver.app/Contents/MacOS/cua-driver";
export type Target={pid:number;window_id:number};
const snapshotOptions={tree_format:"elements",max_elements:6000,include_screenshot:false,since:null} as const;
export type AX={role?:string;label?:string;value?:string;placeholder?:string;enabled?:boolean;
  element_token?:string;parent_index?:number;element_index?:number;selected?:boolean;
  frame?:{x:number;y:number;w:number;h:number}};
export type Snapshot=Target&{app_name:string;window_title:string;total_element_count:number;returned_element_count:number;truncated:boolean;elements:AX[];
  ui_tree_revision?:number;screenshot_frame_valid?:boolean;screenshot_width?:number;screenshot_height?:number};

async function command(executable:string,args:string[],timeout=10000){
  // No shell, no provider-specific session data, and no raw UI or command
  // output in errors. The helper can only interact with an existing window.
  try{
    const {stdout}=await run(executable,args,{timeout,maxBuffer:8*1024*1024,encoding:"utf8",
      env:{HOME:process.env.HOME,USER:process.env.USER,TMPDIR:process.env.TMPDIR,LC_ALL:"en_US.UTF-8",PATH:"/usr/bin:/bin",TAILSCALE_BE_CLI:"1"}});
    return stdout;
  }catch(error){
    // Only project a recognized refusal code. Never pass through the driver
    // hint, the target title, a token, stdout or any part of the UI tree.
    if(executable===driver && error && typeof error==="object" && "stdout" in error &&
        typeof error.stdout==="string" && error.stdout.length<=4096){
      let locked=false;
      try{locked=JSON.parse(error.stdout)?.code==="screen_locked";}catch{/* opaque failure */}
      if(locked)throw Error("host_screen_locked");
    }
    throw Error("host_tool_unavailable");
  }
}

export type SignedBundle=readonly [path:string,id:string,team:string];
export async function verifyInstalled(apps:SignedBundle[]){
  if(process.platform!=="darwin")throw Error("host_macos_required");
  for (const [bundle,id,team] of apps) {
    await command("/usr/bin/codesign",["--verify","--strict",'-R=identifier "'+id+
      '" and anchor apple generic and certificate leaf[subject.OU] = "'+team+'"',bundle],20000);
  }
}
export async function meshStatus(){
  return JSON.parse(await command("/Applications/Tailscale.app/Contents/MacOS/Tailscale",["status","--json"]));
}

// IOHIDSystem reports elapsed nanoseconds, not the keys pressed. Require a
// single measurement. Do not infer idleness from a quiet target application.
function idleFor(status:string,since?:number){
  const samples=status.split("\n").filter(line=>/^\s*"HIDIdleTime"/.test(line));
  const ns=Number(/^\s*"HIDIdleTime"\s*=\s*(\d+)\s*$/.exec(samples[0]??"")?.[1]);
  return bloodNumber("host_console",samples.length,bloodReal(ns),Number(since===undefined),bloodReal(since??0))===1;
}
export function quietConsole(status:string){
  return idleFor(status);
}
export async function canFocusDesktop(){
  try{
    return quietConsole(await command("/usr/sbin/ioreg",["-r","-c","IOHIDSystem","-d","1"],2000));
  }catch{return false;}
}

export class MacWindow {
  private readonly session="aimp-host-"+randomHex(6);
  constructor(private readonly appId:string,private readonly name:string,private readonly executable:string){}
  idle(){return canFocusDesktop();}
  // A driver gesture resets HIDIdleTime. Following the initial 60-second
  // idle gate, reject activity since completion of our last verified gesture.
  async undisturbed(since:bigint){
    try{
      const elapsed=Number(process.hrtime.bigint()-since);
      return idleFor(await command("/usr/sbin/ioreg",["-r","-c","IOHIDSystem","-d","1"],2000),elapsed);
    }catch{return false;}
  }
  private started=false;
  async close(){
    if(!this.started)return;
    this.started=false;
    // Release only this invocation's random session. No global driver stop,
    // no replay if the cleanup itself cannot be confirmed.
    await command(driver,["call","end_session",JSON.stringify({session:this.session})],2000).catch(()=>{});
  }
  private async call(action:string,args:object){
    this.started=true;
    const result=JSON.parse(await command(driver,["call",action,JSON.stringify({...args,session:this.session})],15000));
    return result.structuredContent??result.structured_content??result;
  }
  async inBackground(target:Target):Promise<boolean>{
    const {apps}=await this.call("list_apps",{});
    if(!Array.isArray(apps))return false;
    const active=apps.filter(app=>app?.active===true);
    return active.length===1 && Number.isSafeInteger(active[0].pid) && active[0].pid!==target.pid &&
      apps.filter(app=>app?.pid===target.pid && app.name===this.name && !app.active).length===1;
  }
  async window(){
    const list=await this.call("list_windows",{app:this.appId});
    const wins=list.windows.filter((w:{app_name:string;title:string;layer:number;is_on_screen:boolean})=>
      w.app_name===this.name && w.title===this.name && w.layer===0 && w.is_on_screen);
    if(wins.length!==1)throw Error("host_window_unavailable");
    const {pid,window_id}=wins[0];
    if(!Number.isSafeInteger(pid)||!Number.isSafeInteger(window_id)||
      (await command("/bin/ps",["-p",String(pid),"-o","comm="])).trim()!==this.executable)throw Error("host_wrong_application");
    return {pid,window_id} as Target;
  }
  async read(target:Target,measure=false):Promise<Snapshot>{
    return this.call("get_window_state",{...target,...snapshotOptions,include_screenshot:measure});
  }
  async steps(target:Target,steps:object[],foreground=false):Promise<Snapshot>{
    const batch=await this.call("run_steps",{...target,delivery_mode:foreground?"foreground":"background",foreground_fallback:false,
      steps,observe:snapshotOptions});
    if(!batch.ok && Array.isArray(batch.steps) &&
       batch.steps.some((s:{code?:string})=>s?.code==="target_focus_unconfirmed"))throw Error("host_focus_unconfirmed");
    if(!batch.ok || !batch.observation?.ok)throw Error("host_action_unconfirmed");
    return batch.observation.state;
  }
}
