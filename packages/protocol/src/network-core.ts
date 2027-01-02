import {networkModule,signatures} from "#aimp-network-wasm";

// Synchronous ABI only. No imports, callbacks, secrets in globals or
// references to guest memory are exposed to the caller.
type Input = string | Uint8Array | number | bigint;
type Float = { real: number };
// Keep both host signatures and runtime checks derived from the guest.
// u/l = u32/u64, f = explicit f64, s = byte slice, > = output buffer.
type Calls=typeof signatures;
type TextCall={ [K in keyof Calls]: Calls[K] extends `${string}>` ? K : never }[keyof Calls];
type NumberCall=Exclude<keyof Calls,TextCall>;
type Lane={u:number;l:bigint;f:Float;s:string|Uint8Array};
type Inputs<S extends string>=S extends `${infer H extends keyof Lane}${infer R}` ? [Lane[H],...Inputs<R>] : [];
const layouts:Readonly<Record<string,string>>=signatures;
type ABI = WebAssembly.Exports & {
  memory: WebAssembly.Memory;
  __wasm_call_ctors?: () => void;
  aimp_abi(): number;
  blood_alloc(length:number,alignment:number): number;
};
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8",{fatal:true,ignoreBOM:true});
const limit = 1024 * 1024;

// Only short, pure operations reuse an instance. The build asserts that
// the sole mutable global is the LLVM stack pointer. Take the slot out of
// circulation before entering, even if an input getter re-enters JS. Restore
// *all* memory (including heap, allocator and stack) on success. A trap,
// resizing or failed decode discards the instance. Bodies, directories,
// cookie headers and unbounded input always use separate guests.
const shortCalls=new Set([
  "command_current","login_poll","prompt_mode","owner_mail_step","device_mail_result",
  "group_record","invite_time","invite_view","group_draft","direct_check","document_step","envelope_header","inline_meta","group_wake","group_invite",
  "event_sequence","event_keep","event_resume","event_subscriber","event_window",
  "inbox_identity","inbox_trust","enrollment_current","sync_message",
  "mcp_act","inbox_limit","wait_time","reply_plan","reply_fields","reply_access","reply_reference",
  "mcp_inbox","mcp_outbound","mcp_contacts","mcp_resource",
  "mcp_session","mcp_method","mcp_visible","mcp_call",
  "socket_class","file_onlink","file_egress","file_endpoint","file_listen","file_request",
  "sealed_object","offer_key","offer_window",
  "file_frame","file_channel","file_pinned","file_io_error",
  "consent_tier","consent_applied",
  "file_journal","file_revision","file_current","file_pin","file_origin","file_pair","file_permission","file_http","file_mail_error","file_mail_state","file_mail_route","file_mail_copy",
  "file_routes","file_binding","file_batch","file_alternate","file_result","file_failure",
  "file_signature","file_record","file_tool","file_prepare","file_recover",
  "file_command","file_exit","file_plan","file_cursor","file_walk","file_policy","file_step","file_ip","file_lan","file_tail","file_media","file_card","object_failure",
  "exchange_effect","exchange_binding","exchange_control","control_layout","exchange_phase","exchange_step","exchange_restore","exchange_retry","control_error","control_retry",
  "inbound_name","file_hash","attach_row","attach_policy","attach_formats","attach_edges","attach_next","attach_gaps",
  "packet_name","collab_window","device_auth","device_selector","link_input","link_metadata","link_conflict",
  "joint_window","joint_id","joint_limit","joint_current","joint_phase","joint_progress","turn_chunk","turn_budget","turn_progress","webhook_address","webhook_response","codex_event",
  "hook_ticket","hook_tool","hook_answer","hook_inbox","hook_claim","hook_action","hook_admit","hook_progress",
  "service_route","service_slots","service_delivery","service_start","service_authority","service_send","service_evidence",
  "rule_current","rule_admit","rule_change","rule_proof","rule_source",
  "receiver_policy","service_unit","service_prepare","service_commit","service_bootstrap","service_journal",
  "service_live","service_receiver","service_record","service_term","service_window","service_retry","service_submission","service_install",
  "muse_lookup","muse_diagnostic","muse_scope","muse_observe","muse_gate","muse_rest",
  "desktop_copies","desktop_bounds","desktop_pane",
  "desktop_frame","desktop_editor","desktop_seek","desktop_prior",
  "host_tick","host_console","muse_mount","host_mesh","host_node","host_observation","host_peer","host_row","host_idle","host_column","host_history",
  "device_start","device_view","link_poll","link_reply","sign_in","sign_up","oauth_return",
  "friend_target","friend_connect","friend_batch","friend_applied",
  "friend_order","friend_side","friend_lower","friend_window","friend_transition","contact_view","turn_paused","agent_page","agent_presence",
  "profile_source","account_match",
  "mail_replay","direct_admission","direct_devices","authorized_turn","request_limit","request_refusal",
  "direct_limit","direct_failure","sender_grant","pending_peer","direct_shape",
  "direct_sender","direct_peer","direct_tier","direct_device","direct_effect","direct_read",
  "wait_index","wait_binding","wait_start","wait_submit",
  "wait_claim","wait_refresh","wait_match","wait_inbox","wait_plan","wait_receiver",
  "outgoing","task_failure","receipt_code","ack_count","client_read","client_error","wait_rejected",
  "match_reply","mail_id","reconfirm","check_receipt","receipt_pause","receipt_binding",
  "registration","safe_redirect","device_claim","credentials","session","socket_frame","socket_inbox","socket_retry","mail_context","enrollment_limit",
  "target_lookup","target_kind","target_choice",
  "group_audience","group_overview","group_commit","group_run","group_generation","group_fresh","group_guard","group_sync","group_snapshot","group_cursor","group_page","group_queue","group_limit","group_setting","group_profile","group_access","group_post","group_budget","group_member",
  "group_range","fanout_retry","recipient_retry","fanout_settle","fanout_source","fanout_effect","group_grant",
  "web_script","home_values","web_slot","web_part","web_html_lang","web_edition","web_invite",

  "wire_id","host_relation",
  "mail_limit","sender_rate","delivery","mail_admission","turn_limit","turn_result",
  "http_window","http_current","http_transition","http_lifetime","http_fence",
  "group_cached","group_advance","group_epoch","group_index","group_replay","group_visibility",
  "group_membership","group_pin","group_denial","group_http","group_page_start",
  "roster_pin","group_binding","group_representation","install_read","group_sender","group_ingress","group_local_budget",
  "address_parts","address_uri","same_owner","address_status","label","tier","speech","inbound","clock","group_id","group_name","mention",
  "approval","inline_size","inline_length","material_context","wake_event","route",
]);
function createGuest(module:WebAssembly.Module):ABI {
  const engine = new WebAssembly.Instance(module).exports as ABI;
  engine.__wasm_call_ctors?.();
  if(engine.aimp_abi()!==1)throw Error("blood_abi_mismatch");
  return engine;
}

function warmGuest(module:WebAssembly.Module){
  const engine=createGuest(module);
  const memory=new Uint8Array(engine.memory.buffer);
  return {engine,memory,pristine:memory.slice()};
}
const ready=new WeakMap<WebAssembly.Module,ReturnType<typeof warmGuest>>();
// file_walk consumes at most eight short, sanitized route observations.
// Results may contain the same fixed guidance as the CLI. No file data.
const shortOutput=new Map([["home_values",512],["web_script",256],["inbound_name",256],["file_walk",4096]]);
function invoke(name:string,inputs:(Input|Float)[],capacity:number,binary=false):number|string|Uint8Array<ArrayBuffer> {
  const module=networkModule(name);
  const keysOnly=name==="jcs_order" && binary && inputs[0] instanceof Uint8Array && inputs[0].length<=1024;
  if (!keysOnly && (!shortCalls.has(name) || capacity>(shortOutput.get(name)??128) || inputs.some(v=>
      typeof v==="string" ? v.length>1024 : v instanceof Uint8Array))) {
    return dispatch(createGuest(module),name,inputs,capacity,binary);
  }
  const slot=ready.get(module)??warmGuest(module);
  ready.delete(module);
  let success=false;
  try {
    const result=dispatch(slot.engine,name,inputs,capacity,binary);
    success=true;
    return result;
  } finally {
    if(success && slot.engine.memory.buffer===slot.memory.buffer) {
      slot.memory.set(slot.pristine);
      ready.set(module,slot);
    } else {
      new Uint8Array(slot.engine.memory.buffer).fill(0);
    }
  }
}

function dispatch(engine:ABI,name:string,inputs:(Input|Float)[],capacity:number,binary=false):number|string|Uint8Array<ArrayBuffer> {
  const fn = engine["aimp_"+name];
  if(typeof fn!=="function")throw Error("blood_missing_export");
  const layout=layouts[name];
  if(typeof layout!=="string" || layout.endsWith(">")!==!!capacity ||
    layout.length!==inputs.length+Number(!!capacity))throw Error("blood_signature_mismatch");
  const args:(number|bigint)[]=[];
  let total=0;
  const alloc=(n:number)=>{
    const p=engine.blood_alloc(Math.max(n,1),16)>>>0;
    if(!p || p+n>engine.memory.buffer.byteLength)throw Error("blood_memory_limit");
    return p;
  };
  let lane=0;
  for(const item of inputs){
    const code=layout[lane++];
    if(code==="u" && typeof item==="number"){
      if(!Number.isInteger(item)||item<0||item>0xffffffff)throw RangeError("blood_integer_out_of_range");
      args.push(item);
    }else if(code==="l" && typeof item==="bigint"){
      if(item<0n||item>0xffffffffffffffffn)throw RangeError("blood_integer_out_of_range");
      args.push(item);
    }else if(code==="f" && item!==null && typeof item==="object" && "real" in item){
      const value=item.real;
      if(typeof value!=="number")throw Error("blood_signature_mismatch");
      args.push(value);
    }else if(code==="s" && (typeof item==="string" || item instanceof Uint8Array)){
      if(item.length>limit-total)throw RangeError("blood_input_too_large");
      const bytes=typeof item==="string"?encoder.encode(item):item;
      if((total+=bytes.length)>limit)throw RangeError("blood_input_too_large");
      const p=alloc(bytes.length);
      new Uint8Array(engine.memory.buffer,p,bytes.length).set(bytes);
      args.push(p,bytes.length);
    }else throw Error("blood_signature_mismatch");
  }
  const out=capacity?alloc(capacity):0;
  if(capacity)args.push(out,capacity);
  if(fn.length!==args.length)throw Error("blood_signature_mismatch");
  const result=fn(...args)>>>0;
  if(!capacity)return result;
  if(!result||result>capacity)throw Error("blood_invalid_output");
  const bytes=new Uint8Array(engine.memory.buffer,out,result);
  return binary ? bytes.slice() : decoder.decode(bytes);
}

// Always short-lived: a claim can contain a device code, and neither its
// argument nor the resulting byte view may survive in a shared Wasm heap.
export function bloodSessionBytes(kind:number,first:string,second="",third="",fourth="",last=""){
  const args=[first,second,third,fourth,last];
  const capacity=Math.min(limit,64+3*args.reduce((n,s)=>n+s.length,0));
  return dispatch(createGuest(networkModule("signing_data")),"signing_data",[kind,...args],capacity,true) as Uint8Array<ArrayBuffer>;
}

// Explicit f64 lanes preserve fractional, negative and invalid platform dates.
export function bloodReal(real:number):Float { return {real}; }
export function bloodNumber<K extends NumberCall>(name:K,...args:Inputs<Calls[K]>):number {
  return invoke(name,args,0) as number;
}
function outputLimit(name:string){return name==="contacts"?4*limit:limit;}
export function bloodText<K extends TextCall>(name:K,capacity:number,...args:Inputs<Calls[K]>):string {
  if(!Number.isSafeInteger(capacity)||capacity<1||capacity>outputLimit(name))throw RangeError("blood_invalid_output_size");
  return invoke(name,args,capacity) as string;
}

// Date.parse is the platform calendar parser. The guest owns skew, TTL,
// replay and error precedence. Milliseconds use f64 to preserve JS ranges.
export function bloodClock(mode:"direct"|"replay"|"group",sent:number,expires:number,now:number,
  future:number,bound:number):number {
  const kind=["direct","replay","group"].indexOf(mode);
  return invoke("clock",[kind,...[sent,expires,now,future,bound].map(real=>({real}))],0) as number;
}

// Scalar encoding is ECMAScript's job. Send just member names, not the
// values, using code units so TextEncoder cannot substitute unpaired halves.
export function orderedMembers(keys:string[]):string[] {
  if (keys.length<2) return keys;
  let size=4*keys.length;
  for (const key of keys) size+=2*key.length;
  if(size<=limit)return orderFrame(keys,0,size);
  return orderLarge(keys,size);
}

function orderFrame(keys:string[],start:number,size:number):string[] {
  if(keys.length<2)return keys;
  const bytes=new Uint8Array(size), input=new DataView(bytes.buffer);
  let offset=0;
  for (const key of keys) {
    input.setUint32(offset,2*(key.length-start));
    offset+=4;
    for (let i=start;i<key.length;i++,offset+=2) input.setUint16(offset,key.charCodeAt(i));
  }
  const indices=invoke("jcs_order",[bytes],4*keys.length,true) as Uint8Array;
  if (indices.length!==keys.length*4) throw Error("blood_invalid_order");
  const order=new DataView(indices.buffer,indices.byteOffset,indices.byteLength);
  return keys.map((_,i)=>keys[order.getUint32(i*4)]!);
}

// A wire document always fits above. For larger SDK inputs, partition
// by *equal* prefixes only. The Blood sorter determines every ordering,
// including prefix order, terminators and half-surrogates. Adjacent
// small buckets share a frame, so a wide dictionary need not cross the
// Wasm boundary once per distinct first character.
function orderLarge(keys:string[],size:number):string[] {
  type Part={rows:string[];start:number;bytes:number};
  const stack:Part[]=[{rows:keys,start:0,bytes:size}];
  const result:string[]=[];
  while(stack.length){
    const {rows,start,bytes}=stack.pop()!;
    if(bytes<=limit || rows.length===1){
      const ordered=bytes===0?rows:orderFrame(rows,start,bytes);
      for(const key of ordered)result.push(key);
      continue;
    }
    const width=bloodNumber("jcs_width",rows.length);
    if(!width)throw Error("blood_invalid_order");
    const groups=new Map<string,Part>();
    for(const key of rows){
      const prefix=key.slice(start,start+width);
      let part=groups.get(prefix);
      if(!part){
        part={rows:[],start,bytes:0};
        groups.set(prefix,part);
      }
      part.rows.push(key);
      part.bytes+=4+2*(key.length-start);
    }
    const prefixes=orderedMembers([...groups.keys()]);
    const pieces:Part[]=[];
    let page:Part|undefined;
    for(const prefix of prefixes){
      const part=groups.get(prefix)!;
      if(part.bytes>limit || prefix.length<width){
        page=undefined;
        // A short prefix is the whole remaining key. All copies are equal.
        part.bytes=prefix.length<width?0:part.bytes-2*width*part.rows.length;
        part.start+=width;
        pieces.push(part);
      }else{
        if(!page || page.bytes+part.bytes>limit){
          page={rows:[],bytes:0,start};
          pieces.push(page);
        }
        page.bytes+=part.bytes;
        for(const key of part.rows)page.rows.push(key);
      }
    }
    for(let i=pieces.length-1;i>=0;i--)stack.push(pieces[i]!);
  }
  return result;
}
