import assert from "node:assert/strict";

// The logical interface lives in the Blood declarations. A slice occupies
// two i32 lanes. Matching WebAssembly arity alone would let two numbers
// replace a slice, or an input buffer replace a mutable output buffer.
export function declarations(sources, names) {
  const types=new Map([["u32","u"],["u64","l"],["f64","f"],["[u8]","s"]]);
  const all=new Map();
  for(const code of sources){
    for(const [,name,args] of code.matchAll(/^@export\("aimp_(\w+)"\) pub fn aimp_\1\(([^)]*)\) -> u32 \{/gm)){
      assert(!all.has(name),"duplicate ABI declaration: "+name);
      const parts=args.trim()?args.split(","):[];
      const signature=parts.map((token,i)=>{
        const entry=/^(mut )?[a-z_0-9]+:\s*(u32|u64|f64|\[u8\])$/.exec(token.trim());
        assert(entry,"unsupported argument in "+name+": "+token);
        if(!entry[1])return types.get(entry[2]);
        assert(entry[2]==="[u8]" && i===parts.length-1,"unexpected output in "+name);
        return ">";
      }).join("");
      all.set(name,signature);
    }
  }
  assert.deepEqual([...all.keys()].sort(),[...names].sort(),"incomplete Blood signature table");
  return all;
}

// Check physical types as well as the logical binding. The module has no
// imports. Its function indices directly index the function section.
// Accept only the pinned compiler's flat function types and u32 results.
function sectionReader(bytes){
  let pos=0;
  function take(n){
    assert(n>=0 && pos+n<=bytes.length,"invalid WebAssembly section size");
    pos+=n;
    return bytes.subarray(pos-n,pos);
  }
  function byte(){return take(1)[0];}
  function uint(){
    let n=0;
    for(let shift=0;shift<=28;shift+=7){
      const v=byte();
      assert(shift<28 || v<16,"invalid WebAssembly unsigned integer");
      n+=(v&127)*2**shift;
      if(v<128)return n;
    }
    assert.fail("unterminated unsigned integer");
  }
  function list(read){
    const count=uint();
    assert(count<=bytes.length-pos,"invalid WebAssembly vector size");
    return Array.from({length:count},()=>read());
  }
  return {take,byte,uint,list,done:()=>pos===bytes.length};
}

export function hostSignatures(bytes,names,declared,profile="runtime") {
  const r=sectionReader(bytes);
  assert.equal(r.take(8).toString("hex"),"0061736d01000000");
  const sections=new Map();
  while(!r.done()){
    const id=r.byte(), body=r.take(r.uint());
    if(id===0)continue;
    assert(!sections.has(id),"duplicate WebAssembly section");
    sections.set(id,body);
  }
  // Only the compiler's stack pointer can be mutable. The shared runtime
  // uses a 128 KiB stack. Native conformance uses the default 1 MiB stack,
  // and the finite decisions compile without any globals.
  const globals={runtime:"017f01418080080b",native:"017f01418080c0000b",decisions:undefined};
  assert(Object.hasOwn(globals,profile),"unknown ABI profile");
  assert.equal(sections.get(6)?.toString("hex"),globals[profile],"unexpected mutable state");
  function read(id,entry){
    const data=sectionReader(sections.get(id));
    const values=data.list(()=>entry(data));
    assert(data.done(),"unexpected bytes in WebAssembly section "+id);
    return values;
  }
  const types=read(1,s=>{
    assert.equal(s.byte(),0x60);
    return {inputs:s.list(s.byte),outputs:s.list(s.byte)};
  });
  const functions=read(3,s=>s.uint());
  const exported=new Map(read(7,s=>{
    const name=s.take(s.uint()).toString("utf8");
    return [name,{kind:s.byte(),index:s.uint()}];
  }));
  const lanes={s:[127,127],">":[127,127],u:[127],l:[126],f:[124]};
  const signatures=Object.fromEntries([...names].sort().map(symbol=>{
    const name=symbol.slice("aimp_".length), entry=exported.get(symbol), logical=declared.get(name);
    assert.equal(entry?.kind,0,"missing Wasm function "+symbol);
    assert.equal(typeof logical,"string","missing Blood signature "+name);
    const inputs=[...logical].flatMap(code=>lanes[code]);
    assert.deepEqual(types[functions[entry.index]],{inputs,outputs:[127]},"Wasm signature mismatch: "+name);
    return [name,logical];
  }));
  return "// Generated from checked Blood declarations and WebAssembly types. Do not edit.\n"+
    "export const signatures=Object.freeze("+JSON.stringify(signatures,null,2)+" as const);\n";
}
