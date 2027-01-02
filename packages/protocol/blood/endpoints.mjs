import assert from "node:assert/strict";

// Only fixed ASCII path segments and a single optional parameter may
// reach generated client code. No executable text comes from a path.
export function endpoints(catalog,router){
  const paths=Object.create(null),pairs=new Set();
  const pointer=catalog.blood_alloc(192,16);
  const decoder=new TextDecoder("utf-8",{fatal:true});
  function route(method,path){
    const input=value=>{
      const data=new TextEncoder().encode(value);
      const p=router.blood_alloc(data.length,16);
      new Uint8Array(router.memory.buffer,p,data.length).set(data);
      return [p,data.length];
    };
    const out=router.blood_alloc(64,16);
    const size=router.aimp_route(...input(method),...input(path),out,64);
    assert(size>0 && size<=64);
    return decoder.decode(new Uint8Array(router.memory.buffer,out,size));
  }
  // Use only the public declarations. Do not instantiate the production
  // module in browser builds or add the catalog to the production bundle.
  for(let i=0;i<=128;++i){
    const length=catalog.aimp_endpoint(i,pointer,192);
    if(!length){
      assert(i>0 && Object.keys(paths).length===i);
      return Object.freeze(paths);
    }
    assert(length>0 && length<=192);
    const row=decoder.decode(new Uint8Array(catalog.memory.buffer,pointer,length));
    const [name,verbs,target,path,...rest]=row.split(" ");
    assert(!rest.length && /^[a-z][a-zA-Z]+$/.test(name) && !Object.hasOwn(paths,name),row);
    assert(/^[a-z_]+\.[a-z_]+$/.test(target),row);
    assert(/^\/aimp\/v1(?:\/[a-z][a-z-]*)+(?:\/:id(?:\/[a-z][a-z-]*)*)?$/.test(path),row);
    for(const method of verbs.split(",")){
      const pair=method+" "+path;
      assert(["GET","POST","DELETE","PUT","PATCH"].includes(method) && !pairs.has(pair),pair);
      pairs.add(pair);
      if(router)assert.equal(route(method,path.replace(":id","example")),target,"inconsistent route "+pair);
    }
    paths[name]=path;
  }
  assert.fail("unterminated endpoint catalog");
}
