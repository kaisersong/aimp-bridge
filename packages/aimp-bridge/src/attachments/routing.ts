import {bloodNumber} from "@aimp-relay/protocol";
import {check,edges,formats,pathBit,permittedEdges,routeMask,routes,slots,type Edge,type Grid,type Route,type Slot} from "./contract.js";

// The adapter only probes the next eligible edge. A thrown refusal or
// ambiguous transport result propagates immediately. A negative probe alone
// authorizes a transition to the next ranked transport.
export async function selectPaths(g:Grid,me:Slot,probe:(edge:Edge)=>Promise<boolean>){
  const selected:Edge[]=[];
  if(!formats(g,me).length)return selected;
  const mask=permittedEdges(g);
  for(const to of slots){
    let tried=0,reachable=0;
    for(;;){
      const next=bloodNumber("attach_next",mask,slots.indexOf(me),slots.indexOf(to),tried,reachable,Number(g.mode!=="auto"));
      if(next===4)break;
      const route=routes[next-1];
      check(route,"no_shared_route");
      const bit=1<<(next-1);
      check(!(tried & bit),"invalid_route_plan");
      const edge={from:me,to,route};
      tried|=bit;
      if(await probe(edge)){
        reachable|=bit;
        selected.push(edge);
      }
    }
  }
  return selected;
}

export function uncoveredPaths(g:Grid,paths?:Edge[]){
  if(!paths)return [];
  const selected=paths.reduce((mask,e)=>mask|pathBit(e),0);
  const gaps=bloodNumber("attach_gaps",permittedEdges(g),selected,Number(g.mode==="verify"));
  return edges(g).filter(e=>(gaps & pathBit(e))!==0);
}

export function agreePaths(g:Grid,decisions:Partial<Record<Slot,Edge[]>>,me:Slot,permitted:Route[],hasCard:(edge:Edge)=>boolean){
  const all=edges(g);
  let cards=0;
  for(const e of all){
    if((e.from===me || e.to===me) && permitted.includes(e.route) && hasCard(e))cards|=pathBit(e);
  }
  const input=JSON.stringify(decisions);
  check(input && input.length<=8192,"invalid_route_plan");
  const mask=bloodNumber("attach_agree",input,permittedEdges(g),slots.indexOf(me),routeMask(permitted),cards,
    Number(g.mode==="verify"),routeMask(g.routes));
  check(mask<0x10000000,["invalid_route_plan","unauthorized_route","invalid_route_count",
    "requested_route_unavailable"][(mask>>>28)-1]??"invalid_route_plan");
  return all.filter(e=>(mask & pathBit(e))!==0);
}
