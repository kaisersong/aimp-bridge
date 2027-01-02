import { bloodNumber, bloodText } from "@aimp-relay/protocol";

// A route is a preflight decision for one recipient. Never send bytes from a probe.
const routes = ["local", "lan", "tailscale", "r2"] as const;
export type Route = typeof routes[number];
const policies = ["auto","private-only","lan-only","cloud-only","disabled"] as const;
export type Policy = (typeof policies)[number];
export function isPolicy(value: unknown): value is Policy {
  return typeof value === "string" && value.length <= 16 && bloodNumber("file_policy",value) < 16;
}

export function routeIndex(value?: Route) {
  if(value===undefined)return routes.length;
  const index=routes.indexOf(value);
  return index<0 ? routes.length+1 : index;
}
export function routeMask(mine:Policy, peer:Policy, only?:Route, effect?:Route) {
  return isPolicy(mine) && isPolicy(peer)
    ? bloodNumber("file_routes",mine,peer,routeIndex(only),routeIndex(effect)) : 16;
}
export function permits(policy:Policy, route:Route) {
  const mask=routeMask(policy,policy,route);
  return route!==undefined && mask>0 && mask<16;
}

const defaults = { local: 500, lan: 1500, tailscale: 5000, r2: 3000, auth: 2000 };

export type Observation = { code: string; path?: string };
type Check<T> = (route: Route, signal: AbortSignal) => Promise<T>;
export type Attempt = {
  route: Route;
  stage: "authorize" | "probe";
  code: string;
  detail: string;
  elapsedMs: number;
};
export type RoutePlan = {
  status: "ready" | "blocked" | "unreachable";
  reason: string;
  route: Route | null;
  path: string | null;
  attempts: Attempt[];
  message: string;
};

type Request = {effect:"authorize"|"probe";route:Route};
type Event = Request & {code:string;path?:string;elapsed:number};
const token=(raw:unknown)=>typeof raw==="string"&&/^[a-z_-]{1,64}$/.test(raw)?raw:"";

// Resolve the deadline before notifying the adapter. Late connections cannot win
// the race even if an adapter resolves synchronously from its abort handler.
async function bounded<T>(check: Check<T>, route: Route, ms: number, timeout: T): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<T>(resolve => {
    timer = setTimeout(() => {
      resolve(timeout);
      controller.abort();
    }, ms);
  });
  try {
    return await Promise.race([check(route, controller.signal), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

export async function plan({ rules, authorize, probe, budgets, only }: {
  only?: Route;
  rules: readonly Policy[];
  authorize: Check<string>;
  probe: Check<Observation>;
  budgets?: Partial<Record<Route | "auth", number>>;
}): Promise<RoutePlan> {
  const limits = { ...defaults, ...budgets };
  const constraints = Array.isArray(rules) ? Array.from(rules,r=>typeof r==="string" && r.length<=16?r:null) : [];
  const frame = JSON.stringify({rules:constraints,scope:routeIndex(only),limits:Object.values(limits).map(v=>typeof v==="number"?v:null)});
  const mask = Buffer.byteLength(frame) <= 1024*1024 ? bloodNumber("file_plan",frame) : 16;

  // One authorization and at most one probe per candidate. Blood replays
  // the bounded observations and returns either the next effect or a final
  // response. Only sanitized codes cross the boundary, never adapter errors.
  const events:Event[]=[];
  let start=0;
  let cursor=bloodNumber("file_cursor",mask,0,"");
  while(cursor){
    const route=routes[(cursor-1)>>>1];
    const effect=cursor%2?"authorize":"probe";
    if(events.length>=8 || !route)throw Error("invalid_route_plan");
    if(effect==="authorize"){
      start=performance.now();
      const code=await bounded(authorize,route,limits.auth,"auth_unavailable").catch(()=>"auth_unavailable");
      events.push({route,effect,code:token(code),elapsed:Math.round(performance.now()-start)});
    }else{
      const seen=await bounded<Observation>(probe,route,limits[route],{code:"timeout"}).catch(()=>null);
      events.push({route,effect,code:token(seen?.code),path:token(seen?.path),elapsed:Math.round(performance.now()-start)});
    }
    cursor=bloodNumber("file_cursor",mask,cursor,events.at(-1)!.code);
  }
  const result=JSON.parse(bloodText("file_walk",4096,mask,JSON.stringify({events}))) as Request|RoutePlan;
  if("effect" in result)throw Error("invalid_route_plan");
  return result;
}
