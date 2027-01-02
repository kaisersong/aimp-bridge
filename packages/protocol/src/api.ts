import { apiPaths } from "./api.generated.ts";
export { apiPaths };

type VariablePath={
  [K in keyof typeof apiPaths]:(typeof apiPaths)[K] extends `${string}/:id${string}`?K:never
}[keyof typeof apiPaths];

/** Substitute one component, preserving the exact escaped path to sign. */
export function apiPath(key:VariablePath,value:string):string {
  const pattern=apiPaths[key];
  if(typeof pattern!=="string" || !pattern.includes("/:id") || typeof value!=="string" ||
     !value || value==="." || value==="..")throw Error("invalid_route_parameter");
  return pattern.replace(":id",()=>encodeURIComponent(value));
}

/** Used only after the raw path has been classified by the Blood router. */
export function apiPrefix(key:VariablePath):string {
  const path=apiPaths[key];
  const at=path.indexOf(":id");
  if(at<1)throw Error("invalid_route_template");
  return path.slice(0,at);
}
