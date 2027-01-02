import {expect,it} from "vitest";
import {apiPath,apiPaths,apiPrefix,bloodText} from "../src/index.ts";

it("accepts only the public endpoint table shared by callers and the Blood router",()=>{
  expect(Object.isFrozen(apiPaths)).toBe(true);
  expect(Object.keys(apiPaths)).toHaveLength(70);
  expect(apiPaths.friendStatus).toBe("/aimp/v1/friends/invites/status");
  expect(bloodText("route",64,"GET",apiPaths.friendStatus)).toBe("friend.status");
  expect(bloodText("route",64,"POST",apiPaths.friendStatus)).toBe("missing");
  for(const [key,path] of Object.entries(apiPaths)){
    expect(path,key).toMatch(/^\/aimp\/v1\/[a-z-]+(\/(:id|[a-z-]+))*$/);
    expect(path.split(":id").length).toBeLessThanOrEqual(2);
  }
  expect(apiPaths.friends).toBe("/aimp/v1/friends");
  expect(apiPaths.messageAck).toBe("/aimp/v1/messages/pending/ack");
  expect(apiPrefix("resolve")).toBe("/aimp/v1/directory/resolve/");
  expect(apiPrefix("messageStatus")).toBe("/aimp/v1/messages/");
});

it("encodes a value exactly once and classifies the original path before decoding it",()=>{
  const component="甲/ui?to=b#c&x=$&%2f";
  const path=apiPath("messageStatus",component);
  expect(path).toBe("/aimp/v1/messages/%E7%94%B2%2Fui%3Fto%3Db%23c%26x%3D%24%26%252f/status");
  expect(bloodText("route",64,"GET",path)).toBe("message.status");
  expect(bloodText("route",64,"GET",apiPath("inboxConnect","agent@acct.test"))).toBe("inbox.ws");
  expect(bloodText("route",64,"POST",apiPath("groupSend","grp_"+"a".repeat(32)))).toBe("group.send");
  expect(bloodText("route",64,"GET",apiPath("groupSend","grp_"+"a".repeat(32)))).toBe("group.pull");
  for(const value of ["",".",".."])expect(()=>apiPath("friendRemove",value)).toThrow("invalid_route_parameter");
  // @ts-expect-error A static path cannot receive an identifier.
  expect(()=>apiPath("friends","example")).toThrow("invalid_route_parameter");
});
