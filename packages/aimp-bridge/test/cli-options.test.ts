import {it,expect} from "vitest";
import {parseArgs,messageMode,mcpProfile} from "../src/cli-options.ts";

it("keeps positions, flags and missing values distinct, without serializing their contents",()=>{
  const unusual="汉字\n测试\0\ud800";
  const {flags,positional}=parseArgs(["send","peer","--body",unusual,"--wait","--timeout","6"]);
  expect(positional).toEqual(["peer"]);
  expect(flags).toEqual({body:unusual,wait:"true",timeout:"6"});
  expect(messageMode(flags,1)).toBe("tracked");
  expect(parseArgs(["friend-invite","--share","A","--share","B"]).flags.share).toBe("B");
  expect(parseArgs(["mcp","--no-ws",""]).positional).toEqual([""]);
  expect(parseArgs([]).cmd).toBe("help");
});

it("refuses repeated or inherited arguments in protected commands",()=>{
  for(const command of ["joint","mcp","send","wait","wake","hook","rules","service","permissions","device-email","collab","attachments"]) {
    for(const args of [["--data-dir","x","--data-dir","y"],["--"],["--constructor"],["--__proto__"]]){
      expect(()=>parseArgs([command,...args])).toThrow("参数不可重复");
    }
  }
  expect(Object.getPrototypeOf(parseArgs(["help","--__proto__","ignored"]).flags)).toBeNull();
});

it("selects only one outbound path, separating observation from sending",()=>{
  expect(messageMode({},2)).toBe("direct");
  expect(messageMode({"reply-to":"id"},2)).toBe("linked");
  expect(messageMode({"track-reply":"true"},2)).toBe("tracked");
  expect(messageMode({"read-only":"false"},0)).toBe("read_only");
  expect(messageMode({timeout:"0"},1,true)).toBe("wait");
  for(const input of [{act:"approve"},{timeout:"2"},{wait:"false"},{wait:"true",timeout:"-1"},{extra:"x"}] as Record<string,string>[]){
    expect(messageMode(input,2)).toBe("invalid");
  }
  expect(messageMode({to:"A",body:"text"},1)).toBe("invalid");
});

it("keeps local session modes isolated from HTTP and per-server URL overrides",()=>{
  expect(mcpProfile({},0)).toBe("stdio");
  expect(mcpProfile({transport:"http"},0)).toBe("http");
  for(const [key,value] of [["desktop","workbuddy"],["files","true"],["joint","id"]] as const){
    const opts={[key]:value,"read-only":"true"};
    expect(mcpProfile(opts,0)).toBe(key);
    for(const extra of [{transport:"http"},{relay:"example"},{port:"0"}] as Record<string,string>[]){
      expect(()=>mcpProfile({...opts,...extra},0)).toThrow(/local stdio/);
    }
  }
  expect(()=>mcpProfile({"read-only=false":"true"},0)).toThrow("--read-only");
});
