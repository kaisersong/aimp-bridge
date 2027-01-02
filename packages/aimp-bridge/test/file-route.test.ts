import { expect, it, vi } from "vitest";
import { isPolicy, plan, type Observation, type Policy, type Route } from "../src/file-route.ts";

const allow = async () => "allowed";
const ready = { code: "ready" };
const routes: Route[] = ["local", "lan", "tailscale", "r2"];
const policies: Record<Policy, Route[]> = {
  auto: routes, "private-only": ["local", "lan", "tailscale"], "lan-only": ["local", "lan"],
  "cloud-only": ["r2"], disabled: [],
};

function inspect(observed: Partial<Record<Route, Observation>>, rules: Policy[] = ["auto"]) {
  return plan({
    rules, authorize: allow,
    probe: async route => observed[route] ?? { code: route === "local" ? "not_local" : "unreachable" },
  });
}

it("takes the policy intersection, rechecks before every probe and never touches a disallowed route", async () => {
  const names = Object.keys(policies) as Policy[];
  for (const a of names) for (const b of names) {
    const order = policies[a].filter(r => policies[b].includes(r));
    for (let mask = 0; mask < 16; mask++) {
      const available = routes.filter((_, i) => mask & (1 << i));
      const calls: string[] = [];
      const result = await plan({
        rules: [a,b],
        authorize: async route => { calls.push("auth." + route); return "allowed"; },
        probe: async route => {
          calls.push("probe." + route);
          return available.includes(route) ? ready : { code: "unavailable" };
        },
      });
      const n = order.findIndex(route => available.includes(route));
      const expected = n === -1 ? order : order.slice(0, n + 1);
      expect(calls).toEqual(expected.flatMap(route => ["auth." + route, "probe." + route]));
      expect(result.route).toBe(order[n] ?? null);
      expect(result.attempts.map(attempt => attempt.route)).toEqual(expected);
      expect(result.status).toBe(!order.length ? "blocked" : n < 0 ? "unreachable" : "ready");
    }
  }
});

it("rejects malformed, missing, sparse and prototype policies before connecting", async () => {
  for (const value of [null, "", false, "Auto", "toString", "__proto__", "constructor", ["auto"]]) {
    expect(isPolicy(value)).toBe(false);
  }
  const authorize = vi.fn(allow);
  const probe = vi.fn(async () => ready);
  for (const rules of [[], ["lan-only", "missing"], new Array(1), undefined, "auto"]) {
    const result = await plan({ rules: rules as Policy[], authorize, probe });
    expect(result).toMatchObject({ status: "blocked", reason: "invalid_policy", route: null, attempts: [] });
  }
  for (const lan of [0, -1, NaN, Infinity, 2 ** 31]) {
    const result = await plan({ rules: ["auto"], authorize, probe, budgets: { lan } });
    expect(result.reason).toBe("invalid_budget");
  }
  expect(authorize).not.toHaveBeenCalled();
  expect(probe).not.toHaveBeenCalled();
});

it("treats Tailscale direct and relay paths as usable, preserving unknown when the path cannot be confirmed", async () => {
  for (const [path, value, label] of [
    ["direct", "direct", "直连"], ["peer-relay", "peer-relay", "节点中继"], ["derp", "derp", "DERP 中继"],
    [undefined, "unknown", "底层路径未知"], ["secret", "unknown", "底层路径未知"],
  ] as const) {
    const result = await inspect({ lan: { code: "timeout" }, tailscale: { code: "ready", path }, r2: ready });
    expect(result).toMatchObject({ status: "ready", route: "tailscale", reason: "fallback", path: value });
    expect(result.message).toBe("局域网连接超时。计划改用 Tailscale（" + label + "）传输。");
    expect(result.attempts).toHaveLength(3);
    expect(JSON.stringify(result)).not.toContain("secret");
  }
  expect(await inspect({ lan: ready })).toMatchObject({ route: "lan", reason: "preferred", path: null });
});

it("allows route-specific discovery failures to fall back only from the applicable channel", async () => {
  for (const code of ["tailscale_unavailable", "tailscale_stopped", "peer_not_found"]) {
    const result = await inspect({ lan: { code: "lan_not_found" }, tailscale: { code }, r2: ready });
    expect(result).toMatchObject({ status: "ready", route: "r2", reason: "fallback", path: null });
    expect(result.message).toMatch(/局域网未发现接收端。Tailscale .+。计划改用 R2 暂存。/);
    expect(result.message).not.toMatch(/已上传|未上传|已发送/);
    expect(await inspect({ lan: { code }, tailscale: ready })).toMatchObject({ status: "blocked", reason: "unknown" });
  }
});

it("reports all observed failures and actionable advice without guessing a device is offline", async () => {
  const failures = { lan: { code: "refused" }, tailscale: { code: "handshake_timeout" } };
  const result = await inspect(failures);
  expect(result).toMatchObject({ status: "unreachable", route: null, reason: "paths_exhausted" });
  expect(result.message).toBe("局域网连接被拒绝。Tailscale 已连接，握手超时。R2 网络不可达。没有可用通道。请检查接收端 Bridge、Tailscale 访问规则、R2 连接。");
  const restricted = await inspect(failures, ["private-only"]);
  expect(restricted.message).toContain("当前策略禁止使用 R2。没有可用通道");
  expect(restricted.message).not.toMatch(/已上传|未上传|离线|R2 连接/);
  expect(restricted.attempts.every(a => a.stage === "probe" && a.elapsedMs >= 0)).toBe(true);
});

it("does not switch routes on revocation or when authority is unknown, including during R2 fallback", async () => {
  for (const auth of ["denied", "expired", "auth_unavailable", "timeout", "private-url", "exception"]) {
    const result = await plan({
      rules: ["auto"],
      authorize: async route => {
        if (route !== "r2") return "allowed";
        if (auth === "exception") throw new Error("private-url");
        return auth;
      },
      probe: async route => route === "r2" ? ready : { code: "unavailable" },
    });
    expect(result).toMatchObject({ status: "blocked", route: null });
    expect(result.attempts.at(-1)).toMatchObject({ stage: "authorize", route: "r2",
      code: ["denied", "expired"].includes(auth) ? auth : "auth_unavailable" });
    expect(JSON.stringify(result)).not.toContain("private-url");
  }
});

it("blocks on unsupported recipients, security failures, unclassified exceptions and unknown codes", async () => {
  for (const code of ["unsupported", "identity_mismatch", "denied", "integrity_failed", "quota",
    "expired", "unconfigured", "rolled_back", "secret-url", "exception"]) {
    const result = await plan({
      rules: ["auto"], authorize: allow,
      probe: async route => {
        if (route === "local") return { code: "not_local" };
        if (route !== "lan") return ready;
        if (code === "exception") throw Error("secret-url");
        return { code };
      },
    });
    expect(result.status).toBe("blocked");
    expect(result.attempts.map(a => a.route)).toEqual(["local", "lan"]);
    expect(result.message).toContain("不再换路");
    expect(JSON.stringify(result)).not.toContain("secret-url");
  }
});

it("cancels stalled probes, ignores late success and fails closed on stalled authorization", async () => {
  vi.useFakeTimers();
  try {
    const cancelled: Route[] = [];
    const hang = <T>(route: Route, signal: AbortSignal, late: T) => new Promise<T>(resolve => {
      signal.addEventListener("abort", () => { cancelled.push(route); resolve(late); }, { once: true });
    });
    const pending = plan({
      rules: ["auto"], authorize: allow,
      probe: async (route, signal) => route === "r2" ? ready : hang(route, signal, ready),
    });
    await vi.advanceTimersByTimeAsync(7000);
    const result = await pending;
    expect(result).toMatchObject({ status: "ready", route: "r2", reason: "fallback" });
    expect(result.message).toContain("局域网连接超时。Tailscale 连接超时。计划改用 R2");
    expect(cancelled).toEqual(["local", "lan", "tailscale"]);
    const probe = vi.fn(async () => ready);
    const stalled = plan({
      rules: ["cloud-only"], budgets: { auth: 15 }, probe,
      authorize: (route, signal) => hang(route, signal, "allowed"),
    });
    await vi.advanceTimersByTimeAsync(15);
    expect(await stalled).toMatchObject({ status: "blocked", reason: "auth_unavailable", route: null });
    expect(probe).not.toHaveBeenCalled();
    expect(cancelled.at(-1)).toBe("r2");
    expect(vi.getTimerCount()).toBe(0);
  } finally {
    vi.useRealTimers();
  }
});

it.each(["lan","tailscale","r2"] as const)("checks only the scoped policy transport %s",async only=>{
  const calls:string[]=[];
  const choice=await plan({rules:["auto"],only,
    authorize:async r=>{calls.push(r);return "allowed"},
    probe:async r=>({code:r===only?"ready":"denied"})});
  expect(calls).toEqual([only]);
  expect(choice).toMatchObject({route:only,status:"ready",reason:"preferred"});
});
it("rejects a conflicting scoped policy before either effect",async()=>{
  const calls:string[]=[];
  const choice=await plan({rules:["private-only","auto"],only:"r2",
    authorize:async r=>{calls.push(r);return "allowed"},probe:async()=>({code:"ready"})});
  expect(choice.reason).toBe("no_route_allowed");
  expect(calls).toEqual([]);
});
