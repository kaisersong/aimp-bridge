// A route is a preflight decision for one recipient. Never send bytes from a probe.
const routes = ["local", "lan", "tailscale", "r2"] as const;
export type Route = typeof routes[number];
const policies = {
  auto: routes,
  "private-only": ["local", "lan", "tailscale"],
  "lan-only": ["local", "lan"],
  "cloud-only": ["r2"],
  disabled: [],
} satisfies Record<string, readonly Route[]>;
export type Policy = keyof typeof policies;
export function isPolicy(value: unknown): value is Policy {
  return typeof value === "string" && Object.hasOwn(policies, value);
}

const labels = { local: "本机", lan: "局域网", tailscale: "Tailscale", r2: "R2" };
const paths = new Map([
  ["direct", "直连"], ["peer-relay", "节点中继"], ["derp", "DERP 中继"], ["unknown", "底层路径未知"],
]);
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

// Only adapter-classified connectivity failures can cause automatic fallback.
// An explicit rejection, bad packet or unknown remote code never enables a new path.
const transient = new Map<string, [Route | "*", string]>([
  ["not_local", ["local", "收件方不在本机"]],
  ["lan_not_found", ["lan", "未发现接收端"]],
  ["tailscale_unavailable", ["tailscale", "无法确认可用的节点和接口"]],
  ["tailscale_stopped", ["tailscale", "本机服务未运行"]],
  ["peer_not_found", ["tailscale", "未找到已绑定的对端节点"]],
  ["timeout", ["*", "连接超时"]],
  ["unreachable", ["*", "网络不可达"]],
  ["unavailable", ["*", "通道不可用"]],
  ["refused", ["*", "连接被拒绝"]],
  ["handshake_timeout", ["*", "已连接，握手超时"]],
]);
const stops = new Map([
  ["auth_unavailable", "无法核实文件授权，请检查 AiMP 服务连接"],
  ["denied", "访问被拒绝，请核对文件授权及访问策略"],
  ["expired", "共享授权已过期，请重新确认共享"],
  ["identity_mismatch", "设备身份不匹配，请核对已登记设备"],
  ["integrity_failed", "完整性校验失败，请核对文件版本和设备签名"],
  ["unsupported", "接收端未声明文件接收能力，请检查 Bridge 版本"],
  ["unconfigured", "服务未配置，请检查传输配置"],
  ["quota", "存储配额不足，请检查可用空间"],
  ["unknown", "无法确认连接安全性或错误原因，请检查本机诊断记录"],
]);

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

export async function plan({ rules, authorize, probe, budgets }: {
  rules: readonly Policy[];
  authorize: Check<string>;
  probe: Check<Observation>;
  budgets?: Partial<Record<Route | "auth", number>>;
}): Promise<RoutePlan> {
  const attempts: Attempt[] = [];
  function result(status: RoutePlan["status"], reason: string, detail: string,
    route: Route | null = null, path: string | null = null): RoutePlan {
    const history = attempts.filter(a => a.code !== "not_local" && a.code !== "ready")
      .map(a => labels[a.route] + (a.route === "lan" || a.route === "local" ? "" : " ") + a.detail);
    return { status, reason, route, path, attempts, message: [...history, detail].join("。") };
  }

  // Array.from also rejects holes in a partially populated policy list.
  const constraints = Array.isArray(rules) ? Array.from(rules) : [];
  if (!constraints.length || !constraints.every(isPolicy)) {
    return result("blocked", "invalid_policy", "传输策略缺失或无法识别，已停止选路。");
  }
  const allowed = routes.filter(route => constraints.every(policy => {
    const choices: readonly Route[] = policies[policy];
    return choices.includes(route);
  }));
  if (!allowed.length) {
    return result("blocked", "no_route_allowed", "文件传输已禁用或双方策略没有共同路径。");
  }

  const limits = { ...defaults, ...budgets };
  if (Object.values(limits).some(ms => !Number.isInteger(ms) || ms < 1 || ms > 2_147_483_647)) {
    return result("blocked", "invalid_budget", "连接超时配置无效，请检查等待时间。");
  }
  for (const route of allowed) {
    const start = performance.now();
    const record = (stage: Attempt["stage"], code: string, detail: string) => {
      attempts.push({ route, stage, code, detail, elapsedMs: Math.round(performance.now() - start) });
    };
    // A timeout during the permission check blocks the entire send, even if the
    // next transport is configured and reachable.
    const auth = await bounded(authorize, route, limits.auth, "auth_unavailable").catch(() => "auth_unavailable");
    if (auth !== "allowed") {
      const reason = stops.has(auth) ? auth : "auth_unavailable";
      record("authorize", reason, stops.get(reason)!);
      return result("blocked", reason, "授权检查未通过，已停止选路。");
    }

    const observation = await bounded<Observation>(probe, route, limits[route], { code: "timeout" })
      .catch(() => null);
    const code = observation?.code ?? "unknown";
    if (code === "ready") {
      const observed = observation?.path;
      const path = route === "tailscale" ? (observed && paths.has(observed) ? observed : "unknown") : null;
      const label = labels[route] + (path ? "（" + paths.get(path) + "）" : "");
      const fallback = attempts.some(a => a.code !== "not_local");
      record("probe", code, "通道可用");
      return result("ready", fallback ? "fallback" : "preferred",
        (fallback ? "计划改用" : "计划使用") + (path || route === "r2" ? " " : "") + label
        + (route === "r2" ? " 暂存。" : "传输。"), route, path);
    }
    const retry = transient.get(code);
    if (retry && (retry[0] === "*" || retry[0] === route)) {
      record("probe", code, retry[1]);
      continue;
    }
    const reason = stops.has(code) ? code : "unknown";
    record("probe", reason, stops.get(reason)!);
    return result("blocked", reason, "已停止，不再换路。");
  }

  const checks = [
    allowed.includes("lan") && "接收端 Bridge",
    allowed.includes("tailscale") && "Tailscale 访问规则",
    allowed.includes("r2") && "R2 连接",
  ].filter(Boolean).join("、");
  const restriction = allowed.includes("r2") ? "" : "当前策略禁止使用 R2。";
  return result("unreachable", "paths_exhausted", restriction + "没有可用通道。请检查" + checks + "。");
}
