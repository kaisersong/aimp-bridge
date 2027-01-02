import { beforeEach, describe, expect, it, vi } from "vitest";
import { listenAddresses, selectEndpoint } from "../src/file-network.ts";

const os = vi.hoisted(() => ({
  platform: vi.fn(), networkInterfaces: vi.fn(), existsSync: vi.fn(),
  exec: vi.fn<(path: string, args: string[], forceCli?: string) => string>(),
}));
vi.mock("node:os", () => ({ platform: os.platform, networkInterfaces: os.networkInterfaces }));
vi.mock("node:fs", () => ({ existsSync: os.existsSync }));
vi.mock("node:child_process", () => ({
  execFile(path: string, args: string[], opts: { env?: NodeJS.ProcessEnv }, cb: (err: Error | null, out?: string) => void) {
    try { cb(null, os.exec(path, args, opts.env?.TAILSCALE_BE_CLI)); } catch { cb(Error("unavailable")); }
  },
}));

const addr = (address: string, prefix: number, internal = false) =>
  ({ address, cidr: address + "/" + prefix, internal });
const interfaces = {
  en0: [addr("10.20.1.12", 24)],
  en4: [addr("198.18.0.1", 16)],
  utun2: [addr("192.168.2.1", 24)],
  utun8: [addr("100.80.0.1", 32), addr("fd7a:115c:a1e0::1", 48)],
  lo0: [addr("127.0.0.1", 8, true)],
  bridge0: [addr("172.18.0.1", 16)],
};
const self = { TailscaleIPs: ["100.80.0.1", "fd7a:115c:a1e0::1"] };
const peer = { TailscaleIPs: ["100.80.0.2", "fd7a:115c:a1e0::2"], Relay: "region" };
const running = { BackendState: "Running", TUN: true, Self: self, Peer: { peer } };
const probe = (route: "lan" | "tailscale", destination: string) =>
  selectEndpoint(route, destination, new AbortController().signal);

function mac(status: unknown = running, iface?: string, flags = "UP,DONE") {
  os.exec.mockImplementation((path, args) => {
    if (path === "/usr/sbin/networksetup") return "Device: en0\nDevice: en4\nDevice: bridge0\n";
    if (path === "/sbin/route") {
      const address = args.at(-1)!;
      const dev = iface ?? (address.startsWith("10.") ? "en0" : "utun8");
      return "  interface: " + dev + "\n  flags: <" + flags + ">\n";
    }
    if (args[0] === "status") return JSON.stringify(status);
    throw Error("unexpected operation");
  });
}

beforeEach(() => {
  vi.resetAllMocks();
  os.platform.mockReturnValue("darwin");
  os.networkInterfaces.mockReturnValue(interfaces);
  os.existsSync.mockReturnValue(true);
  mac();
});

describe("physical LAN", () => {
  it("listens only on private hardware and tailnet addresses present in the OS", async () => {
    expect(await listenAddresses()).toEqual({ lan: ["10.20.1.12"], tailscale: self.TailscaleIPs });
    expect(await probe("lan", "10.20.1.22")).toEqual({
      code: "ready", host: "10.20.1.22", localAddress: "10.20.1.12",
    });
    os.existsSync.mockReturnValue(false);
    expect(await listenAddresses()).toEqual({ lan: ["10.20.1.12"], tailscale: [] });
  });

  it("rejects VPN, virtual NICs, self, directed broadcast, gateway-only peers and unsafe input", async () => {
    for (const target of ["192.168.2.22", "172.18.0.2", "10.20.1.12", "10.20.1.0", "10.20.1.255",
      "10.20.2.1", "198.18.1.1", "100.80.0.2", "127.0.0.1", "public.example", "fe80::1%en0",
      "0x7f000001", "10.20.1.99:9999", "https://127.0.0.1", "10.20.1.22';echo bad"]) {
      expect(await probe("lan", target)).toEqual({ code: "lan_not_found" });
    }
    expect(os.exec.mock.calls.every(([path]) => path === "/usr/sbin/networksetup")).toBe(true);
  });

  it("honours a more specific tunnel route and refuses gateways, blackholes, or errors", async () => {
    for (const [iface, flags] of [["utun2","UP"], ["en0","UP,GATEWAY"], ["en0","UP,BLACKHOLE"], ["en0","REJECT"]]) {
      mac(running, iface, flags);
      expect(await probe("lan", "10.20.1.44")).toEqual({ code: "lan_not_found" });
    }
    os.exec.mockImplementation(() => { throw Error("route query failed"); });
    expect(await probe("lan", "10.20.1.44")).toEqual({ code: "lan_not_found" });
  });

  it("requires an actual device and checks route and preferred source under Linux", async () => {
    os.platform.mockReturnValue("linux");
    os.existsSync.mockImplementation(path => ["/sys/class/net/en0/device", "/usr/sbin/ip"].includes(path));
    os.exec.mockReturnValue(JSON.stringify([{ dev: "en0", prefsrc: "10.20.1.12" }]));
    expect(await probe("lan", "10.20.1.32")).toMatchObject({ code: "ready" });
    for (const route of [{ dev: "en0", gateway: "10.20.1.1" }, { dev: "en0", prefsrc: "10.20.1.10" }, { dev: "tun0" }]) {
      os.exec.mockReturnValue(JSON.stringify([route]));
      expect(await probe("lan", "10.20.1.32")).toMatchObject({ code: "lan_not_found" });
    }
  });

  it("uses one Windows OS route/adapter check and never passes an untrusted string to PowerShell", async () => {
    os.platform.mockReturnValue("win32");
    os.networkInterfaces.mockReturnValue({ WLAN: interfaces.en0, Tailscale: interfaces.utun8 });
    os.exec.mockImplementation((path, args) => {
      if (path.endsWith("tailscale.exe")) return JSON.stringify(running);
      const command = args.at(-1)!;
      if (command.includes("100.80.0.2")) return "100.80.0.1\r\n";
      if (command.includes("Find-NetRoute")) return "10.20.1.12\r\n";
      return "WLAN\r\n";
    });
    for (const route of ["lan", "tailscale"] as const) {
      expect((await probe(route, "100.80.0.2';echo bad")).code).not.toBe("ready");
    }
    expect(os.exec).not.toHaveBeenCalled();
    expect(await probe("lan", "10.20.1.22")).toMatchObject({ code: "ready" });
    expect(os.exec).toHaveBeenCalledTimes(1);
    expect(os.exec.mock.calls[0]![1].at(-1)).toContain("Get-NetAdapter -Physical");
    expect(os.exec.mock.calls[0]![1].at(-1)).toContain("NextHop -eq '0.0.0.0'");
    expect(await probe("tailscale", "100.80.0.2")).toMatchObject({ code: "ready" });
    expect(await listenAddresses()).toEqual({ lan: ["10.20.1.12"], tailscale: self.TailscaleIPs });
  });
});

describe("tailnet selection", () => {
  it("forces CLI mode for both macOS app probes without changing other commands or the parent", async () => {
    const cli = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
    const initial = process.env.TAILSCALE_BE_CLI;
    expect((await listenAddresses()).tailscale).toEqual(self.TailscaleIPs);
    expect(await probe("tailscale", "100.80.0.2")).toMatchObject({ code: "ready" });
    const calls = os.exec.mock.calls;
    expect(calls.filter(([path]) => path === cli).map(([,args,flag]) => [args,flag])).toEqual([
      [["status", "--json"], "1"], [["status", "--json"], "1"],
    ]);
    expect(calls.filter(([path]) => path !== cli).every(([, ,flag]) => flag === undefined)).toBe(true);
    expect(process.env.TAILSCALE_BE_CLI).toBe(initial);
  });

  it("selects only bound nodes and normalizes numeric IPv6 addresses", async () => {
    expect(await probe("tailscale", "FD7A:115C:A1E0:0:0:0:0:2")).toEqual({
      code: "ready", host: "fd7a:115c:a1e0::2", localAddress: "fd7a:115c:a1e0::1", path: "unknown",
    });
    for (const host of ["100.80.0.3", "100.80.0.1", "10.20.1.2", "tailscale.example", "127.0.0.1", "::1"]) {
      expect(await probe("tailscale", host)).toEqual({ code: "peer_not_found" });
    }
    for (const Peer of [{ a: peer, b: peer }, { a: { ...peer, InNetworkMap: false } }]) {
      mac({ ...running, Peer });
      expect(await probe("tailscale", "100.80.0.2")).toEqual({ code: "peer_not_found" });
    }
    mac(running, "en0");
    expect(await probe("tailscale", "100.80.0.2")).toEqual({ code: "tailscale_unavailable" });
  });

  it("distinguishes observed active paths from a node's idle DERP home region", async () => {
    for (const [fields, path] of [
      [{ Active: false, CurAddr: "endpoint" }, "unknown"], [{ Active: true }, "derp"],
      [{ Active: true, PeerRelay: "relay" }, "peer-relay"], [{ Active: true, CurAddr: "endpoint" }, "direct"],
    ] as const) {
      mac({ ...running, Peer: { a: { ...peer, ...fields } } });
      expect(await probe("tailscale", "100.80.0.2")).toMatchObject({ code: "ready", path });
    }
  });

  it("fails closed if stopped, CLI missing, OS binding missing, unavailable, or aborted", async () => {
    mac({ BackendState: "Stopped" });
    expect(await probe("tailscale", "100.80.0.2")).toEqual({ code: "tailscale_stopped" });
    for (const data of [{ ...running, TUN: false }, { ...running, Self: {} }, {}, { ...running, Peer: undefined }]) {
      mac(data);
      expect(await probe("tailscale", "100.80.0.2")).toEqual({ code: "tailscale_unavailable" });
    }
    os.existsSync.mockReturnValue(false);
    expect(await probe("tailscale", "100.80.0.2")).toEqual({ code: "tailscale_unavailable" });
    os.exec.mockClear();
    expect((await selectEndpoint("tailscale", "100.80.0.2", AbortSignal.abort())).code).not.toBe("ready");
    expect(os.exec).not.toHaveBeenCalled();
  });
});

it("does not enumerate an excluded interface class",async()=>{
  expect(await listenAddresses(2)).toEqual({lan:["10.20.1.12"],tailscale:[]});
  expect(os.exec.mock.calls.map(([p])=>p)).toEqual(["/usr/sbin/networksetup"]);
  os.exec.mockClear();
  expect(await listenAddresses(4)).toEqual({lan:[],tailscale:self.TailscaleIPs});
  expect(os.exec.mock.calls.map(([,argv])=>argv)).toEqual([["status","--json"]]);
});
it.each(["blackhole","prohibit","unreachable","local","multicast"])("refuses a non-unicast Linux route tagged %s",async type=>{
  os.platform.mockReturnValue("linux");
  os.exec.mockReturnValue(JSON.stringify([{type,dev:"en0",prefsrc:"10.20.1.12"}]));
  expect(await probe("lan","10.20.1.32")).toEqual({code:"lan_not_found"});
});
it("does not select an ambiguous address on two local interfaces",async()=>{
  os.networkInterfaces.mockReturnValue({...interfaces,utun10:interfaces.utun8});
  expect(await probe("tailscale","100.80.0.2")).toEqual({code:"tailscale_unavailable"});
  expect((await listenAddresses()).tailscale).toEqual([]);
});
it("rejects malformed local prefixes and local network or broadcast addresses",async()=>{
  for(const address of ["10.20.1.0","10.20.1.255"]){
    os.networkInterfaces.mockReturnValue({en0:[addr(address,24)]});
    expect(await probe("lan","10.20.1.20")).toEqual({code:"lan_not_found"});
  }
  for(const cidr of ["10.20.1.12/+24","10.20.1.12/24/x","10.20.4.1/24"]){
    os.networkInterfaces.mockReturnValue({en0:[{address:"10.20.1.12",internal:false,cidr}]});
    expect(await probe("lan","10.20.1.20")).toEqual({code:"lan_not_found"});
  }
});
