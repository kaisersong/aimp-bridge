// Optional host integration. Not invoked by the CLI, MCP, or package install.
// Call from an authorized local detector only after "hook pending" succeeds.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join } from "node:path";

const unit = "aimp-native-inbox.service";
const hash = data => createHash("sha256").update(data).digest("hex");
function check(ok) {
  if (!ok) throw new Error("external_receiver_guard_failed");
}

function owned(path, directory = false) {
  const st = lstatSync(path);
  check(isAbsolute(path) && realpathSync(path) === path && st.uid === process.getuid() &&
    !(st.mode & 0o022) && (directory ? st.isDirectory() : st.isFile() && st.nlink === 1));
}

function authorized({ directory, profile, from, receiver, pins }) {
  owned(directory, true);
  check(isAbsolute(profile) && realpathSync(profile) === profile);
  const read = name => {
    const path = join(profile, name);
    owned(path);
    return JSON.parse(readFileSync(path, "utf8"));
  };
  const policy = read("service.json");
  const book = read("automation-rules.json");
  const now = Date.now();
  check(policy.address === receiver && policy.startup === "external" && !policy.disabled &&
    policy.from === "" && policy.dist === "" && Date.parse(policy.since) <= now &&
    Date.parse(policy.until) > now && policy.revision && hash(policy.revision) === pins.policy);
  check(book.revision === policy.revision && book.address === receiver &&
    Array.isArray(book.rules) && book.rules.length === 1);
  const [rule] = book.rules;
  check(rule.enabled === true && rule.target === "hook" && rule.from === from && from !== receiver &&
    (rule.ownerLink === "same-account" || /^[a-f0-9]{32}$/.test(rule.ownerLink)));
}

function verifyFiles({ directory, pins }) {
  for (const [name, digest] of [[unit, pins.unit], ["bridge-receive", pins.launcher],
    [pins.native ? "aimp-bridge" : "node_modules/aimp-bridge/dist/cli.js", pins.native ?? pins.cli]]) {
    const path = join(directory, name);
    owned(path);
    check(hash(readFileSync(path)) === digest);
  }
}

function systemctl(args) {
  check(process.platform === "linux");
  const root = process.getuid() === 0;
  const env = { PATH: "/usr/bin:/bin", LC_ALL: "C" };
  if (!root && process.env.XDG_RUNTIME_DIR) env.XDG_RUNTIME_DIR = process.env.XDG_RUNTIME_DIR;
  return execFileSync("/usr/bin/systemctl",
    [root ? "--system" : "--user", "--no-pager", "--no-ask-password", ...args],
    { timeout: 3500, maxBuffer: 8192, encoding: "utf8", env, stdio: ["ignore","pipe","pipe"] });
}

// Never install boot links, override a unit, start a stopped unit, reset a
// failure, or restart a running receiver. Only repair a missing registration.
// One local supervisor must serialize checks for this dedicated profile.
export function recoverExternalReceiver(config, control = systemctl) {
  if (config.dryRun !== false) return "skipped";
  const path = join(config.directory, unit);
  const inspect = () => {
    const props = ["Id","LoadState","ActiveState","SubState","FragmentPath","DropInPaths","MainPID","NeedDaemonReload","UnitFileState"];
    const text = control(["show", unit, "--property=" + props.join(",")]);
    const row = Object.fromEntries(text.trimEnd().split("\n").map(s => {
      const i = s.indexOf("=");
      return [s.slice(0,i), s.slice(i + 1)];
    }));
    check(props.every(k => Object.hasOwn(row,k)) && row.Id === unit &&
      row.DropInPaths === "" && row.NeedDaemonReload === "no");
    return row;
  };
  const vacant = row => row.ActiveState === "inactive" && row.SubState === "dead" && row.MainPID === "0";
  const ours = row => row.LoadState === "loaded" && realpathSync(row.FragmentPath) === path;
  authorized(config);
  const prior = inspect();
  if (prior.LoadState !== "not-found") {
    check(ours(prior));
    return prior.ActiveState === "active" && prior.SubState === "running" && Number(prior.MainPID) > 1
      ? "running" : "managed";
  }
  check(vacant(prior) && !prior.FragmentPath && !prior.UnitFileState);
  verifyFiles(config);
  control(["--runtime", "link", path]);
  const linked = inspect();
  check(ours(linked) && vacant(linked) && linked.UnitFileState === "linked-runtime");
  authorized(config);
  verifyFiles(config);
  control(["--no-block", "start", unit]);
  return "requested";
}
