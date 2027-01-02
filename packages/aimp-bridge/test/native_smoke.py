#!/usr/bin/env python3
"""Exercise a deployed executable without Node, npm, network access or a real profile."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def run(binary, version):
    binary = Path(binary).resolve(strict=True)
    with TemporaryDirectory(prefix="bridge empty ") as tmp:
        profile = Path(tmp).resolve() / "测试 profile"
        env = {k: os.environ[k] for k in ("TMP", "TEMP", "SystemRoot", "WINDIR") if k in os.environ}
        env.update(PATH="", HOME=tmp, USERPROFILE=tmp, AIMP_BRIDGE_DATA_DIR=str(profile), LANG="en_US.UTF-8")

        def invoke(*args, stdin="", code=0):
            result = subprocess.run([binary, *args], input=stdin.encode(), capture_output=True,
                                    cwd=tmp, env=env, timeout=20)
            assert result.returncode == code, (args, result.returncode, result.stderr[:150])
            return result.stdout.decode().strip()

        def parsed(*args, **kwargs):
            return json.loads(invoke(*args, **kwargs))

        assert invoke("--version") == invoke("-v") == version
        assert parsed("capabilities", "--json")["reply_tracking_v1"] is True
        native = parsed("native-path", "--json")
        assert native["version"] == version and native["available"] and binary.samefile(native["path"])
        assert not profile.exists()
        probe = parsed("preflight", "missing", "--flow", "proposal-return", "--json", code=2)
        assert probe["proposal_round_trip"] is False and probe["automation"] == "unknown"

        def mcp(flags, requests, malformed=False):
            data = '{"bad":\n' if malformed else ""
            for i, (name, params) in enumerate(requests, 1):
                data += json.dumps(dict(jsonrpc="2.0", method=name, id=i, params=params)) + "\n"
            rows = invoke("mcp", "--no-ws", "--data-dir", str(profile), *flags, stdin=data)
            return {r["id"]: r for r in map(json.loads, rows.splitlines())}

        catalog = ("tools/list", {})
        rows = mcp(["--read-only"], [("initialize", {}), catalog,
            ("tools/call", {"name": "aimp_send", "arguments": {"to": "x", "body": "do not send"}}),
            ("ping", {})], malformed=True)
        assert rows[None]["error"]["code"] == -32700
        assert rows[1]["result"]["serverInfo"]["version"] == version
        assert rows[3]["error"]["message"] == "read_only_mode" and rows[4]["result"] == {}
        names = lambda r: {t["name"] for t in r["result"]["tools"]}
        assert names(rows[2]) == {"aimp_inbox", "aimp_status", "aimp_list_contacts"}
        assert names(mcp([], [catalog])[1]) == names(rows[2]) | {"aimp_send"}
        assert names(mcp(["--files"], [catalog])[1]) == {
            "aimp_file_preflight", "aimp_file_send", "aimp_file_status", "aimp_file_fetch"}
        assert parsed("service", "status", "--data-dir", str(profile))["state"] == "absent"
        args = ("init", "--data-dir", str(profile))
        first = parsed(*args)
        key = profile / "keys" / "device.key.json"
        assert first["keyFingerprint"].startswith("SHA256:") and set(first) == {"status", "dataDir", "keyFingerprint"}
        if os.name != "nt":
            assert key.stat().st_mode & 0o077 == 0
            root = Path(tmp).resolve()
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)
            assert parsed("init", "--data-dir", str(alias / profile.name))["keyFingerprint"] == first["keyFingerprint"]
            sentinel = root / "unrelated"
            sentinel.write_bytes(b"private")
            for kind in ("symlink", "hardlink"):
                invalid = root / kind
                invalid.mkdir(mode=0o700)
                db = invalid / "reply-index.sqlite"
                if kind == "symlink":
                    db.symlink_to(sentinel)
                else:
                    os.link(sentinel, db)
                invoke("init", "--data-dir", str(invalid), code=1)
                assert sentinel.read_bytes() == b"private"
        with ThreadPoolExecutor(max_workers=4) as workers:
            assert all(r == first for r in workers.map(lambda _: parsed(*args), range(8)))
        original = key.read_bytes()
        invoke("wait", "invalid", "--timeout", "0", "--data-dir", str(profile), code=1)
        invoke("mcp", "--joint", "bad", "--no-ws", "--data-dir", str(profile), code=1)
        assert key.read_bytes() == original and not (profile / "config.json").exists()
    print("Native smoke passed", version, sys.platform, "PATH empty")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("native_smoke.py BINARY [VERSION]")
    run(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else
        json.loads((Path(__file__).resolve().parents[1] / "package.json").read_text())["version"])
