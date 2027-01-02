#!/usr/bin/env python3
"""Assemble native downloads and verify the contents of an npm release."""
import argparse
import gzip
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import zipfile

sys.dont_write_bytecode = True
from build import BASE, COMPILER, PKG, PROTOCOL
from deps import TARGETS

DIST = PKG / "dist"
META = json.loads((PKG / "package.json").read_text())
VERSION = META["version"]
EPOCH = 1798761600


def check(ok, why):
    if not ok:
        raise SystemExit(why)


def digest(file):
    return sha256(file.read_bytes()).hexdigest()


def source_digest():
    files = [PROTOCOL / "decisions.blood", PKG / "package.json"]
    for d in (PROTOCOL / "network", PROTOCOL / "client", BASE.parent / "local"):
        files.extend(d.glob("*.blood"))
    for d in (BASE, PKG / "bin"):
        files.extend(f for f in d.iterdir() if f.suffix in (
            ".blood", ".c", ".h", ".py", ".sh", ".ps1", ".cmd"))
    return sha256("".join(f"{p.relative_to(PKG.parent)} {digest(p)}\n" for p in sorted(files)).encode()).hexdigest()


def binary(target):
    return DIST / "native" / target / ("aimp-bridge.exe" if target.startswith("windows-") else "aimp-bridge")


def validate(file, target):
    check(file.is_file() and not file.is_symlink() and os.access(file, os.X_OK), f"Missing {target}")
    b = file.read_bytes()
    arch64 = target.endswith("-arm64")
    if target.startswith("macos-"):
        magic, cpu = struct.unpack_from("<II", b)
        check(magic == 0xfeedfacf and cpu == (0x100000c if arch64 else 0x1000007), target)
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", file], check=True)
    elif target.startswith("windows-"):
        offset = struct.unpack_from("<I", b, 60)[0]
        sig, cpu = struct.unpack_from("<IH", b, offset)
        check(b[:2] == b"MZ" and sig == 0x4550 and cpu == (0xaa64 if arch64 else 0x8664), target)
    else:
        check(b[:6] == b"\x7fELF\x02\x01" and
              struct.unpack_from("<H", b, 18)[0] == (183 if arch64 else 62), target)
    for marker in (b"/Users/", b"/private/tmp/", b"/var/folders/", b"node.exe", b"node_modules/",
                   b"/usr/bin/node", b"blood-host.mjs", b"dist/cli.js"):
        check(marker not in b, f"Unexpected build or runtime reference: {marker!r} in {target}")
    return sha256(b).hexdigest()


def notices(sdk):
    pieces = ["SQLite 3.53.4 (public domain, https://sqlite.org/copyright.html)\n"]
    for name, path in [
        ("utf8proc 2.12.0", "utf8proc/LICENSE.md"),
        ("OpenSSL 3.5.10", "openssl/LICENSE.txt"),
        ("curl 8.24.0", "curl/COPYING"),
        ("LLVM-MinGW 20261215", "llvm/LICENSE.TXT"),
        ("Zig 0.16.0", "zig/LICENSE"),
    ]:
        pieces.append(f"----- {name} -----\n\n" + (sdk / path).read_text().strip() + "\n")
    for name in ("LICENSE", "UNICODE-LICENSE.txt", "THIRD-PARTY-NOTICES.md"):
        pieces.append(f"----- Blood {name} -----\n\n" + (BASE.parent / name).read_text().strip() + "\n")
    (DIST / "NATIVE-NOTICES.txt").write_text("\n".join(pieces))


def stage():
    sdk = Path(os.environ["BRIDGE_SDK"]).resolve()
    env = dict(os.environ, BRIDGE_SDK=str(sdk), WIN_SDK=str(sdk), CURL_SRC=str(sdk / "curl"),
               SQLITE_SRC=str(sdk / "sqlite"), SOURCE_DATE_EPOCH=str(EPOCH), BLOOD_CPU="generic",
               ZIG_GLOBAL_CACHE_DIR=str(sdk / "zig-cache"), ZIG_LOCAL_CACHE_DIR=str(sdk / "local"))
    key = source_digest()
    DIST.mkdir(exist_ok=True)
    (DIST / "native.json").unlink(missing_ok=True)
    subprocess.run([sys.executable, BASE / "build.py", "--test"], check=True, env=env)
    for target in TARGETS:
        file = binary(target)
        print(f"Building {target}", flush=True)
        subprocess.run([sys.executable, BASE / "build.py", "--target", target, "-o", file], check=True, env=env)
        if target.startswith("macos-"):
            subprocess.run(["/usr/bin/codesign", "--force", "-s", "-", "--timestamp=none",
                            "--identifier", "space.aimp.bridge", file], check=True)
        validate(file, target)
    notices(sdk)
    shutil.copyfile(BASE / "dispatch.cmd", DIST / "aimp-bridge.cmd")
    (DIST / "aimp-bridge.cmd").chmod(0o755)
    check(key == source_digest(), "Sources changed during build")
    manifest = {
        "version": VERSION, "compiler": COMPILER, "sources": key,
        "binaries": {t: digest(binary(t)) for t in TARGETS},
        "notices": digest(DIST / "NATIVE-NOTICES.txt")
    }
    (DIST / "native.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    subprocess.run([sys.executable, PKG / "test/native_smoke.py", binary("macos-arm64")], check=True)


def verify(npm=False):
    check((DIST / "native.json").is_file(), "Run the native release build before packing")
    doc = json.loads((DIST / "native.json").read_text())
    check(doc == {"version": VERSION, "compiler": COMPILER, "sources": source_digest(),
                  "binaries": {t: validate(binary(t), t) for t in TARGETS},
                  "notices": digest(DIST / "NATIVE-NOTICES.txt")}, "Stale or modified native release")
    entries = {p for p in (DIST / "native").rglob("*") if not p.is_dir() or p.is_symlink()}
    check(entries == {binary(t) for t in TARGETS}, "Unexpected artifact in native distribution")
    check(digest(BASE / "dispatch.cmd") == digest(DIST / "aimp-bridge.cmd"), "Wrong npm entry")
    if npm:
        check((DIST / "index.js").is_file(), "Build the optional SDK before staging an npm release")
        check(not META.get("dependencies") and not META.get("engines") and
              set(META["bin"].values()) == {"./dist/aimp-bridge.cmd"}, "Unexpected npm runtime requirements")
    print("Native release verified", VERSION, file=sys.stderr)


def archives(out):
    out.mkdir(parents=True, exist_ok=True)
    sums = []
    for target in TARGETS:
        windows = target.startswith("windows-")
        name = f"aimp-bridge-{VERSION}-{target}" + (".zip" if windows else ".tar.gz")
        file = out / name
        paths = [(binary(target), binary(target).name), (PKG / "LICENSE", "LICENSE"),
                 (BASE / "USAGE.md", "README.md"), (DIST / "NATIVE-NOTICES.txt", "NATIVE-NOTICES.txt")]
        if windows:
            with zipfile.ZipFile(file, "w") as archive:
                for p, leaf in paths:
                    entry = zipfile.ZipInfo(leaf, (2027, 1, 1, 0, 0, 0))
                    entry.create_system = 3
                    entry.external_attr = (0o100755 if p == binary(target) else 0o100644) << 16
                    archive.writestr(entry, p.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        else:
            with gzip.GzipFile(filename=str(file), mode="wb", mtime=EPOCH) as gz, \
                 tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as archive:
                for p, leaf in paths:
                    entry = tarfile.TarInfo(leaf)
                    entry.size, entry.mtime = p.stat().st_size, EPOCH
                    entry.mode = 0o755 if p == binary(target) else 0o644
                    archive.addfile(entry, io.BytesIO(p.read_bytes()))
        sums.append(f"{digest(file)}  {name}\n")
    shutil.copyfile(DIST / "native.json", out / "native.json")
    sums.append(f"{digest(out / 'native.json')}  native.json\n")
    (out / "SHA256SUMS").write_text("".join(sums))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", action="store_true", help="rebuild all native targets")
    parser.add_argument("--verify", action="store_true", help="require a complete npm package")
    parser.add_argument("--archives", type=Path, help="destination for standalone downloads")
    args = parser.parse_args()
    if args.stage:
        stage()
    verify(args.verify)
    if args.archives:
        archives(args.archives)
