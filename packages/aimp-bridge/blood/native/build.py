#!/usr/bin/env python3
"""Build the native client offline. No JS or generated WebAssembly in the link."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

BASE = Path(__file__).resolve().parent
PKG = BASE.parents[1]
PROTOCOL = PKG.parent / "protocol/blood"
COMPILER = "blood 0.0.30 (#76630ce8, store vintage #0a10e4f8)"
SQLITE = {"sqlite3.c": "b1dd5d74ec7f29055a6684fa06fb3c2f6821c87dd38f9a458dfd2e8a1db28189",
          "sqlite3.h": "919e7f2e8ed1d8f56ac17b412b8971c76aa5d1a879752cc6058f75e7d5910e1d"}


UNICODE = {"utf8proc.c": "f38438eb986ba7eedad0f2e820a70fae1aaf05197364ba0381a5e84775099ef8",
           "utf8proc.h": "08da85e820efaa3613500946c26b2dc427a07f76001ed7c16bc90f298b814c35",
           "utf8proc_data.c": "b4911d4162d216afa612317a9b981851e15d672f4d93b25f3a1eb986f8c0aedb"}


def sources(dest, target):
    # One namespace, one implementation of each wire rule. Strip only the
    # WebAssembly ABI annotations, never copy a compiled guest or JS host.
    shared = [PROTOCOL / "decisions.blood"]
    for folder in [PROTOCOL / "network", PROTOCOL / "client", BASE.parent / "local"]:
        shared += sorted(folder.glob("*.blood"))
    buffers = []
    for i, file in enumerate(shared):
        text = re.sub(r'^@export\("aimp_\w+"\) (?=pub fn aimp_)', '', file.read_text(), flags=re.M)
        if '@export(' in text or not text.startswith("namespace aimp"):
            raise ValueError(file)
        (dest / f"shared_{i}.blood").write_text(text)
        for name, args in re.findall(r'pub fn aimp_(\w+)\(([^()]*)mut dst: \[u8\]\) -> u32', text):
            if 'mut ' in args:
                continue
            names = ''.join(a.strip().split(':')[0]+',' for a in args.split(',') if a.strip())
            buffers.append(f'''pub fn txt_{name}({args}size_limit: u64) -> str {{
    let storage = std.bytes.Bytes.zeroed(size_limit)
    let dst = storage.slice_mut(0,size_limit)
    let n = aimp_{name}({names}mut dst).to_u64()
    if n > size_limit {{ return "" }}
    storage.truncate(n)
    storage.to_str() ?? ""
}}''')
    version = json.loads((PKG / "package.json").read_text())["version"]
    (dest / "compiled.blood").write_text('namespace aimp\n' +
        f'priv const VERSION: str = "{version}"\npriv const TARGET: str = "{target}"\n' + '\n'.join(buffers))
    ps = (BASE / 'scheduler.ps1').read_text() if target.startswith("windows") else ""
    (dest / "os_task.blood").write_text("namespace aimp\npriv const TASK_SCHEDULER:str="+json.dumps(ps.replace("$","$$"))+"\n")
    for file in sorted(BASE.glob('*.blood')):
        shutil.copyfile(file, dest / file.name)
    for file in [*BASE.glob('*.h'), *BASE.glob('*.c')]:
        shutil.copyfile(file, dest / file.name)
    if "BRIDGE_SDK" in os.environ:
        lib = Path(os.environ["BRIDGE_SDK"]) / "utf8proc"
        for name, digest in UNICODE.items():
            if sha256((lib / name).read_bytes()).hexdigest() != digest:
                raise ValueError(name)
            shutil.copyfile(lib / name, dest / name)
        root = lib.parent
        tls = root / f'tls-{target}'
        if target.startswith("macos") and tls.is_dir():
            inc = dest / 'vendor/include/openssl'
            libs = dest / 'vendor/lib'
            libs.mkdir(parents=True)
            inc.mkdir(parents=True)
            for src in [root / 'openssl', tls]:
                for header in (src / 'include/openssl').glob('*.h'):
                    shutil.copyfile(header, inc/header.name)
            for name in ['ssl','crypto']:
                shutil.copyfile(tls/f'lib{name}.a',libs/f'libaimp_{name}.a')
    manifest = (dest / "package.blood").read_text()
    if not target.startswith("macos"):
        manifest = re.sub(r"^\s*common: Link .*?$", "", manifest, flags=re.M)
    (dest / "package.blood").write_text(manifest)


def build(args, tmp):
    def run(*argv):
        subprocess.run(argv, check=True, cwd=tmp)
    def blood(*argv):
        run("blood", "--frozen", *argv)
    sources(tmp, args.target)
    if subprocess.check_output(["blood", "--version"], text=True).strip() != COMPILER:
        raise ValueError("expected "+COMPILER)
    if args.check:
        return blood("check", "--offline")
    if args.lint:
        return blood("lint")
    if args.test:
        return blood("test", "--offline", "--release")
    flags = ["build", "aimp.bridge.main", "--offline", "--release"]
    exe = tmp / 'aimp-bridge'
    if not os.environ.get("BRIDGE_SDK"):
        raise SystemExit("Set BRIDGE_SDK to the absolute directory prepared by deps.py")
    root = Path(os.environ["BRIDGE_SDK"]).resolve()
    os.environ.setdefault("ZIG_GLOBAL_CACHE_DIR", str(root / "zig-cache"))
    os.environ.setdefault("ZIG_LOCAL_CACHE_DIR", str(root / "local"))
    tls = root / f'tls-{args.target}'
    os.environ["BLOOD_CPU"] = "generic"
    if not args.target.startswith("macos"):
        win = args.target.startswith("windows")
        sdk = Path(os.environ.get("WIN_SDK", root)).resolve() if win else root
        cpu = "x86_64" if args.target.endswith("-x64") else "aarch64"
        curl = Path(os.environ.get("CURL_SRC", sdk / "curl")).resolve()
        cc = sdk / f"llvm/bin/{cpu}-w64-mingw32-clang" if win else root/f"curl-{args.target}/tools/cc"
        ir = tmp / 'ir'
        blood(*flags, "--target", args.target, "--emit", "ir", "-o", ir)
        sqlite = Path(os.environ.get("SQLITE_SRC", root / "sqlite")).resolve()
        for name, expected in SQLITE.items():
            if sha256((sqlite / name).read_bytes()).hexdigest() != expected:
                raise ValueError(name)
        objects = tmp / 'objects'
        objects.mkdir()
        def compile_one(src):
            opts = ["-Oz", "-ffunction-sections", "-fdata-sections"]
            if src.suffix == ".ll":
                opts += ["-Wno-override-module"]
            else:
                opts += ["-std=c17", "-DCURL_STATICLIB", "-I"+str(curl/"include"), "-I"+str(sqlite),
                         "-I"+str(tls/"include"), "-I"+str(root/"openssl/include"),
                         "-DSQLITE_OMIT_LOAD_EXTENSION", "-DSQLITE_DQS=0", "-DSQLITE_DEFAULT_MEMSTATUS=0"]
                if not win:
                    opts += ["-D_DEFAULT_SOURCE", "-D_GNU_SOURCE"]
                if src.name != "sqlite3.c":
                    opts += ["-Wall", "-Wextra", "-Werror"]
            run(cc, *opts, "-c", src, "-o", objects / (src.name + '.o'))
        with ThreadPoolExecutor(max_workers=6) as workers:
            list(workers.map(compile_one, [*sorted(ir.glob("*.ll")), tmp/"system.c",sqlite/"sqlite3.c"]))
        if not win:
            run(cc, "-o", exe, *sorted(objects.glob("*.o")), root/f"curl-{args.target}/lib/libcurl.a",
                tls/"libssl.a", tls/"libcrypto.a", "-Wl,--gc-sections", "-Wl,-z,relro,-z,now",
                "-s", "-lpthread", "-ldl", "-lm")
        else:
            exe = tmp / 'aimp-bridge.exe'
            run(cc, "-static", "-o", exe, *sorted(objects.glob('*.o')), ir/"blood0.res",
            sdk/f"static-{cpu}/lib/libcurl.a", tls/"libssl.a", tls/"libcrypto.a",
             "-Wl,--stack,16777216", "-Wl,--gc-sections",
            "-Wl,--no-insert-timestamp", "-s", "-lbcrypt", "-lsynchronization", "-lcrypt32", "-lsecur32",
            "-lws2_32", "-liphlpapi", "-luserenv", "-ladvapi32", "-lrpcrt4", "-lole32")
    else:
        blood(*flags, "--target", args.target, "-o", exe)
        if args.target=="macos-arm64":
            run(exe, '--version')
    output = Path(args.output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(exe, output)
    output.chmod(0o755)
    print(sha256(output.read_bytes()).hexdigest(), output.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=['macos-arm64','macos-x64','windows-x64','windows-arm64','linux-x64','linux-arm64'], default='macos-arm64')
    parser.add_argument("-o", "--output", default="dist/aimp-bridge")
    for flag in ("check", "lint", "test"):
        parser.add_argument("--"+flag, action="store_true")
    with TemporaryDirectory(prefix="aimp-native-") as cwd:
        try:
            build(parser.parse_args(), Path(cwd))
        except subprocess.CalledProcessError as ex:
            raise SystemExit(ex.returncode)
