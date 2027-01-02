#!/usr/bin/env python3
"""Prepare a fresh native SDK on Apple Silicon. Never run during installation."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import platform
import shutil
import subprocess

BASE = Path(__file__).resolve().parent
ARCHIVES = {
    "utf8proc": (
        "https://codeload.github.com/JuliaStrings/utf8proc/tar.gz/79cdd5ab40c79afa559f689ffc13b76812dee1ac",
        "e8fadfcd531d65525cbef157b866c5408e2e3f0d7c0f3aefb0bce01a7a08e35d"),
    "openssl": (
        "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz",
        "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"),
    "sqlite": (
        "https://www.sqlite.org/2026/sqlite-amalgamation-3530400.zip",
        "1e71ddf93849c6a6ecf58b827c0692073d2dd7ee40196158068f7b29f422e87d"),
    "curl": ("https://curl.se/download/curl-8.24.0.tar.xz",
             "fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174"),
    "llvm": (
        "https://github.com/mstorsjo/llvm-mingw/releases/download/20261215/llvm-mingw-20261215-ucrt-macos-universal.tar.xz",
        "b4351e7d29b9b0a706802a29e9006b0c617e06608d8d781d521d463c783bf46c"),
    "zig": ("https://ziglang.org/download/0.16.0/zig-aarch64-macos-0.16.0.tar.xz",
            "b23d70deaa879b5c2d486ed3316f7eaa53e84acf6fc9cc747de152450d401489"),
}
TARGETS = ("macos-arm64", "macos-x64", "windows-x64", "windows-arm64", "linux-x64", "linux-arm64")


def unpack(name, root, cache):
    url, expected = ARCHIVES[name]
    file = root / "archives" / (name + ".archive")
    if cache:
        shutil.copyfile(cache / file.name, file)
    else:
        subprocess.run(["/usr/bin/curl", "-qfsSL", "--retry", "2", "--proto", "=https",
                        "--proto-redir", "=https", "--max-time", "400", "--max-filesize",
                        "160000000", "-o", file, url], check=True)
    if sha256(file.read_bytes()).hexdigest() != expected:
        raise SystemExit(f"Unexpected {name} digest")
    print("Verified", name, expected, flush=True)
    (root / name).mkdir()
    subprocess.run(["/usr/bin/tar", "xf", file, "--no-same-owner",
                    "--strip-components", "1", "-C", root / name], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", type=Path, help="directory of <name>.archive files")
    parser.add_argument("--target", choices=TARGETS, action="append", help="default builds all six")
    args = parser.parse_args()
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        parser.error("The release cross-toolchain requires a macOS arm64 build host")
    sdk = os.environ.get("BRIDGE_SDK", "")
    root = Path(sdk)
    if not root.is_absolute() or root.resolve() != root or root.exists() or any(c.isspace() for c in sdk):
        parser.error("BRIDGE_SDK must be a fresh physical absolute path without whitespace")
    os.umask(0o077)
    root.mkdir(mode=0o700)
    (root / "archives").mkdir()
    targets = args.target or TARGETS
    needed = {"openssl", "utf8proc"}
    if any(t.startswith("windows") for t in targets):
        needed.update(("llvm", "sqlite", "curl"))
    if any(t.startswith("linux") for t in targets):
        needed.update(("zig", "sqlite", "curl"))
    for name in ARCHIVES:
        if name in needed:
            unpack(name, root, args.offline)
    env = dict(os.environ, WIN_SDK=sdk, CURL_SRC=str(root / "curl"), SQLITE_SRC=str(root / "sqlite"),
               ZIG_GLOBAL_CACHE_DIR=str(root / "zig-cache"), ZIG_LOCAL_CACHE_DIR=str(root / "local"),
               SOURCE_DATE_EPOCH="1798761600")
    for name in ("CC", "CXX", "CFLAGS", "CPPFLAGS", "LDFLAGS", "OPENSSL_CONF"):
        env.pop(name, None)
    for target in targets:
        for recipe in ("tls", "curl"):
            if recipe == "curl" and target.startswith("macos"):
                continue
            subprocess.run(["/bin/bash", BASE / f"build-{recipe}.sh", target], env=env, check=True)


if __name__ == "__main__":
    main()
