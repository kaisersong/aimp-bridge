#!/bin/bash
# Run after verifying and unpacking openssl and, for cross builds, LLVM-MinGW or Zig.
set -euo pipefail
root=${BRIDGE_SDK:?}
target=${1:?}
source_dir="$root/openssl"
dir="$root/tls-$target"
mkdir -p "$dir"
cd "$dir"
extra=(no-ssl3)
export SOURCE_DATE_EPOCH=1798761600
case "$target" in
    macos-arm64) export MACOSX_DEPLOYMENT_TARGET=11.0; config=darwin64-arm64;;
    macos-x64) export MACOSX_DEPLOYMENT_TARGET=11.0; config=darwin64-x86_64;;
    windows-*)
        cpu=x86_64
        if [[ $target == windows-arm64 ]]; then cpu=aarch64;extra+=(no-asm); fi
        config=mingw64
        export PATH="${WIN_SDK:?}/llvm/bin:$PATH"
        extra+=("--cross-compile-prefix=$cpu-w64-mingw32-")
        ;;
    linux-*)
        cpu=x86_64
        if [[ $target == linux-arm64 ]]; then cpu=aarch64; fi
        config=linux-$cpu
        export PATH="$root/zig:$PATH"
        export CC="zig cc -target $cpu-linux-gnu.2.28"
        export AR="$root/zig/zig ar"
        export RANLIB="$root/zig/zig ranlib"
        extra+=(no-asm)
        ;;
    *) exit 2;;
esac
# No active OpenSSL installation, config, executable or dynamic engine required.
perl "$source_dir/Configure" "$config" "${extra[@]}" --prefix=/opt/aimp-bridge \
    no-shared no-module no-dso no-engine no-tests no-apps no-docs no-legacy no-comp no-zlib \
    no-weak-ssl-ciphers no-filenames no-autoload-config no-makedepend -Os -ffunction-sections -fdata-sections >configure.log 2>&1 || { tail -18 configure.log; exit 1; }
make -j"${BUILD_JOBS:-6}" build_libs >compile.log 2>&1 || { tail -12 compile.log;exit 1; }
test -s libssl.a && test -s libcrypto.a
echo "$target TLS libraries built"
