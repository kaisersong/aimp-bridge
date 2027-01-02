#!/bin/bash
# Small HTTP+HTTPS-only static client, using the system trust store.
set -euo pipefail
root=${BRIDGE_SDK:?}
target=${1:?}
source_dir=${CURL_SRC:-$root/curl}
cpu=x86_64
if [[ $target == *-arm64 ]]; then cpu=aarch64; fi
opts=()
for name in DICT FILE FTP GOPHER IMAP LDAP LDAPS MQTT POP3 RTSP SMB SMTP TELNET TFTP WEBSOCKETS IPFS HSTS ALTSVC COOKIES DIGEST_AUTH NEGOTIATE_AUTH AWS NTLM; do
    opts+=("-DCURL_DISABLE_$name=ON")
done
case "$target" in
    windows-*)
        base=$cpu-w64-mingw32
        sdk=${WIN_SDK:-$root}
        export PATH="$sdk/llvm/bin:$PATH"
        dest="$sdk/static-$cpu"
        opts+=(-DCMAKE_SYSTEM_NAME=Windows "-DCMAKE_C_COMPILER=$base-clang" "-DCMAKE_RC_COMPILER=$base-windres"
            "-DCMAKE_AR=$sdk/llvm/bin/llvm-ar" "-DCMAKE_RANLIB=$sdk/llvm/bin/llvm-ranlib"
            -DCURL_USE_SCHANNEL=ON -DCURL_USE_OPENSSL=OFF -DCURL_CA_BUNDLE=none -DCURL_CA_PATH=none)
        ;;
    linux-*)
        tls="$root/tls-$target"
        dest="$root/curl-$target"
        export ZIG_GLOBAL_CACHE_DIR="$root/zig-cache" ZIG_LOCAL_CACHE_DIR="$root/local"
        mkdir -p "$dest/headers/openssl" "$dest/tools"
        cp "$root"/openssl/include/openssl/*.h "$dest/headers/openssl/"
        cp "$tls"/include/openssl/*.h "$dest/headers/openssl/"
        for tool in cc ar ranlib; do
            {
                echo '#!/bin/bash'
                printf 'exec %q %s' "$root/zig/zig" "$tool"
                if [[ $tool == cc ]]; then printf ' -target %s-linux-gnu.2.28' "$cpu";fi
                echo ' "$@"'
            } > "$dest/tools/$tool"
            chmod +x "$dest/tools/$tool"
        done
        opts+=(-DCMAKE_SYSTEM_NAME=Linux "-DCMAKE_C_COMPILER=$dest/tools/cc"
            "-DCMAKE_AR=$dest/tools/ar" "-DCMAKE_RANLIB=$dest/tools/ranlib"
            -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_DISABLE_FIND_PACKAGE_PkgConfig=ON
            -DCURL_USE_OPENSSL=ON -DOPENSSL_USE_STATIC_LIBS=ON "-DOPENSSL_INCLUDE_DIR=$dest/headers"
            "-DOPENSSL_SSL_LIBRARY=$tls/libssl.a" "-DOPENSSL_CRYPTO_LIBRARY=$tls/libcrypto.a"
            -DCURL_DISABLE_OPENSSL_AUTO_LOAD_CONFIG=ON -DCURL_CA_BUNDLE=none -DCURL_CA_PATH=none)
        ;;
    *) exit 2;;
esac
mkdir -p "$dest"
cmake -S "$source_dir" -B "$dest" -G Ninja -DCMAKE_SYSTEM_PROCESSOR="$cpu" \
    -DCMAKE_BUILD_TYPE=MinSizeRel "-DCMAKE_C_FLAGS=-ffunction-sections -fdata-sections" \
    -DBUILD_SHARED_LIBS=OFF -DBUILD_EXAMPLES=OFF -DBUILD_STATIC_LIBS=ON -DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF \
    -DBUILD_LIBCURL_DOCS=OFF -DBUILD_MISC_DOCS=OFF -DENABLE_MANUAL=OFF \
    -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF -DUSE_LIBIDN2=OFF -DUSE_NGHTTP2=OFF -DCURL_ZLIB=OFF \
    -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF "${opts[@]}" >"$dest-config.log" 2>&1 || { tail -22 "$dest-config.log";exit 1; }
grep 'Protocols: http https$' "$dest-config.log"
cmake --build "$dest" --parallel "${BUILD_JOBS:-5}" >"$dest-build.log" 2>&1 || { tail -14 "$dest-build.log"; exit 1; }
test -s "$dest/lib/libcurl.a"
echo "$target libcurl built"
