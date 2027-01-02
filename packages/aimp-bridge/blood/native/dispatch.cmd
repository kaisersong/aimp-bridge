:; f=$0; while [ -L "$f" ]; do d=$(/usr/bin/readlink "$f") || exit 1; case "$d" in /*) f=$d;; *) f=${f%/*}/$d;; esac; done; exec /bin/sh "${f%/*}/../bin/select.sh" run "$@"
@echo off
setlocal
set "arch=%PROCESSOR_ARCHITECTURE%"
if defined PROCESSOR_ARCHITEW6432 set "arch=%PROCESSOR_ARCHITEW6432%"
if /i "%arch%"=="ARM64" goto arm64
if /i "%arch%"=="AMD64" goto x64
echo aimp-bridge: unsupported Windows architecture 1>&2
exit /b 1
:arm64
"%~dp0native\windows-arm64\aimp-bridge.exe" %*
exit /b %ERRORLEVEL%
:x64
"%~dp0native\windows-x64\aimp-bridge.exe" %*
exit /b %ERRORLEVEL%
