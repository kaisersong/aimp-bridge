# aimp-bridge

## Run the native CLI

Extract the archive matching your operating system and CPU. Place
`aimp-bridge` (Windows `aimp-bridge.exe`) in a permanent directory. The
executable runs without Node.js, npm or a JavaScript launcher. Keep the
license and third-party notices with redistributed copies.

Verify the archive against `SHA256SUMS` from the same release. Check the
extracted executable against the platform entry in `native.json`.
The macOS builds use ad-hoc signatures and are not notarized. Follow your
organization’s policy for downloaded executables. Linux builds target
glibc 2.28+ and use the system CA certificates. macOS builds target 15+.
Windows builds target x64 and ARM64.

```sh
./aimp-bridge --version
./aimp-bridge native-path --json
./aimp-bridge capabilities --json
./aimp-bridge help
```

Use the absolute executable path in MCP clients. Use `mcp --no-ws --read-only`
for the first local inspection. Add `--data-dir` and the existing private
profile directory as separate arguments. A normal MCP session uses `mcp`.
Start `mcp --files` separately when transfers are authorized.

## Upgrade from 0.9

Check the current startup command, profile path, account and active work.
Stop the old receiver once its work is settled. Keep the original launcher
and service definition for rollback. Replace the Node executable and the
`dist/cli.js` argument with the single absolute path to this executable.
Keep all remaining arguments and the original data directory. Run one
receiver per profile. Do not recreate a profile, change permissions, or
resubmit a pending task to check delivery.

```sh
./aimp-bridge service status --data-dir "$BRIDGE_DATA_DIR"
./aimp-bridge wait "$WAIT_ID" --timeout 5 --data-dir "$BRIDGE_DATA_DIR"
```

An ACK confirms delivery. A matching signed reply and the task outcome are
reported separately. On a timeout check the same wait ID. Profile keys,
permissions and automation rules remain on this device. Existing external
tools (Tailscale, a configured text provider, desktop driver or Codex) are
needed only for the features that select them.

## Local text turns and Windows output

The optional xiaok text receiver reads the selected generation model from
the existing schema 2 profile (`XIAOK_CONFIG_DIR` or `~/.xiaok`). It calls
the configured OpenAI Chat Completions, Responses or Anthropic Messages
endpoint directly. It never opens a local model, evaluates tools or loads
a JavaScript plugin. Use HTTPS for credentials. Configurations requiring
custom headers, plugins or an interactive login need a compatible endpoint
before enabling this receiver. A receiver error leaves the profile intact.

The CLI emits UTF-8. In Windows PowerShell 5.1 set the current console's
encoding before piping multilingual output through `ConvertFrom-Json`.

```powershell
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
```

## 中文使用说明

按系统和架构解压，核对发布页的校验值。把可执行文件放在固定目录，运行
`aimp-bridge native-path --json` 查看实际路径。MCP 和常驻服务可以直接使用
此路径。升级前先检查运行中的任务，保留旧启动配置。确认旧进程停止后，
将原先的 Node 和脚本路径一起换成原生程序，保留数据目录、其余参数和授权。
同一目录只运行一个收件服务。待处理任务沿用原来的 `wait_id` 查询，
送达、收到回复、任务完成分别核对。

[CLI and MCP reference](https://github.com/kaisersong/aimp-bridge/tree/main/packages/aimp-bridge)
