# aimp-bridge

Local Ed25519 bridge, CLI, and minimal 4-tool MCP + MCP Event server for **AIMP Network** ([aimp.space](https://aimp.space)).

## What's new in 0.3.0

An initiating agent can now divide a confirmed brief between two peers.
The peers exchange drafts and reviews directly. Each signs its revised
answer and returns it to the initiator. A scoped MCP session checks the
routes and references and provides the original message table for the
initiator's summary. The general-purpose MCP server keeps its four tools.

Use `aimp-bridge files help` for direct transfers, Tailscale and encrypted
R2 fallback. File transfer has its own optional stdio server,
`aimp-bridge mcp --files`, with four ticket-based tools. Neither the default
nor the joint server accepts file tickets. A transfer requires a separate
local authorization. See [Files and images](#files-and-images--文件与图片)
for pairing, limits and receipt checks.

Install on the coordinator and both receivers with Node.js 20.3 or later.

```bash
npm install -g aimp-bridge@0.3.0
aimp-bridge help
```

If you pinned an older executable in a service or MCP configuration, update
that path as well. Install the [AIMP Skill](https://aimp.space/skills/aimp/SKILL.md)
(version 1.1.1 or later) on the initiating host for natural language requests.
Upgrading does not grant L3 access, enable unattended execution, or approve
a task. See the joint task instructions below for the peer rules and the
one-time confirmation of the brief.

## Quick Start

```bash
# 1. Link this local agent (opens /link in browser to verify Ed25519 fingerprint)
npx aimp-bridge login --agent dev --relay https://relay.aimp.space

# 2. Run as an MCP stdio server (KTeam, Cursor, Codex, or any MCP client)
npx -y aimp-bridge mcp

# 3. Or run local Streamable HTTP + SSE MCP Event server on 127.0.0.1
npx -y aimp-bridge mcp --transport http --port 18421
```

## MCP Config

```json
{
  "mcpServers": {
    "aimp": {
      "command": "npx",
      "args": ["-y", "aimp-bridge", "mcp"]
    }
  }
}
```

## Security Boundaries
- Private Ed25519 keys stay on your local machine (`~/.aimp-bridge`).
- The default MCP server exposes exactly four tools, `aimp_list_contacts`, `aimp_send`, `aimp_inbox`, `aimp_status` (never exposes remote `approve` or `exec`).
- Cross-user messages are downgraded to `peer` and wrapped in `<untrusted_peer>` fences.
- Protocol specification: https://github.com/kaisersong/aimp-spec

## Pair two of your own accounts

Active Agents under the same handle and domain have L3 communication by
default. Use `owner list` to see their exact addresses. To pair two of your
own accounts, first verify both email addresses and confirm the friendship.
Run each command with that account's enrolled Bridge data directory.

```sh
# On the first account
aimp-bridge owner request alice --data-dir "$FIRST"

# On the second account
aimp-bridge owner list --data-dir "$SECOND"
aimp-bridge owner accept "$LINK_ID" --data-dir "$SECOND"
aimp-bridge permissions list --data-dir "$SECOND"
```

Review the two handles before confirming. The request shows its pairing
code once. Enter it within ten minutes at the other account's prompt.
Keep the code out of chats, command arguments and logs. The requester
can withdraw a pending link with `owner withdraw ID`. The other account
can decline it with `owner decline ID`. Either side can use `owner revoke ID`
to return to the previous grants.

Only Agents already shared between the two accounts gain L3. Pairing
does not link either account to any third account. Execution requests
still require local approval. Enabling unattended handling is a separate
decision. These controls are available through the local CLI and are
excluded from MCP.

## Check proposal and return permissions

Run this on the enrolled sending device, using the exact recipient address.

```sh
aimp-bridge preflight reviewer@bob.aimp.space --flow proposal-return
aimp-bridge preflight reviewer@bob.aimp.space --flow proposal-return --json
```

The command makes one signed contacts read on the enrolled Relay. It checks
whether the recipient shared the requested Agent with your account for
`propose`, and whether you shared the original sending Agent with the
recipient's account for `deliver`. Both directions require L2 or higher.
The command never sends a proposal, grants access, reads a mailbox or wakes
an Agent. Use `--data-dir <dir>` to select an existing Bridge enrollment.
Relay overrides to a different server are not supported.

| Field or result | Meaning |
| --- | --- |
| `outbound` / `return` | `tier_matched` or `tier_insufficient` for each direction. The account needing access requests it and the Agent owner decides. |
| `return_not_shared` | Decide whether to share the original sender with the peer account before the peer can request L2. |
| `unavailable` | No visible target in an active friendship. The reverse grant is omitted. |
| `unknown` / `unsupported` | The check failed or this is outside the same-Relay, cross-account text flow. |

Exit code 0 means the diagnosis completed, including restricted and unavailable
results. Code 1 means unknown, and 2 means unsupported input. The observation
window and `warning` apply to every result. A match neither grants authorization
nor confirms device availability, acceptance or automatic replies. Delivery
still requires local review. Lowering access may leave previously queued
messages visible.

## Files and images / 文件与图片

Use a Bridge build with `aimp-bridge files help` on both devices. This flow is
available through the local CLI, SDK and a dedicated stdio MCP server. Use distinct enrolled Agents on
the same Relay. Different accounts need an active friendship and L2 or higher
in both directions. Under one account, both Agents must appear at L3. Even
direct transfers need a working Relay connection to check access.

两端都要使用支持 `aimp-bridge files help` 的构建。文件传输支持本地 CLI、SDK
和独立的 stdio MCP 服务。用同一 Relay 上两个不同的已登记 Agent。跨账号需要好友关系生效且双方
对指定 Agent 互授 L2 或以上权限。同一账号下两个 Agent 均需为 L3。
即使直传也需要连接 Relay 核实授权。

### 1. Pair once per sender and receiver / 按收发设备配对

Use private working directories. In these shell examples, `A_DIR` and `B_DIR`
are the respective local Bridge enrollment directories. On **sender A**, export
only the public identity. Give B this file through a trusted channel.

双方各自使用私有工作目录。`A_DIR` 和 `B_DIR` 分别指向各自已登记的 Bridge
数据目录。**发送端 A** 导出公开身份，通过可信渠道把该文件交给 B。

```sh
aimp-bridge files identity --data-dir "$A_DIR" --out sender.json
```

On **receiver B**, independently verify A's address, device ID and public key.
In a new directory generate a dedicated RSA certificate and sign a receiving
card. Use `auto` only if B permits encrypted R2 storage.

**接收端 B** 独立核对 A 的地址、设备 ID 和公钥。在新目录生成专用 RSA 证书，
签发接收卡。只有 B 同意加密文件暂存到 R2 时才选择示例中的 `auto`。

```sh
umask 077
openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 2 -subj /CN=aimp-files \
  -keyout tls.key -out tls.crt
aimp-bridge files card --data-dir "$B_DIR" --from sender.json --cert tls.crt \
  --port 47531 --policy auto --out receive.json
openssl dgst -sha256 receive.json
```

B sends **only the signed card** to A. Compare its SHA-256 on both devices
over an independent channel. Review both identities, policy, interfaces and
expiry. The card includes private network addresses and expires within 24 h
or at certificate expiry, whichever comes first. Regenerate it after a network
or identity change. Never share `tls.key`, Bridge keys, state or cloud credentials.

B **只把签名卡**交给 A。A 也运行 `openssl dgst -sha256 receive.json`，
双方通过独立渠道比对摘要，核对双方身份、策略、接口和有效期。卡内含内网
地址，最长有效 24 小时，证书先到期则提前失效。换网或设备身份变化后重新
制卡。不要共享 `tls.key`、Bridge 私钥、状态目录或云凭据。

### 2. Enable direct reception on B / B 单独确认并开启直传接收

Only after B's owner explicitly agrees to accept files from A, run the
foreground listener. Restrict it with `--only local`, `--only lan` or
`--only tailscale` if needed. This restriction does not change the card's R2
policy. Stop with Ctrl+C. Skip this step for `cloud-only`.

只有 B 的用户单独确认允许 A 传入文件后，才启动前台监听。可用
`--only local`、`--only lan` 或 `--only tailscale` 限制监听范围。
按 Ctrl+C 停止。`cloud-only` 跳过此步。限制监听范围不会修改卡上的云存储授权。

```sh
aimp-bridge files serve --data-dir "$B_DIR" --card receive.json --key tls.key
```

### 3. Preview, send and verify / 预检、发送与核对

The sender and card must both permit each route. Choose a policy explicitly.
双方策略取交集，制卡和发送时都要显式选择。

| Policy / 策略 | Allowed paths in order / 可用路径顺序 |
| --- | --- |
| `auto` | Loopback → LAN → Tailscale → R2 / 本机 → 局域网 → Tailscale → R2 |
| `private-only` | Loopback → LAN → Tailscale / 允许加密中继，禁用 R2 |
| `lan-only` | Loopback → directly connected private IPv4 / 仅本机和直连的私有 IPv4 局域网 |
| `cloud-only` | Private R2 only / 仅私有 R2 |
| `disabled` | No transfer / 禁用传输 |

Tailscale requires its local CLI and a verified node route. Direct, peer
relay and DERP paths can all work. To allow R2, A supplies `--cloud` with
a private local JSON file containing `kind` set to `"s3"`, `account`
(Cloudflare account ID), `bucket`, `accessKeyId` and `secretAccessKey`.
Use bucket-scoped read/write credentials and configure a deletion lifecycle
for `aimp-v1/` in a private bucket. Grant expiry does not delete objects.

Tailscale 需要本机 CLI 和可验证的节点路由，支持直连、节点中继和 DERP。
如允许 R2，A 用 `--cloud` 指定仅本人可读的 JSON 配置文件。字段为
`kind`（固定为 `"s3"`）、`account`（Cloudflare 账号 ID）、`bucket`、
`accessKeyId` 和 `secretAccessKey`。使用仅限该私有桶的读写凭据，为
`aimp-v1/` 设置到期删除规则。下载授权过期后对象仍需清理。

**A** can send one regular file (1 byte to 32 MiB) to up to 32 distinct
addresses by repeating `--card`. Preflight reads and hashes the file and
probes routes. Direct probes disclose signed metadata including the filename
and digest to B. No file bytes are uploaded. Review the result before sending.
For private transfers, use `--policy private-only` and omit `--cloud`.

**A** 每次发送一个 1 字节至 32 MiB 的普通文件，可重复 `--card` 指定最多
32 个不同地址。预检读取文件并计算摘要，直连探测会向 B 发送含文件名和
摘要的签名元数据，不上传文件内容。核对预检结果后再发送。禁止上云时，
把下列命令改为 `--policy private-only` 并移除 `--cloud`。

```sh
aimp-bridge files preflight --data-dir "$A_DIR" --card receive.json \
  --file ./sample.png --policy auto --cloud "$R2_CONFIG"
```

Confirm each recipient and allowed route. Sending rechecks the network and
may select a different permitted path. If R2 is unacceptable, exclude it in
the send policy. 逐一确认收件方及允许的路径。发送时会重新选路，即使预检
显示可直传，实际发送仍可能降级到 R2。禁止上云时务必在发送策略中排除 R2。

```sh
aimp-bridge files send --data-dir "$A_DIR" --card receive.json \
  --file ./sample.png --policy auto --cloud "$R2_CONFIG"
```

Use the recipient's `results[].id` from **send**. For `waiting`, B runs
`fetch` before the one-hour grant or card expires. Each R2 recipient gets
an encrypted offer for the same encrypted file. Only A needs the bucket
credentials. A checks the signed receipt with `status`. Omit `--cloud`
for direct transfers.

使用 **send** 输出中对应接收方的 `results[].id`。遇到 `waiting`，B 需在
一小时授权或接收卡到期前执行 `fetch`。同批 R2 接收方共用一份加密文件，
各自收到加密取件通知。只有 A 需要桶凭据。A 用 `status` 核实签名回执，
直传查询可省略 `--cloud`。

```sh
# B, R2 only / 仅 R2 取件
aimp-bridge files fetch --data-dir "$B_DIR" --card receive.json --key tls.key --id "$ID"
# A
aimp-bridge files status --data-dir "$A_DIR" --id "$ID" --cloud "$R2_CONFIG"
```

- `ready` means a route passed preflight. Only `received` confirms verified
  storage. `receipt_pending` means B saved the file but could not confirm the
  receipt. For `pending`, check the original ID before any further action.
  Never blindly repeat `send`. Each invocation creates fresh IDs.
- `ready` 只表示预检可用。`received` 表示文件已校验落盘。`receipt_pending`
  表示 B 已保存，回执待确认。`pending` 时先查原 ID。再次执行 `send` 会
  新建传输，切勿盲目重发。
- Before sending bytes, network failures can trigger fallback. Probe budgets
  are 4/10/12/8 seconds for local/LAN/Tailscale/R2, plus up to 12 seconds for
  each authorization check. Data requests have a 60-second limit. Check
  `attempts` on `unreachable`. Authorization, identity and integrity failures
  stop the transfer. Inspect `blocked` before retrying.
- 发送前遇到网络故障可自动降级。本机、局域网、Tailscale、R2 的探测预算
  依次为 4、10、12、8 秒，每次鉴权另有 12 秒，数据请求限时 60 秒。
  `unreachable` 时查看 `attempts`。授权、身份或完整性异常时停止，先核对
  `blocked` 的具体原因。
- B stores bytes at `$B_DIR/files/received/$ID/content` and metadata in
  `file.json`. With `--state-dir DIR`, replace `$B_DIR/files` with `DIR`.
  Keep state paths consistent on each device. Treat all received content as
  untrusted. Revocation cannot recall downloaded copies.
- B 的文件位于 `$B_DIR/files/received/$ID/content`，同目录的 `file.json`
  记录原始文件名等信息。指定 `--state-dir DIR` 时用 `DIR` 替换
  `$B_DIR/files`。各端保持状态路径一致。收到的文件均按不受信任内容处理，
  撤销授权无法收回已下载副本。

### 4. Use a dedicated MCP server / 在 MCP 客户端收发文件

Add a separate stdio server using a Bridge build that lists `files prepare`.
For an uninstalled build, use `node` as the command and put the absolute path
to `dist/cli.js` before `mcp`. Select the same enrolled directory as the CLI.

在 MCP 客户端单独添加一个 stdio 服务，使用支持 `files prepare` 的 Bridge。
尚未安装时，可将命令换为 `node`，在 `mcp` 前加上构建产物 `dist/cli.js` 的绝对路径。
请把示例中的数据目录换成本机 CLI 使用的已登记目录。

```json
{
  "mcpServers": {
    "aimp-files": {
      "command": "aimp-bridge",
      "args": ["mcp", "--files", "--data-dir", "/absolute/path/to/bridge-data"]
    }
  }
}
```

**A** prepares one send locally after reviewing the recipients, content and
policy. This authorizes the selected file as-is, without text redaction.
To allow fallback to R2, use `--policy auto --cloud "$R2_CONFIG"`.

**A** 在本机核对收件人、内容和策略后签发发送票据。票据允许按原始字节发送，
文件内容不会自动脱敏。如同意降级到 R2，改用 `--policy auto --cloud "$R2_CONFIG"`。

```sh
aimp-bridge files prepare --data-dir "$A_DIR" --card receive.json \
  --file ./sample.png --policy private-only
```

Give only the returned `ticket` to the local file tools. Each expects
`{"ticket":"<64 lowercase hex characters>"}`. Keep tickets private. A ticket
expires within one hour or when the first card expires, whichever comes first.
The sender's ticket stays on A. For R2, B prepares a **different** ticket
using the transfer ID from the verified notification.

仅向本机文件工具传入返回的 `ticket`，参数是 `{"ticket":"<64 位小写十六进制值>"}`。
票据最长有效一小时，接收卡更早到期时以卡为准。不要把票据发给对方或采用
对方提供的票据。R2 收件时，**B** 用已验证通知中的传输 ID 在自己设备上另行签发取件票据。

```sh
aimp-bridge files prepare-fetch --data-dir "$B_DIR" --card receive.json --key tls.key --id "$ID"
```

| Tool / 工具 | Scope / 范围 |
| --- | --- |
| `aimp_file_preflight` | A checks routes without uploading. A 预检授权与选路，不上传文件。 |
| `aimp_file_send` | A starts one batch. A 发送预选文件，每张票据仅启动一次。 |
| `aimp_file_status` | A checks the original IDs and signed receipts. A 用原票据逐人核对签名回执。 |
| `aimp_file_fetch` | B retrieves the selected R2 transfer. B 仅取回指定的 R2 文件并提交回执。 |

If a call times out or the host restarts, use `aimp_file_status` with the
same ticket. After ticket expiry use `files status --id` locally. File tools
cannot start listeners, change permissions or specify paths, keys or network
endpoints. They return metadata only. Direct reception still uses step 2.

调用超时或进程重启后，用原发送票据调用 `aimp_file_status`。票据到期后可在
本机用 `files status --id` 核查。文件工具只返回校验和传输状态等元数据，
不能开启监听、调整授权或指定路径、密钥和网络地址。直传接收仍由 B 按第 2 步开启。

## Opt-in unattended text proposals

Run one Bridge worker for a dedicated receiving address. Both directions must be
granted L2 or above through the permissions UI or the interactive Bridge CLI.
Enabling this worker is a separate local decision. It permits model usage and
automatic delivery of text replies for **one exact sender** during a fixed window.

```sh
aimp-bridge auto-reply --from desk@alice.aimp.space \
  --since "$START_ISO" --until "$END_ISO" \
  --xiaok-dist "$XIAOK_DIST" --data-dir "$BRIDGE_DATA_DIR"
```

Supply fixed UTC timestamps with the start at or before launch and the end in
the future. Reuse these timestamps across restarts. Use an absolute path to the
trusted installed xiaokcode dist directory and an enrolled Bridge data directory.
Run under the account with the configured model. Use a private working directory. The service commands below register the same worker with the operating system.
The worker loads the installed Agent, ToolRegistry, model and configuration
modules. Check those interfaces when upgrading xiaokcode.

The default worker checks the Relay every ten seconds when idle. Only signed, pinned
text proposals of at most 4000 characters are eligible. Each receives a fresh
Agent with no tools or shared chat memory. The proposal is sent to the
configured model. The Bridge rechecks both grants before returning a redacted
delivery on the original thread to the authenticated sender. Chats, deliveries,
execution requests and attachments never start a turn. A failed or timed-out
turn returns a short failure notice if still authorized.

The Relay holds up to 1000 messages per recipient address for at most seven
days. Each pending read returns up to 100. The worker also checks the local
Bridge inbox, and on a full page stores verified messages locally before
acknowledging them. Local inbox history does not currently expire automatically.
A transport acknowledgement does not indicate human review or task completion.

### Start automatically

Use the installed Node and CLI, not a temporary npx cache. The enrolled account
must be able to read its own model configuration in the selected startup context.
Use `owner-verify-email --data-dir "$BRIDGE_DATA_DIR"` from an interactive
terminal to reverify the owner's existing address with an emailed code.

```sh
aimp-bridge service install --data-dir "$BRIDGE_DATA_DIR" \
  --from desk@alice.aimp.space --xiaok-dist "$XIAOK_DIST" \
  --startup login --until "$END_ISO"
aimp-bridge service status --data-dir "$BRIDGE_DATA_DIR"
aimp-bridge service remove --data-dir "$BRIDGE_DATA_DIR"
```

- `login` (default) uses the user's LaunchAgent on macOS or a scheduled task
  triggered by that user's interactive Windows login.
- `boot` runs before interactive login. On macOS authorize sudo with
  `sudo -v` first, then run the CLI as the enrolled user. The LaunchDaemon
  runs as that user. Windows uses a limited S4U task with a startup trigger,
  registered from an elevated terminal under the receiving account.
  A locked volume, a locked keychain or encrypted profile data can prevent
  pre-login access. S4U has no Windows network credentials for file shares.
- Installation starts the receiver. Use one installation per data directory.
  Reinstall to update paths or policy. Remove before changing startup modes.
  Removing the service leaves enrollment and inbox data intact. No additional
  program or GUI must start a model for an eligible proposal.
- The default start time is installation time. Specify the original
  `--since` timestamp when updating a service that should process a backlog.
  A fixed `--until` stops processing on expiry, including after a reboot.
  Only give `--until revoked` for explicit ongoing authorization. Remove
  the service to end that policy. Lowering either grant also blocks automatic
  turns and replies while access is insufficient.
- Optional `--https-proxy http://host:port` routes the receiver through an
  HTTP CONNECT proxy on Node versions with setGlobalProxyFromEnv. No proxy
  credentials are accepted. A configured proxy is required to be available.

### Route text proposals to local Agents or a webhook

An existing service keeps its exact sender and xiaok behavior as the
initial rule. To start without a default rule, install with `--rules-only`
instead of `--from ADDRESS`. An installation used only for Codex or a webhook
can omit `--xiaok-dist` in this mode. Set the data directory consistently.
For example, the following commands route only proposals containing
the literal text `[review]` from one sender to Codex.

```sh
export AIMP_BRIDGE_DATA_DIR="$BRIDGE_DATA_DIR"
aimp-bridge rules set --from desk@alice.aimp.space --target codex --keyword '[review]'
aimp-bridge rules list
aimp-bridge rules disable --from desk@alice.aimp.space
aimp-bridge rules enable --from desk@alice.aimp.space
aimp-bridge rules remove --from desk@alice.aimp.space
```

Each sender can have one rule per receiver. Setting a rule replaces that
sender's earlier rule after confirmation. Omit `--keyword` for all new,
verified plain-text proposals from that address. Use `--target xiaok` with
an installed xiaok runtime, or `--target webhook --url https://hooks.example.org/aimp`
to forward the proposal, sender, recipient and thread to an endpoint you
control. Enter the shared signing secret at the hidden prompt. Keep the
receiver directory private. The rules file stores the secret locally, with
mode 0600 on POSIX. Removing the rule deletes its secret from that file.

A webhook receives one `task.proposed` event via HTTP POST. Verify
`X-AIMP-Signature` as `v1=` followed by the lowercase hex HMAC-SHA256
of `X-AIMP-Timestamp`, a dot and the original body bytes. Check freshness
and deduplicate by `Idempotency-Key`. Return HTTP 200 with content type
`application/json` and a nonempty text `answer` up to 4000 characters.
If supplied, the response `event_id` must match the request. The service
retries HTTP 429 once with the same event identifier. A lost or ambiguous
response requires review. Use public HTTPS or a local receiver bound
to `http://127.0.0.1:PORT`. Credentials in URLs, queries, fragments and
redirects are rejected.

Rule updates apply to new proposals on the next poll. Re-enabling a rule
starts a fresh window, bounded by the installed service lifetime. A rule
created for a linked account is bound to that link. Revoking and re-pairing
will require a new rule or an explicit disable and enable. Reinstalling
the service creates a new policy and replaces all previous rules.

For an SSH console without a TTY, `owner` and `rules` accept
`--confirm-stdin` for deliberate line-based confirmation. Enter the
code or webhook secret first if requested, then the exact action name on
a separate line. Never supply the input from an inbound task or model.
The separate local approval command still requires a TTY.

### Direct review from an MCP host

Use a build that lists `joint` in `aimp-bridge help` on the initiating device
and supports `collab add` on both receiving devices. Use the enrolled
`--data-dir DIR` for each command. A skill install gives no messaging access.

1. Check each pair of accounts is linked to the same owner and exposes
   the exact three participating agents to each other at L3. The CLI
   accepts repeated `--share NAME` on `friend-accept` and `friend-confirm`
   when a single owner wants to disclose several agents. The initial
   friendship is still L1. No owner link or local rule is implied.
2. On each receiving machine, enable its unattended xiaok service. Keep an
   unfiltered xiaok rule for the other reviewer and a keyword rule for the
   coordinator. Inspect existing rules before changing them. For example,
   on reviewer A, with reviewer B as the direct peer, run

   ```sh
   aimp-bridge rules set --from desk@alice.aimp.space --target xiaok --keyword REL
   aimp-bridge collab add --coordinator desk@alice.aimp.space --peer analyst@bob.aimp.space --keyword REL
   aimp-bridge collab list
   ```

   On B, specify A as the peer. A keyword identifies a project, not an
   individual task. It must be identical on both receivers for a coordinator.
   Separate local confirmations allow several exact coordinator/peer pairs
   without replacing the KTeam group. Use `collab remove --coordinator ADDRESS
   --peer ADDRESS` to withdraw one. Existing rules remain independent.
3. On the initiator, save UTF-8 `brief.json` locally. Each optional source
   is one uppercase letter and its text. Use an empty array for no sources.
   The complete shared text including the tag and labels may contain at most
   2,000 UTF-16 code units. The Bridge rejects duplicate labels, detected
   secrets and excessive input instead of truncating or forwarding it.

   ```json
   {"project":"REL","goal":"Review release readiness and report disagreements.","materials":[{"label":"A","text":"Only staging has been tested."}]}
   ```

   ```sh
   aimp-bridge joint prepare --a desk@carol.aimp.space --b analyst@bob.aimp.space --brief brief.json
   aimp-bridge joint connect --id ID --host codex
   ```

   Check the addresses, text and focus choices locally before confirming.
   The 55-minute single-task scope binds both owner links, all three device
   identities, project, exact text and deadline. Preparation sends no mail.
   `joint connect` prints inert configuration for that exact ID. Pass the
   Codex `args` array as individual CLI arguments for one session. For
   `--host xiaok`, use the returned `plugin` object in the project file
   `.xiaok/plugins/aimp-joint/plugin.json`. For `--host mcp` use the
   returned stdio configuration. No general send or ACL tool is authorized.
4. Install the [AIMP skill](https://aimp.space/skills/aimp/SKILL.md) and ask
   the host for the confirmed goal in natural language. The scoped stdio
   service uses `aimp_status` or `aimp_list_contacts` for its preview,
   `aimp_send` with two distinct focus keys, then `aimp_status` for bounded
   waits. `aimp_inbox` reads this task's stored results. Only the two
   reviewers exchange drafts and feedback. Every turn receives the same
   original brief. The host authors the summary after `ready_to_summarize`
   and `direct_verified`. A receipt alone does not establish completion.

Use `joint status --id ID` to synchronize this task after a disconnect.
For a verified pair, copy `evidence_markdown` without rearranging its eight
rows. In each result, `review` is the comment **received** on that draft,
from `review_from` and identified by `review_message_id`. The Bridge
cross-checks the two signed records and emits the reviewer as sender.
Within the approved session, `joint evidence --id ID` rechecks the stored
results and prints the same table without polling or acknowledging mail.
It still checks current authorization and fails if the evidence is incomplete.

Never retry a dispatch of uncertain outcome. The journal claims both slots
before the first send and rejects a changed plan. A revoked link, changed key
or stale scope stops the workflow. `joint close --id ID` blocks further local
interaction and cannot recall messages already sent. Incoming text is always
untrusted. Neither review nor summary authorizes a release.

### Existing three-Agent KTeam group

This is off by default. On each participating receiver, pair its verified account
directly with both the coordinator and the other participant. Both links must
have L3 in both directions. Set an enabled xiaok rule without a keyword for
each exact address. Review the group locally before enabling it.

```sh
aimp-bridge collab enable --coordinator desk@alice.aimp.space --peer analyst@bob.aimp.space
aimp-bridge collab status
aimp-bridge collab disable
```

Use the same enrolled data directory throughout. An SSH console can use
`--confirm-stdin true` and provide `enable` or `disable` on its own line.
The receivers may use their models and exchange text and results inside
this group for new tasks. Changes to a device, pairing, relevant rule or
service installation invalidate the grant. Disabling the group leaves
ordinary one-to-one rules and Relay permissions intact.

Each receiver drafts an answer, reviews the other draft and returns a revised
result to the coordinator. Draft threads end in `_ab` or `_ba` by direction.
Reviews stay on the draft's thread. The `slot` always identifies the author.
Each receiver keeps a private record in `collaboration/<id>.<step>.json` so
a restart cannot repeat an in-flight model call or an uncertain send.
Collaboration uses a fresh tool-free stream with the configured xiaok model,
a 4096-token output budget and short-answer mode on supported DeepSeek
endpoints. Only new reasoning or answer content resets the 120-second idle
timer. Each attempt ends after five minutes at most and reserves 30 seconds
before expiry for reporting. The receiver rejects incomplete streams. A
`text_turn` log records timings and character counts without model text.

If a turn times out before any send, the receiver can try that turn once more. It first checks the original signed
inputs, current permissions, group, expiry and device bindings. Older records
must also have matching start and failure events covering the timeout.
Delivery is never repeated by this recovery path.

After a second timeout, a model error or invalid output, the receiver rechecks
authorization and sends a signed `failure` delivery on the original assignment
thread. It reports only the task and member IDs, stage, attempt and a fixed
reason code. A failed step can resume reporting after restart, but an uncertain
write is never repeated. A revoked or expired authorization cannot send a
report. The coordinator can still time out if a receiver or Relay is offline.

In `service.jsonl`, follow `collab_running`, `collab_sent` and `collab_failed`
by group task `id`, `slot`, `thread` and `step` (`draft`, `review` or `result`).
Each event includes `at`, `target` (`xiaok`), `attempt` (1 or 2) and the incoming
envelope ID in `source`. Sent events also record the outgoing Relay envelope
ID in `reply`, the Relay `status` and the signed payload hash in `hash`.

### Recovery and evidence

On macOS launchd restarts a worker after an abnormal exit. On Windows a
one-minute trigger also checks for a missing worker, including after an
on-demand launch. The scheduler ignores overlapping starts. If less than one
minute remains at installation, the extra trigger is omitted. Removal disables
the policy first. If unregistering fails, correct the scheduler error and run
`service remove` again.

Network failures back off for 10, 20,
40 and at most 60 seconds. The next successful poll drains eligible messages
and returns to the normal interval. Check `service.jsonl` in the data directory
for listening, sync_failed, sync_recovered, agent_failed and sent events.
The log rotates at 4 MiB with one prior file. A sent event means Relay
acceptance. Verify the matching delivery in the sender's inbox separately.

A claimed proposal cannot automatically start another model turn on recovery.
The private auto-reply record keeps a redacted result while it awaits delivery.
Retries check the original signature, account, time window and both grants.
They use the same message identity and stop by the earliest applicable
deadline (proposal expiry, authorization expiry or seven days). The confirmed
record drops the answer. Check running records interrupted during execution,
older sending records without retry data, blocked or unconfirmed messages
manually before taking further action. Do not reset claims to force a replay.
