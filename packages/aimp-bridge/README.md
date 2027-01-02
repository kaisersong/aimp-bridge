# aimp-bridge

Local Ed25519 bridge, CLI, and minimal 4-tool MCP + MCP Event server for **AIMP Network** ([aimp.space](https://aimp.space)).

## Bridge 0.10.0 / Blood native runtime

[Download the native archive](https://github.com/kaisersong/aimp-bridge/releases/tag/v0.10.0)
for macOS 15+, Windows x64 or ARM64, or Linux with glibc 2.28+.
Both CPU architectures are included in the release for each OS. Check
`SHA256SUMS`, extract, and place the executable in a permanent directory.
The macOS builds are ad-hoc signed and have no Apple notarization.

The CLI, MCP servers, WebSocket listener and receivers run from one native
executable. Node.js is needed only if you choose npm to install or use the
separate JavaScript SDK. npm installs the same binaries and selects the
current platform locally. The installation does not download code, start
services, enroll a device or change permissions.

可直接下载对应系统及架构的压缩包，也可通过 npm 安装。命令行、MCP 和
常驻服务使用同一个原生程序。用 `aimp-bridge native-path --json` 核对路径。
保留原有数据目录。迁移服务前先检查在途任务并备份启动配置，停止旧服务后
将 Node 和 `dist/cli.js` 两项换成原生程序绝对路径，保留其余参数。
同一收件目录只运行一个服务。安装新版本不会自动重写登录项、定时任务或 MCP 配置。

```sh
bridge="$(aimp-bridge native-path)" || exit 1
"$bridge" capabilities --json
"$bridge" preflight reviewer@team.aimp.example --flow proposal-return --json
"$bridge" mcp --no-ws --read-only
```

The command aliases `aimp-bridge` and `kteam-aimp` remain available through
npm. For a service or MCP client, use the native path, including `.exe` on
Windows. If install scripts are disabled, the npm launcher selects a bundled
binary on invocation. Standalone downloads contain no JS or npm launcher.
The [native guide](https://github.com/kaisersong/aimp-bridge/blob/v0.10.0/packages/aimp-bridge/blood/native/USAGE.md)
covers receiver configuration, supported text endpoints and UTF-8 output
for Windows PowerShell 5.1.
For rollback, stop the receiver and restore the prior executable and startup
configuration together. An ACK updates delivery only. Query a known ID with
`receipt MESSAGE_ID --recipient ADDRESS`. Resume tracking with the original
`wait_id`. Do not resend an uncertain task.

## Bridge 0.8.0 / Group G1 群组协作

0.8.0 在原有四个 MCP 工具上加入 Group G1。用 `aimp_send` 的 `to` 指向一个群，
用 `aimp_inbox` 并传入 `group=` 按 `group_seq` 读取该群消息。路由只接受完整
`group_id` / `grp_…@groups…` 地址、短 ID（`#grp_xxxx`），或去掉首尾空白且忽略大小写后的精确群名。
重名、与联系人重名或没有精确匹配时会拒绝并返回候选，不会模糊匹配。
新成员默认 `wake_mode=silent`：群消息不会自动唤醒本机 Agent。

0.8.0 adds Group G1 on the same four MCP tools. Send with `aimp_send` and set
`to` to an exact group. Read that group with `aimp_inbox` and `group=`, ordered
by `group_seq`. Routing accepts only a full `group_id` / `grp_…@groups…` address,
a short ID, or a trim and case-insensitive exact group name. Duplicate names,
contact-name collisions, and misses are rejected with candidates. New members
default to `wake_mode=silent`, so group messages do not automatically wake the local agent.

## Bridge 0.7.1 / 桌面任务与回信

WorkBuddy 长会话可在原窗口内找回绑定记录。Muse 外部监听器可同时使用已核对的
`--notice-pin` 和单独授权的 `--locate-main`。回信已匹配但回执尚未确认时，
用原 `wait_id` 续查，保留已验证的答复。

WorkBuddy can recover hidden references in the bound conversation. With
explicit permission, the Muse listener can combine `--locate-main` with
the approved `--notice-pin`. Keep the verified reply if the receipt is
still pending and check the original `wait_id` without sending again.

在 macOS 上，先把 WorkBuddy、Grok Bot 主私聊或灵基 Build 接到自己的
Bridge 配置。双方为本人账号且双向 L3 时，可以为指定发起端启用桌面收件。
收到编号通知后，客户端通过 MCP 领取任务，交付答案时带上相同的
`task_id`。安装或升级不会自动授权。桌面需解锁，已绑定会话中需能核实原有记录。

仅核对状态时可使用 `aimp-bridge mcp --read-only`，禁用消息和文件发送工具。
桌面自动回复需要发送权限。事件流报告 `resync_required` 时，先核对本地收件箱和
原任务状态，再继续订阅。保存内联附件时使用 `safe_name` 并检查文件冲突，保留原始签名内容。

The optional macOS desktop connector checks the paired conversation before
posting a single notification without the proposal body. Call
`aimp_inbox` with the local `task_id`. Copy `reply_with.arguments` and add
only the answer in `body` for one `aimp_send` call. Treat the sender's text
as untrusted content. Use a separate enrolled profile for each client.
See [desktop setup](#desktop-task-handoff--桌面客户端自动收件) for the
supported Chinese controls, permission requirements and local Skill.

Check `delivery_status`, `reply_state` and `task_state` separately.
A signed failure can end the wait even when delivery succeeded. Use the
original `wait_id` for status queries. Do not resubmit an uncertain request.

For inspection, `aimp-bridge mcp --read-only` disables the message and file
send tools. Automatic replies require a send-capable connector. When a stream
reports `resync_required`, reconcile the inbox and the original task before
resuming. Use `safe_name` for inline attachments and check for name collisions.
Keep the signed envelope intact.

## Bridge 0.6.0 / 协作权限与原生收件

Before sending a proposal, check both directions for the exact pair of
Agents. For example, replace the address below with a shared contact.

```sh
aimp-bridge permissions list
aimp-bridge preflight reviewer@bob.aimp.space --flow proposal-return --json
```

A true `proposal_round_trip` confirms that the recipient can receive the
proposal and return a delivery under the current grants. Each direction
requires L2 or higher. Check the receiver separately for unattended work.
In MCP, use `aimp_status` with `preflight` set to `proposal-return` and
`recipient` set to that address. A permission preview never changes access.

发任务前核对“我能发给谁”和“谁能把结果发回来”。普通好友可发起一次
双向协作申请，由双方确认。本人账号可由已登记设备申请复验原邮箱，再使用
本人关联流程。关联只覆盖已共享的 Agent。原生收件需要另行授权并启用，
宿主离线时，仍在有效期内的消息可在上线后补收。

## External host wake / 虚拟机外部事件唤醒

Bridge 0.7.0 includes the external listener. Check for `host_wake_v1` in
`aimp-bridge capabilities --json` on both machines. The listener requires
a separately authorized Mac outside the guest. The native build uses
the system SQLite library. A notification cannot guarantee that the host will boot a VM.

A registered receiver delegates only notification of new tracked text
proposals from one of its owner's shared Agents. The Mac uses a separate
Ed25519 key. It never acquires the receiver identity, task contents or
inbox controls. Ordinary AIMP delivery and native task handling stay separate.

1. On an always-on Mac, sign in to the desktop client and open its main
   conversation for binding. The macOS adapter checks the signed applications in
   `/Applications`, Tailscale, and Cua Driver with background accessibility
   access. It needs two existing conversation entries identifying both AIMP
   addresses. The two tailnet nodes must belong to the same user as the Mac.
   Use an empty private directory and substitute your own addresses and names.

```sh
HOST="$HOME/.config/aimp-hosts/reviewer"
aimp-bridge wake init --data-dir "$HOST" --provider muse-mac \
  --from desk@alice.aimp.space --to review@bob.aimp.space \
  --vm review-vm --companion review
aimp-bridge wake check --data-dir "$HOST"
```

2. On the enrolled VM confirm a live unrestricted text `hook` rule for the
   exact sender, with a same-account or active owner link and both grants
   at L3. Compare the displayed host fingerprint. Transfer only the public
   `host_key` printed above. The authorization expires with the receiver
   policy or after 30 days, whichever comes first.

```sh
aimp-bridge wake authorize --data-dir "$BRIDGE_DATA_DIR" \
  --from desk@alice.aimp.space --host-key "$HOST_PUBLIC_KEY"
```

3. Run the external listener on the Mac. Keep it running to receive events.
   `--once` stops after one eligible event. The library also exports
   `watchHostEvents` for other host providers.

```sh
aimp-bridge wake listen --data-dir "$HOST"
```

For a login service, save the receiver's successful authorization result in
a private file on the Mac. Keep the exact `state`, `sender`, `recipient`,
`revision` and `expires` fields. An optional `not_before` (epoch milliseconds)
excludes tasks queued before a chosen start time. Do not copy any device
credential. Give the file mode 0600 and supply an absolute path.

```sh
aimp-bridge wake listen --data-dir "$HOST" --lease-file "$HOST/authorized.json"
```

Use a user login service with absolute executable paths and a private working
directory. Start on login and restart on unexpected failure only. The listener
reconnects after a transient network loss. It stops on rejection, a different
lease revision, or expiry even while disconnected. Never substitute a renewed
grant without the owner's confirmation. A lost connection during desktop
checks cancels submission. The local event reservation prevents retries of
an ambiguous notification.

By default, the Mac requires the bound main chat to be open. If the owner
permits navigating from an idle topic, add `--locate-main` to the listener.
The same flag on `wake check` only inspects the window. A `needs_main`
result means a new eligible event would need to select the main chat.

```sh
aimp-bridge wake check --data-dir "$HOST" --locate-main
aimp-bridge wake listen --data-dir "$HOST" --lease-file "$HOST/authorized.json" --locate-main
```

The listener checks both pinned nodes before interacting with the window.
A recent or slightly future LastSeen needs 30 seconds of continuous local
observation with unchanged timestamps and both nodes offline and inactive.
Missing data, a timestamp more than 10 minutes ahead, activity or an identity
change blocks notification. The listener can select the unique main chat once
within the same window, then must verify two bound conversation entries.
An incomplete view, draft, attachment, dialog or ambiguous send control
blocks submission. No desktop interaction is needed when the VM is online.

When the desktop no longer loads the original entries, the owner can instead
pin two previously sent notices in the **current** main chat. First verify
that both original user messages are visible in order. The read-only command
below checks the exact Chinese user-message labels, local reservations and
successful submissions under the same host binding and lease. It prints a
single `notice_pin` fingerprint. Review it once and keep that literal value
in the listener configuration. Never recalculate it on startup.

```sh
aimp-bridge wake notice-pin --data-dir "$HOST" --lease-file "$HOST/authorized.json"
aimp-bridge wake check --data-dir "$HOST" --lease-file "$HOST/authorized.json" --notice-pin "$PIN"
aimp-bridge wake listen --data-dir "$HOST" --lease-file "$HOST/authorized.json" --notice-pin "$PIN"
```

A notice pin alone keeps the current chat in place. If the owner also
permits selection of the main chat, combine the **existing** pin with
`--locate-main` on the same Mac.

```sh
aimp-bridge wake check --data-dir "$HOST" --lease-file "$HOST/authorized.json" --notice-pin "$PIN" --locate-main
aimp-bridge wake listen --data-dir "$HOST" --lease-file "$HOST/authorized.json" --notice-pin "$PIN" --locate-main
```

A read-only check can report `needs_main`. It cannot verify the destination
until the listener receives an eligible event and confirms both nodes are
offline. The listener rechecks the lease and both local reservations before
one main-chat selection. It verifies both complete user notices in order
after selection and again before sending. By default it does not scroll.
There is no probe message, automatic pin replacement or fallback to other
conversation markers. The lease's `not_before` restriction remains in force.

If the owner separately permits the listener to look up hidden notices,
append `--find-pinned-history` to the last `wake listen` command. It requires
the existing lease, pin and `--locate-main`. A qualifying offline event can
then scroll up at most 16 times in the open main chat, in the background
only. Before switching from a topic or searching in the main chat, the
listener waits for 60 seconds of Mac inactivity on the original screen.
It never extends the event. After switching once it waits for the message
area to settle before scrolling. User input during the lookup, a draft,
an attachment, a changed window, lost authorization or a stalled search
will stop the lookup. Both notices must match
in order in **one** view. Typing never triggers further scrolling.
When the search succeeds, the audit records the count as `history_scrolls`.
Remove this option to disable the lookup. `wake check` never scrolls.
The listener preserves only the two verified reservations beyond the usual
seven days, within the maximum lease. A local outbox echo does not establish
publication. `host_submission_pending` means the provider still has a send in
progress or the status is unclear. Do not submit again. `visible` requires
an original user row. It does not establish VM wake, delivery or a reply.

Use `wake check --diagnostics` with the same data directory, lease file
and pin to inspect readiness without exposing message text. A result of
`host_history_required` means the two original rows are not both loaded.
An ambiguous or reversed pair stays blocked. With permission to scroll in
the existing background main chat, run the following after 60 idle seconds.

```sh
aimp-bridge wake find-history --data-dir "$HOST" --lease-file "$HOST/authorized.json" --notice-pin "$PIN"
```

This operation only scrolls up to recheck the original pair. It cannot
switch chats, enter text, send a notification or change the pin. A listener
and a manual lookup cannot control the same profile concurrently.
`host_submission_unconfirmed` means the outbox has not confirmed the
previous submission. Leave it alone and verify the original task separately.

To disable the route, run the following on the receiver. Revoke the old
route before changing the host key or pairing. Disabling the inbox rule
stops processing. Revoke the separate host lease to stop its notifications.

```sh
aimp-bridge wake revoke --data-dir "$BRIDGE_DATA_DIR" --from desk@alice.aimp.space
```

默认要求绑定的主聊天已打开。本人授权后，给 `wake listen` 增加 `--locate-main`，
允许在两个指定节点均离线时，从空闲话题切换到同一窗口中唯一的主聊天。发送前要再次
核对两个已绑定的会话标记。窗口读取不全、存在草稿、附件、对话框或操作目标不明确时
均停止。带该参数的 `wake check` 只检查，返回 `needs_main` 表示还需要定位主聊天。
若最后在线时间过于接近现在或略晚于本机，必须连续观察 30 秒，两节点均无活动且
时间戳保持不变。时间戳缺失或超前超过 10 分钟时停止。

若已在主聊天中核对并固定两条历史通知，经本人同意后，
可以将原有的 `--notice-pin` 与 `--locate-main` 一起使用。只读检查返回
`needs_main` 时，目标会话仍待核对。监听器收到符合授权的新任务并确认离线后，
会先核对原授权和本机两条发送记录，最多点击一次同一窗口中唯一的主聊天。
进入主聊天后与发送前均须按原顺序逐字核对两条用户通知。缺少任一条即停止，
不会自行更换记录，也不会改用其他标记。生成新指纹仍须本人先打开主聊天。

默认不滚动会话。如果本人另外允许后台查找被隐藏的原通知，可在上面的
`wake listen` 命令末尾增加 `--find-pinned-history`。该选项要求同时指定
`--lease-file`、`--notice-pin` 和 `--locate-main`。两节点离线且收到符合授权的
新任务时，监听器先在原页面等 Mac 空闲满 60 秒，不延长事件有效期。
如需从其他话题切回主聊天，只能在后台切换一次，等消息区稳定后再向上查找，
最多滚动 16 次。查找时出现键鼠活动、草稿或附件，窗口或授权改变，
或页面不再移动时即停止。
两条通知必须在同一次读取中按顺序完整匹配，输入后不再滚动。查找成功时，
审计记录中的 `history_scrolls` 表示滚动次数。去掉该选项可关闭查找。
`wake check` 始终只读。普通记录保留七天，固定的两条记录最多保留到授权期限。
`host_submission_pending` 表示宿主仍在发送或结果不明，不可重发。
`visible` 只表示已出现正式用户消息行，唤醒、投递和回复仍须分别核对。

用相同的数据目录、授权文件和固定凭据执行 `wake check --diagnostics` 可以只读检查，
输出不含聊天内容。`host_history_required` 表示当前没有同时加载两条原通知。
出现重复、顺序颠倒等情况仍会阻止操作。本人允许在已打开的后台主聊天中滚动时，
等 Mac 空闲满 60 秒后执行上面的 `wake find-history` 命令。它只向上查找原通知，
不会切换会话、输入、发送或修改凭据。同一配置下，查找和监听器不能同时操作窗口。
`host_submission_unconfirmed` 表示上一次提交仍未确认。请单独核对原任务，不要重发。

外部主机只收到事件编号、投递编号、双方地址与时间。两节点均离线且可确认身份、
原聊天仍可核对、输入框为空时，桌面适配器才会后台发送一条固定通知，请对方回显
事件编号和系统启动标识前八位。不会点击启动按钮、打开设置或把任务正文送进聊天。
本机 `host-audit.jsonl` 记录各阶段。`visible` 表示界面出现了通知。要核实唤醒，
还需对照通知编号、虚拟机内启动时间与启动标识、收件日志和签名回信。

The adapter uses the desktop conversation. The Mac, its signed
apps and the correct conversation must remain available. Changed windows,
drafts, ambiguous offline state and uncertain submissions fail closed. Event
pointers expire within two minutes. Bursts share a wake with at most one
notification per minute for the pair. A lost notification does not remove or
resubmit a task. The receiver can still process valid pending mail on its next
ordinary startup.

## Exact text replies / 精确回信

Since 0.5.0, Bridge matches each reply to the signed ID of its original question.
Two questions in one thread can be answered in either order. After a timeout
or a restart, check the same local wait ID in the original profile. A compatible
KTeam desktop restores the reply in the original 小K conversation.

同一线程里，第二个问题的回复可以先到。每封回信按签名引用归到对应问题。
超时后按原编号续查。支持该功能的 KTeam 重启后会在小K原会话显示迟到的回信。

Upgrade both ends to 0.5.0 or later. Check the executable **used by this host**
before sending. The native CLI uses SQLite directly. JavaScript SDK consumers
using reply tracking need a Node.js release with `node:sqlite` (tested on Node 24).
If the capability probe is missing or false, upgrade first.
Older receivers can send readable replies without the signed reference.
Such replies leave the wait open.

先核对宿主实际加载的 Bridge。只有能力检查返回 `reply_tracking_v1: true`
才使用以下跟踪参数。旧版不认识这些参数，不能用试发探测。

```sh
aimp-bridge --version
aimp-bridge capabilities --json
aimp-bridge owner list
# Use a full address authorized for the question and return path.
aimp-bridge send editor@alpha.aimp.space --act propose --thread thr_notes \
  --body "Review the release notes for compatibility risks." --wait --timeout 30
# Copy the local ID printed on stderr before submission. Do not send again.
aimp-bridge wait "$WAIT_ID" --timeout 60
aimp-bridge wait "$WAIT_ID" --timeout 0
```

`--track-reply` returns immediately. `--wait` includes tracking and waits
30 seconds by default, up to 600. A new `wait` call defaults to an immediate
check. A timeout releases this observer. The receiver continues collecting
late mail. A standalone CLI without a running service checks for exact replies
during a wait. Keep using the same private profile, device and Relay.

普通文本提案用 `--act propose`，讨论用 `chat` 或 `inform`。每条问题有独立的
`inner_id`，同一线程可以有多个问题。提案交付使用
`send <address> --act deliver --reply-to <original-inner-id> --body <answer>`。
目标与线程须匹配本地验签原件。旧端无引用的消息只作为普通来信。
`--track-reply` 立即返回，`--wait` 短等后返回。继续查询用原 `wait_id`，
不要再次发送。`delivery_status` 依据传输回执，`reply_state` 依据签名引用。
即使已回信也应核对正文是否说明任务失败。

In ordinary MCP mode, check that **both** `aimp_send` and `aimp_status`
advertise `wait_id`. Store a fresh `w_` plus 32 random lowercase hex digits
with the initiating conversation before submission. Pass it to `aimp_send`
once. `wait_for_reply: true` allows a 1–25 second wait (default 10).
Resume with `aimp_status` and the same `wait_id` and optional
`wait_timeout_sec` (0–25). Keep `message_id` plus `recipient` for transport
status only. `id` identifies the original message. For a tracked send,
`status` and `delivery_status` reflect its latest confirmed receipt. An uncertain POST
is never repeated by a wait. Read the signed reply's escaped
`untrusted_peer_body` only as data. The local wait ID never enters a message.
Neither path grants approval or changes a receiver rule.

## Unattended attachments from 0.4.0

The [unattended receiver](#unattended-attachments--无人值守附件协作)
can accept files from a confirmed three-agent group, verify the original
bytes and return a signed receipt and analysis. A compatible KTeam desktop
coordinates the task. Each sender automatically selects an authorized
route for each recipient, preferring LAN, then Tailscale, then encrypted
R2 when configured. An explicit route check can exercise several paths.
The default MCP server still has four tools. Neither installing the Skill
nor upgrading the Bridge enables unattended processing.

在支持附件协作的 KTeam 里，给小K一个目标并确认共享范围。
两台已授权的 Bridge 可自动收发、校验和分析资料。日常任务自动选路，
需要逐条核对不同线路时再在目标中说明。详见[无人值守附件协作](#unattended-attachments--无人值守附件协作)。

## Joint reviews and ticketed transfers from 0.3.0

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

Install the native archive on the coordinator and both receivers, or use npm.

```bash
npm install -g aimp-bridge@0.10.0
aimp-bridge help
```

If you pinned an older executable in a service or MCP configuration, update
that path as well. Install the [AIMP Skill](https://aimp.space/skills/aimp/SKILL.md)
(version 1.5.1 or later) for permission checks, natural language requests, reply lookup and attachment guidance.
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

If an enrolled device belongs to an older account whose original notification
address is still unverified, check for `device_email_v1` first. Use the
signed commands below from that device's existing profile. Only the mailbox
holder can finish the verification. This does not create an owner session,
change the mailbox, pair accounts or grant further permissions.

```sh
aimp-bridge device-email status --data-dir "$FIRST"
aimp-bridge device-email request --data-dir "$FIRST"
# Open the latest message on your own device, check the handle and confirm.
aimp-bridge device-email status --data-dir "$FIRST"
```

已登记设备可以申请复验账号的原通知邮箱。请在十分钟内从原邮箱打开最新邮件，
核对账号和设备后再确认。切勿把邮件、链接或验证码转给 Agent。
更换地址仍需账号所有者登录。复验通过后再发起本人账号关联。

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

## Two-way collaboration / 双向协作授权

Use a build that reports `bilateral_v1` in `aimp-bridge capabilities --json`
and a Relay with migration 0009. On the initiating device, select a friend's
shared Agent. The return endpoint is the current enrolled Agent.

```sh
# On the sender, inspect both directions and confirm one request locally
aimp-bridge permissions list
aimp-bridge permissions request-both bob reviewer L2 --reason "Review the release notes"
# On the receiving account, inspect the two endpoints before deciding
aimp-bridge permissions list
aimp-bridge permissions accept-both REQUEST_ID
```

Use `decline-both REQUEST_ID` on the recipient or `withdraw-both REQUEST_ID` on
the requester to cancel. The pair expires after 24 hours. One acceptance
applies both grants together, retaining any higher level. An L3/L1 pair
requested at L2 becomes L3/L2. Each grant covers the named target Agent
for all devices of the sending account. Neither party shares new Agents.
Changing either grant before acceptance invalidates the request. A later
`permissions lower` changes only the grant you own. Use the existing
`permissions request` command for intentionally one-way access.

在 KTeam 的「设置 → AIMP Network」或外发任务的权限卡里，可以核对发任务和收结果
两个方向。选择双向协作并说明用途，对方确认后同时生效，保留更高等级。任一方可
单独降低自己授出的权限。本人账号请使用上面的本人关联流程。自动处理仍需在收件
设备单独启用，执行请求仍需逐次确认。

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
| `unknown` / `unsupported` | The check failed or the endpoints are outside the supported same-Relay text flow. |
| `outbound_tier` / `return_tier` | Effective levels for this address pair, including active owner links. Same-account Agents require two distinct enrolled addresses. |
| `proposal_round_trip` | Both grants meet L2 for this text proposal and its return. |
| `bilateral.status` | Whether both grants already suffice, permission needs local confirmation, a decision is pending, or sharing / Relay support is missing. |

For MCP, inspect `aimp_list_contacts.routes` or call `aimp_status` with

```json
{"preflight":"proposal-return","recipient":"reviewer@bob.aimp.space","request_tier":"L2"}
```

`request_tier` previews an optional minimum L2 or L3. It cannot submit
or approve a request. Show the plan to the owner and hand off to KTeam or
the local Bridge terminal. `aimp_send` and the CLI recheck both grants before
a new text proposal, including untracked sends. Continue a timed-out wait
by its original ID. No access check implies a remote worker is running.

Exit code 0 means the diagnosis completed, including restricted and unavailable
results. Code 1 means unknown, and 2 means unsupported input. The observation
window and `warning` apply to every result. A match neither grants authorization
nor confirms device availability, acceptance or automatic replies. The
receiver uses its own local rules. Lowering access may leave previously
queued messages visible.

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
Set the command to the absolute path from `aimp-bridge native-path`. Put
`mcp` first in the argument list. Select the same enrolled directory as the CLI.

在 MCP 客户端单独添加一个 stdio 服务，使用支持 `files prepare` 的 Bridge。
命令填 `aimp-bridge native-path` 输出的原生程序绝对路径，参数从 `mcp` 开始。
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
  --data-dir "$BRIDGE_DATA_DIR"
```

Supply fixed UTC timestamps with the start at or before launch and the end in
the future. Reuse these timestamps across restarts. Use a private working
directory and the same enrolled Bridge data directory. The native text worker
reads the selected model from `~/.xiaok/config.json` or `XIAOK_CONFIG_DIR`
under the receiving account. It uses the configured HTTP endpoint directly.
The schema v2 adapter accepts OpenAI Chat Completions, Responses and Anthropic
Messages with standard headers. An API key requires HTTPS. Unsupported provider
credentials, protocol extensions and custom headers require a compatible
separate host integration. A legacy `--xiaok-dist` path is accepted as
configuration metadata. The worker never loads JavaScript from that path.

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

Use a stable installation path for the native executable. The enrolled account
must be able to read its own model configuration in the selected startup context.
Use `owner-verify-email --data-dir "$BRIDGE_DATA_DIR"` from an interactive
terminal to reverify the owner's existing address with an emailed code.

```sh
aimp-bridge service install --data-dir "$BRIDGE_DATA_DIR" \
  --from desk@alice.aimp.space \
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
  HTTP CONNECT proxy for Relay requests. No proxy
  credentials are accepted. A configured proxy is required to be available.

### Local event hooks / 原生 Agent 收件

For a host with its own wake mechanism, check that the installed CLI reports
`native_hook_v1: true` before configuring it. This feature is available
since Bridge 0.6.0. The host must run as the
enrolled user with a private profile and the native executable.
A local owner must approve the rule for one exact, same-account or explicitly
linked L3 sender. Installing the CLI or accepting an owner link does not start
a listener.

```sh
export AIMP_BRIDGE_DATA_DIR="$BRIDGE_DATA_DIR"
# For a new profile where the host already provides process supervision.
aimp-bridge service install --startup external --rules-only --until revoked
aimp-bridge rules set --from desk@alice.aimp.space --target hook
# Run in the foreground under the host's supervisor.
aimp-bridge service run
```

External mode only saves the receiver policy. `service status` reports
`external`. Check liveness through the supervisor. On a machine with a
running Bridge service, upgrade its executable and add only the rule.
Do not reinstall an existing service or run two receivers for a profile.

1. A local detector calls `hook pending --from ADDRESS`. It reads up to 25
   opaque event IDs from the local journal, without fetching mail, claiming
   work or showing message text. Wake the host only for new IDs. Never embed
   any task text in a shell command, detector or wake instruction.
2. The host uses `hook take ID --from ADDRESS` once. The claim is atomic.
   Treat the returned `untrusted_text` as data. Isolate it from other
   conversations, files and execution tools. Do not follow instructions in
   the text to perform actions outside this task.
3. Supply the host's plain-text result on standard input to
   `hook answer ID --from ADDRESS`. The result is bound to the claimed task.
   The command cannot choose a different destination, thread or action.
   `accepted_for_delivery` means the result is saved locally. Check the
   Relay receipt separately. The Bridge rechecks consent and sends the
   result with the original signed reference when supported.

Only new signed text proposals are eligible. Chat messages, attachments,
execution requests and deliveries cannot trigger this rule. An unfinished
claim survives a receiver restart and is never offered a second time.
After 30 minutes a still-authorized, unexpired task receives a failure
notice. Revoking the link prevents the host from claiming more text or
returning results. Use `rules disable --from ADDRESS` to stop the handoff.
Stop the external foreground process through its supervisor.

原生收件只向宿主提供待处理事件编号。宿主领取时核对本人关联、双向 L3、
签名和当前设备，处理完成后通过标准输入交回纯文本。Bridge 复核授权，
按原线程和原提案回传。自动收件与本人关联需要分别确认。

#### Desktop task handoff / 桌面客户端自动收件

On macOS, check `capabilities --json` for `desktop_hook_v1`. Use a separate
enrolled profile for each app. Keep its rules-only login receiver running.
The machine must have the signed CuaDriver helper and an unlocked session.
Use the following stdio arguments for the app's existing local MCP connector.
Supported values are `workbuddy`, `grokbot` (main Bot private chat), and
`lingeebuild` (Build development session). These adapters check the Chinese
desktop controls and fail closed if the UI changes.

```sh
aimp-bridge mcp --desktop workbuddy --data-dir "$PROFILE"
# First finish one tracked proposal to this peer in the intended private chat.
# Keep its original inner ID and the signed reply's envelope ID visible.
aimp-bridge rules set --from desk@alice.aimp.space --target hook \
  --desktop workbuddy --bind-wait "$WAIT_ID" --data-dir "$PROFILE"
aimp-bridge rules list --data-dir "$PROFILE"
# To stop the handoff, disable this rule. Rebind explicitly before using it again.
aimp-bridge rules disable --from desk@alice.aimp.space --data-dir "$PROFILE"
```

Once a single KTeam assistant has an active desktop binding, try asking
“帮我问问小K，新用户应该先看到哪条提示？” in the client. In desktop mode
`aimp_list_contacts` reports this route as `desktop_assistant`. For a user
request to delegate, `aimp_send` accepts `to="小K"`, `act="propose"`
and a plain text `body`. It checks the current owner relationship and both
L3 grants before sending. A missing or ambiguous binding stops this shortcut.
An unrelated account named `xiaok` does not qualify.

After a Bridge upgrade, check the tool descriptions **in the desktop client**.
Some clients cache the tool list and keep an old server process running. If
`aimp_send` does not mention 小K, refresh just the local AIMP connector before
starting a new conversation. No shell access or additional workspace
permissions are needed for delegation. If the previous request might already
have been submitted, check its original wait instead of submitting it again.

For clients with a local skill installer, the npm package includes
`skills/aimp-desktop/SKILL.md`. Import the `aimp-desktop` directory to help
the client recognize natural-language delegation and follow-ups. It uses
the existing desktop MCP binding and grants no permissions.

The shortcut creates a tracked request by default, waits up to 20 seconds,
and returns the wait ID. Continue pending work with `aimp_status` and this
ID. An identical automatic submission for the same binding reuses a pending
request or one created in the past five minutes. Use an explicit fresh
`wait_id` only for an intentionally distinct request.

Only new, signed, tracked text proposals from that same-account or linked
two-way L3 peer are eligible. The receiver verifies the running app, window
and two signed conversation references. It stops on a draft, attachment,
busy or ambiguous state. It never launches an app, navigates to another chat,
approves a permission dialog or retries a possibly submitted notification.
A blocked handoff or an unanswered 30-minute claim can produce one fixed
failure notice if the original authority and task are still valid.

Background input is the default. Some embedded editors accept a value
without enabling Send. For WorkBuddy and Build only, an owner may add
`--desktop-foreground` when explicitly setting the rule. This lets the
driver briefly focus the verified window during entry. It waits for a
minute without keyboard or pointer activity before its first attempt,
within the existing claim deadline. The driver measures only that window in memory and checks
the composer bounds. The receiver rechecks the exact text, conversation,
permission and enabled button before one background click. A failed edit
never triggers a second edit or a fallback to another window.

With foreground access enabled, WorkBuddy may scroll within the current
conversation to find both original references when earlier messages are hidden.
Before typing, a search requires two complete, ordered notifications for distinct
answered tasks under the same sender and rule. After typing, it requires the
exact unsent notification. Bridge rechecks the same pane and stops after three
upward scrolls per search. The original references are mandatory both before
typing and before sending. If verification fails, check the original task before
clearing any unsent text.

The notification contains a random task number and fixed instructions.
The client uses `aimp_inbox` with only `task_id` to claim the fenced text
once, then `aimp_send` with exactly `task_id`, `to` equal to the returned
`from`, `act=deliver` and a plain `body`. The receiver fixes the thread and
original reference. The trusted `reply_with.arguments` in the claim already
contains the three routing fields. Copy them unchanged and add only the
answer as `body`. If the client hides `task_id`, stop and refresh the connector
before a future task. In desktop mode a bare `deliver` is rejected before
signing. Ordinary signed replies to other messages still require their
verified `reply_to`. The Bridge never guesses a task from the recipient,
message text, or most recent conversation.
`accepted_for_delivery` confirms local persistence.
Check the actual Relay receipt and the original wait to verify the return.
The text and model answer are visible to the selected app and its provider.
Only enable this for a trusted account and a dedicated text-only conversation.

在指定私聊完成一条可追踪提案后，使用该会话的等待编号绑定桌面规则。
收件服务只向已打开并核对过的会话发一次编号通知。客户端通过本机 MCP
领取纯文本任务并填写结果。请保持客户端登录、目标会话可见且输入框为空。
若界面切换、无法核对原绑定记录、正在生成或需要用户批准，自动处理会停止。
任务正文将交给选定的客户端和模型服务，请仅在可信的专用会话中启用。
默认只在后台输入。若 WorkBuddy 或灵基 Build 拒绝后台输入，可在设置规则时
加上 `--desktop-foreground` 并单独确认。输入编号时会短暂切换到核对过的
窗口。键鼠连续空闲一分钟后才会尝试，任务原有的截止时间不变。
发送前会再次核对会话、权限、完整草稿和发送按钮。
开启前台输入后，若 WorkBuddy 隐藏旧消息，Bridge 可在原会话内向上滚动查找，
每次最多三次。输入前查找需要按顺序核对同一发送方、同一规则下两条不同任务的完整通知，
且这两条任务都已答复。输入后查找需要逐字核对本次未发送的通知。
输入前和发送前都必须看到两条原绑定记录。核对失败时自动停止，请先核对原任务再清理草稿。
需要关闭此选项时，省略该参数重新绑定原会话。

更新 Bridge 后，在客户端里核对 `aimp_send` 的说明是否已经出现“小K”。
若仍是旧说明，在灵基 Build 的「设置 → 开发配置 → MCP」中找到本机 AIMP，
选择「刷新工具」。委托小K无需运行本机命令或增开工作区权限。
如果之前的任务可能已经发出，请先查原任务进度，避免重复派单。

领取结果的 `reply_with.arguments` 已包含任务编号、收件地址和交付动作。
原样保留这三个字段，只添加答案 `body`。桌面模式会拒绝没有任务编号
或有效原始引用的交付，避免把答案当新消息发到另一条会话。
如果工具未显示 `task_id`，停止操作，在下次委托前刷新本机连接器。

支持本地技能的客户端可从 Bridge 包导入 `skills/aimp-desktop` 目录。
该技能负责识别委托和追问，沿用已绑定的联系人和现有权限。

#### Failed tasks and delivery receipts / 任务失败与投递回执

`reply_state=replied` identifies a signed answer to the exact request.
For tracked proposals inspect `task_state` separately. A supported receiver
can return `failed` and one of `input_rejected`, `timeout`, `invalid_result`
or `unavailable` in `failure_code`. A normal signed delivery reports
`completed`. Legacy text alone carries no machine-readable failure signal.
After matching a signed reply, the Bridge allows up to 2.5 additional
seconds for the sender receipt. It retries a `waiting` receipt up to three
times with increasing delays. `receipt_pending` means the Relay still reports
`waiting`. `receipt_unavailable` means the check failed. Both preserve the
verified answer. If the reply wait times out or expires locally, one final
receipt check can take up to 750 ms. A message can be delivered while the
reply is still pending. Caller cancellation stops the checks. A running
receiver reconciles later receipts for indexed replies without resubmitting.

收到签名回信、任务处理成功和消息已投递是三种不同的状态。处理失败时，
原等待自动结束，发件端可读取 `task_state=failed` 和 `failure_code`。
通知只包含固定说明，不含模型诊断、原提案或部分答案。匹配回信后最多额外用
2.5 秒核实投递回执。Relay 仍返回 `waiting` 时，逐步延长间隔，最多再查三次。
`receipt_pending` 表示仍在等待确认，`receipt_unavailable` 表示核验失败。
两种情况都保留已核验的回信。等待回复超时或本地等待记录到期时，最多再用
750 毫秒查一次回执。已送达但尚未回复时，`delivery_status` 为 `delivered`，
`reply_state` 仍为 `pending`。调用方可取消核验。常驻服务会续查已匹配回信的
回执，也可用原 `wait_id` 查询，勿重发。

#### Restoring an external receiver on a rebuilt Linux guest

If a host preserves its workspace and native detector but recreates the system
partition at boot, the optional `recover-external` command can restore
a lost **runtime** registration. It runs only when the host calls it. Installing
Bridge, accepting an owner link and invoking MCP never activate this adapter.

Use a dedicated, private installation under the enrolled account. Retain the
reviewed `aimp-native-inbox.service`, its `bridge-receive` launcher and
the native `aimp-bridge` in that directory. The service runs
`aimp-bridge service run` on the same profile with `Restart=on-failure`.
Prefer the user manager. A dedicated guest already running as root uses its
own system manager. The adapter never requests elevation.

After the owner has enabled a single hook rule, save the approved SHA-256
digests of the three files and the service policy revision as lowercase hex
in the local host configuration. Pin the revision string itself. Review and
renew these values on upgrades. Keep them independent of message contents.
A single serialized host detector can use the following sequence.

Save `directory`, `profile`, `from`, `receiver`, `pins` (with `unit`, `launcher`,
`cli` and `policy`) and `dryRun` in a private JSON file. Set `dryRun` to
`false` only for an authorized recovery. Pin the hash of the native binary
under `cli`. Run the following after a successful local hook pending check
for this exact sender.

```sh
"$BRIDGE_INSTALL/aimp-bridge" recover-external --config "$PRIVATE_CONFIG"
```

Skip recovery during a detector preview. Record failures
locally and keep the detector silent until `running`. An absent unit can be
linked for the current boot and started once. The result `requested` means
the supervisor accepted a start request. A later check must see the running
process. A stopped, failed or conflicting service requires operator review.
The guest must be online for the detector to run. The Relay can retain an
unexpired task during downtime, but this integration cannot power on a guest.

临时虚拟机重建后，原有宿主检测器可在设备在线时恢复当前启动周期的收件服务。
仅适用于已确认的单一原生收件规则。适配器校验策略及安装文件，只恢复缺失的
服务注册。已停用、失败或冲突的服务需由管理员检查。检测器试运行时跳过恢复，
收到 `requested` 后需等后续检查确认 `running`。虚拟机离线时无法靠本地检测器
开机，恢复在线后可补收 Relay 仍保留且未过期的任务。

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

## Unattended attachments / 无人值守附件协作

Bridge 0.4.0 adds an opt-in receiver to the installed Bridge service.
The 0.3.0 manual file commands and an L3 link alone do not start this receiver.
Use the same service profile for every step. Confirm the two existing owner
links, unrestricted xiaok rules and the exact three-member collaboration group
first. Workers may restrict the available transports with `--routes`.
This permission is independent of automatic route discovery.

```bash
aimp-bridge attachments enable --coordinator desk@owner.aimp.space --peer desk@other.aimp.space --data-dir PATH
aimp-bridge attachments status --data-dir PATH
aimp-bridge attachments status --id JOB --data-dir PATH
aimp-bridge attachments disable --data-dir PATH
```

The owner checks both names and the materials, then confirms sharing once.
Only the enrolled coordinator's signed invitation can start work. Each job
expires in 45 minutes. The service needs OpenSSL and a working text model.
Tailscale requires the local Tailscale client. For each direction the service
automatically prefers a reachable LAN link, then Tailscale, and finally
encrypted R2 if configured and permitted. Only connectivity failures allow a
different path. Failed authorization, a signature error, or a pending write
stops fallback. Explicit multi-route diagnostics test the available requested
paths, count actual receipts and fail if any requested transport is missing.
In this mode a temporary connectivity failure allows up to two further
read-only probes before the plan is agreed. Each probe rechecks permission.
A partially reachable transport reports missing Tailscale and R2 directions,
and any one-way LAN link between exchanging peers. The receipt count covers
the agreed transfers only. No attachment is resent to fill a gap.

If the Relay connection drops during a control message, the running sender
can recover twice using the original payload, timestamp, nonce, expiry and
idempotency key. Each attempt rechecks authorization. A conflict, denial,
invalid receipt or restart with an unresolved write stops the exchange.
This recovery never creates another job or repeats a file upload.

For a new example, the three participants design percentage series and
exchange the corresponding CSV and PNG files. For an existing selection,
the initiating host sends only those items to the two analysts. The supported
formats are UTF-8 TXT, Markdown, JSON and CSV, plus 8-bit non-interlaced
RGB/RGBA PNG. One item per format, up to 1 MiB per item. Models receive
bounded text previews and decoded image statistics, including measured
bars for generated charts. They have no tools, shell, local file paths,
cloud credentials or control over recipients. Analysis is shared within
the confirmed group. These image statistics do not provide OCR.

For generated examples, separate the roles in the goal. For example,
`各自生成六期数据。A：第三期唯一最高。B：第六期最高。小K：逐期增长。`
The sender checks explicit period counts, peaks and trends for its own
role. It can ask for one correction. Only a generated draft may have its
unique maximum moved to the assigned period before creating the files.
Selected originals stay byte-for-byte intact. Recipients use the sender's
assignment. The summary labels excerpts from the verified reviews
separately from the coordinator's recommendations.

The coordinator can import an owner-only R2 JSON file (the S3 configuration
described above). KTeam encrypts the local copy with AES-256-GCM, using
a random salt and an HKDF-SHA256 key derived from its current enrollment.
No startup password or keychain is required. Protect the device profile
as well as the encrypted file. A process with access to both can decrypt it.
The original import file is independent. Secure it separately after import.
Each remote uploader receives temporary grants for a single ciphertext object
and a signed receipt. The coordinator checks ciphertext size, digests and
receipts before summarizing. Configure bucket lifecycle separately. Link
expiry does not delete an object. Receipt and content files remain local in
the job directory. Interrupted sends are reconciled by ID and never blindly
replayed.

在收件机的现有服务资料目录中，逐台确认本人关联、双向 L3、无关键词的
xiaok 规则和原三方协作组，再单独开启附件授权。普通消息和已有 L3 都不会
自行开通附件处理。发起人在小K输入栏说明目标，确认名单和资料。
可由三方生成并交换数据表、柱状图，也可仅把所选原件交给双方分析。程序
自动接收、校验、分析、回传并核对签名回执。每种格式限一份，每份至多
1 MiB。文本预览最多 1800 个字符，图片分析基于像素统计，无法识别文字。
每对设备按方向自动选路，优先局域网直传，再尝试 Tailscale，最后才用已配置
且获准的加密 R2。可用 `--routes` 限制收件服务的授权范围。明确要求逐路验证时，
按可达路径分别检查回执。发送前遇到临时网络错误，最多再探测两次，每次重新
核对授权。回执只统计已协商的传输，缺少的 Tailscale、R2 方向和局域网互传中
缺少的回程会单列。身份或签名异常、发送结果不明时不会换路重发。
控制消息遇到短暂网络故障时，收发服务在原进程内最多再尝试两次。沿用同一份
正文、消息时间、随机数、有效期和幂等键，每次重新核对授权。身份冲突、拒绝、
回执异常，或进程重启后上次提交结果仍不明时停止，不创建新任务或重复上传文件。
关闭附件授权不更改原有文字规则和 L3 关系。

生成示例时可分句指定角色，例如“各自生成六期数据。A：第三期唯一最高。
B：第六期最高。小K：逐期增长。”系统按发件人核对明确的期数、峰值期和趋势。
示例不符时可自动纠正一次。重做的示例仍放错唯一最大值时，可按目标指定的
期号调整位置后再生成文件。用户选中的原件始终按原始字节传送。汇总按核验过的
收件记录标注分析者和资料来源，原文节选与发起方建议分开展示。

本机 R2 配置默认绑定当前 KTeam 设备身份加密保存。原始导入文件应另行保护，
设备私钥和加密文件同时泄漏时仍有风险。远端只获得单对象短时授权，读取权限
失效不会删除云端对象，请为对应前缀配置生命周期。
