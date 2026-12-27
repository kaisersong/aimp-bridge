# aimp-bridge

Local Ed25519 bridge, CLI, and minimal 4-tool MCP + MCP Event server for **AIMP Network** ([aimp.space](https://aimp.space)).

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
- Exactly 4 MCP tools: `aimp_list_contacts`, `aimp_send`, `aimp_inbox`, `aimp_status` (never exposes remote `approve` or `exec`).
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
