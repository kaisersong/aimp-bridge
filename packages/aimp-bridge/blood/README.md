# Building the Blood components

The CLI, stdio and HTTP MCP servers, WebSocket listener, retry queue, wake
listener, account commands, group client, file transfers and automatic
receivers use the executable built from [native](native/). Runtime setup is
described in [USAGE.md](native/USAGE.md). No JavaScript interpreter, compiler
or Wasm loader is used by the native client.

The optional JavaScript SDK and the compatibility suite still use two
compressed, import-free Wasm modules. The client shares its protocol rules
with the native client. The local module handles private file operations.
The SDK verifies both modules before compilation. The Cloudflare module and
development catalog are excluded. See the [protocol build](../../protocol/blood/README.md)
for the source graph and ABI.

## Source and trust boundaries

* `../../protocol/blood/decisions.blood` defines the bounded decisions.
  `core/package.blood` lists the exports for the native bridge subset.
* `../../protocol/blood/network/{directory,documents,plan,access}.blood`
  validates UTF-8, depth, duplicate keys, explicit directional exposure
  and exact agent identities. These modules produce the bilateral plan,
  reply grants and candidate directory. A missing array and an empty one
  have different meanings. No free-form rationale is returned.
* `../../protocol/blood/client/*.blood` handles Bridge operations, including
  route negotiation, the signed control journal, local wake rules and MCP
  inputs. `network.mjs` resolves the exact client export set from static
  call sites. Both the client and the Worker compile common definitions.
  They cannot import host functions or invoke each other.
* `local/*.blood` runs only inside Bridge. `local.mjs` compiles an import-free
  binary for file processing and pins its source and byte digests. The Node
  bundle checks the module, supplies bounded zlib and SHA-256, copies out
  each result, then clears that instance. No material crosses a Relay
  boundary for analysis. PNG dimensions, CRC, scanline predictors, chart
  drawing and measurement run in Blood, including the 4,194,304 pixel bound.
* `local/mail_array.blood` checks large inbox and approval arrays in
  bounded chunks. The adapter decodes UTF-8 strictly, keeps an immutable
  input snapshot and supplies the original key spellings to the guest.
  Oversized entries use the key-only path. Malformed text, duplicate
  fields and truncated documents stop the read.
* `../../protocol/blood/client/events.blood` plans event IDs for up to
  512 distinct identities per transaction. The host locks the matching
  SQLite store, rechecks enrollment, binds placeholders and persists the
  plan. Existing IDs survive restart. Checkpoint overflow, a profile change
  or a malformed page cannot be interpreted as a new subscription.
* `../../protocol/blood/client/muse.blood` and `host.blood` evaluate the
  notification evidence. OS accessibility, the local reservation journal
  and the live service lease remain in the adapter. History discovery is
  opt-in. A visible echo, an unconfirmed send or a later boot cannot
  establish that an earlier notification caused a wake.
* The live preflight uses the Blood projection. The frozen reference in
  `test/preflight-reference.ts` is used only to compare complete decisions.
  Inconsistent directories, oversized frames and unavailable modules fail
  closed. The input is bounded to 1 MiB and depth 32, the plan to 4096 bytes
  and the batched candidate result to 4 MiB. No submission is retried.
  The optional SDK evaluates directory calls in a separate instance.
* `native/build.py` gathers the shared Blood sources and removes only the
  Wasm export attributes. It generates typed text output wrappers for the
  same functions and builds one native process. The only native FFI symbols
  are listed in `native/package.blood`. Filesystem and handle ownership,
  sockets, TLS, HTTP, native cryptography, SQLite and Unicode primitives
  are in `system.c` and its headers. The Windows Task Scheduler adapter
  runs through system PowerShell. Neither the CLI nor any subcommand can
  fall back to a JavaScript host.
* `native/delivery.blood` and `service_slots.blood` admit two independent
  tracked text requests. Other work retains its ordering barrier. Replaying
  a poll after a lost ACK uses a durable claim. A completed reply is
  reconciled against the live permission, sender key and signed reference.
* `bin/select.sh` chooses the in-package executable for a Unix npm install.
  `native/dispatch.cmd` selects Windows and supports the Unix shell path if
  install scripts were disabled. Use `native-path` for subprocess APIs that
  require a native binary. Standalone archives do not contain selectors.

## Build without npm

The release host is macOS arm64 with Apple command-line tools, Python 3.9+,
CMake, Ninja, Perl and Blood 0.0.30 at revision 76630ce8. Use a new absolute
SDK path with no spaces. The bootstrap verifies every archive by SHA-256
before unpacking. To build offline supply `--offline /path/to/archives` to
`deps.py` with the six files from a previously verified SDK's `archives`
directory. For just the local target pass `--target macos-arm64` to `deps.py`.

```sh
cd packages/aimp-bridge
export BRIDGE_SDK="$(mktemp -d)/sdk"
export BRIDGE_SDK="$(cd "$(dirname "$BRIDGE_SDK")" && pwd -P)/sdk"
python3 blood/native/deps.py
python3 blood/native/build.py --check
python3 blood/native/build.py --test
python3 blood/native/build.py -o dist/aimp-bridge
python3 test/native_smoke.py dist/aimp-bridge
```

For a six-target build run `python3 blood/native/artifacts.py --stage --archives downloads`
in the same directory. Verify the archives with `(cd downloads && shasum -a 256 -c SHA256SUMS)`.
The output excludes local build paths, includes licenses, and pins the compiler,
input source digest and each binary's digest. Check the executable signatures
and verify the archive hashes through a trusted release channel.

## Reproduce the JavaScript SDK and compatibility suite

Use Blood 0.0.30 at compiler revision 76630ce8, a compatible `wasm-ld`, and the
workspace lockfile. Set `BLOOD_WASM_LD` to the linker if it is not on PATH.
Reproduction is offline after installing the pinned toolchain and JS packages.
Use Node 24 with SQLite for a complete test run.

```sh
pnpm install --frozen-lockfile
pnpm --filter @aimp-relay/protocol blood:reproduce
pnpm --filter aimp-bridge blood:reproduce
# The compatibility tests use an in-tree JS reference CLI.
pnpm --filter aimp-bridge build
pnpm --filter @aimp-relay/protocol test
pnpm --filter aimp-bridge typecheck
pnpm --filter aimp-bridge test
```

After editing Blood sources, run `blood:build` on protocol and then bridge.
Review the generated table, oracle, module and source hashes with the sources.
Ordinary SDK CI uses the checked-in modules. The
checked-in oracle alone cannot establish compiler provenance. Reproduce all
artifacts with the pinned compiler before publishing.

## Include the optional JS SDK in npm

Build the SDK and run the compatibility suite first. A workspace build
clears `dist`. Reuse the prepared SDK, then stage and verify the native
matrix from the package directory.

```sh
cd packages/aimp-bridge
python3 blood/native/artifacts.py --stage --verify --archives downloads
npm pack
```

The npm archive includes the JS SDK entry, its licenses and the optional
legacy supervisor adapter. It excludes the in-tree reference CLI, source
maps, developer tools, test profiles and all build dependencies. Check an
offline npm installation and each standalone executable in isolation with
`test/native_smoke.py` and an empty PATH before migrating services.
