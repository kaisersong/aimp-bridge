# Building the Blood components

The ordinary `pnpm build` needs no Blood installation. It validates the checked-in
module against `bridge.lock.json`, rejects imports and unknown ABI versions, then
embeds the module and digest in each existing JS entry. The OS service guard
continues to verify a single CLI file. No Wasm is loaded by the production
Worker. The protocol package specializes finite decisions into static tables.

## Source and trust boundaries

* `../../protocol/blood/decisions.blood` defines the bounded decisions. Compile
  it once per target. `core/package.blood` lists the exports for the bridge.
* `core/directory.blood` validates UTF-8, depth, duplicate keys and federated
  addresses. `core/plan.blood` computes the bilateral plan and exposes only
  normalized facts. An empty array and a missing array have different meanings.
* The standard JS preflight compares both complete plans at a shared instant.
  A disagreement, invalid output or trap cannot authorize a send. A host
  without WebAssembly or with a directory exceeding the 1 MiB input limit
  chooses the portable plan before execution. No external action is repeated.
  The compiler emits no imports. Each call has its own instance. The input
  depth limit is 32 and the result buffer is 4096 bytes.
* `core/control.blood` classifies stateless MCP calls and forms a read-only GET
  signing input. The optional macOS adapter owns process I/O, device identity,
  CryptoKit and URLSession. It checks enrollment before and after the GET and
  disallows redirects. It supports a root HTTPS origin or loopback HTTP for
  test profiles. Owner-controlled legacy `0644` enrollment metadata is
  supported. Device key files must be accessible only by their owner. The
  reader rejects file symlinks, shared write access and oversized responses.
* Mutable operations, WS, HTTP, files, subscriptions and reply storage remain
  in the existing host. A native stdio session hands over exactly once before
  such an operation, using an anonymous pipe for up to 4096 buffered bytes
  followed by `execvp`. The process ID and original stdin survive. The native
  binary checks the CLI and preface adapter digests before selecting that host.
  No second inbox reader or replay of an uncertain submission is introduced.
* The CLI discovers the optional artifact with `native-path --json`. Digests
  detect incomplete or mixed installs. Trust in the package itself still
  depends on its original distribution channel and registry integrity.

## Reproduce from the workspace root

Use Blood 0.0.30 at compiler revision 76630ce8, a compatible `wasm-ld`, and the
workspace lockfile. Set `BLOOD_WASM_LD` to the linker if it is not on PATH.
Reproduction is offline after installing the pinned toolchain and JS packages.
Use Node 24 with SQLite for a complete test run.

```sh
pnpm install --frozen-lockfile
pnpm --filter @aimp-relay/protocol blood:reproduce
pnpm --filter aimp-bridge blood:reproduce
# The stdio integration tests execute the packaged CLI.
pnpm --filter aimp-bridge build
pnpm --filter @aimp-relay/protocol test
pnpm --filter aimp-bridge typecheck
pnpm --filter aimp-bridge test
```

After editing Blood sources, run `blood:build` on protocol and then bridge.
Review the generated table, oracle, module and source hashes with the sources.
The compiler is excluded from ordinary CI and production release jobs. The
checked-in oracle alone cannot establish compiler provenance. Reproduce both
artifacts with the pinned compiler before publishing.

## Optional release artifact

On macOS 27 arm64 with Swift, build the native artifact **after** other
workspace builds, which recreate `dist`. The target is ad-hoc signed. The
installer runs no native code or download script. Verify the packed archive
on a clean prefix, including its executable bit and tamper checks.

```sh
pnpm --filter aimp-bridge build:native
cd packages/aimp-bridge
npm pack --ignore-scripts
```

A portable-only install continues to work on the previously supported Node
platforms. For rollback, return the next launch to `aimp-bridge`. Retain the
original directory and use the original `wait_id` to reconcile a submitted
task. Do not have both entries consume one device concurrently.
